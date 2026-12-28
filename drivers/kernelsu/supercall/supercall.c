#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "uapi/supercall.h"
#include "supercall/internal.h"
#include "arch.h"
#include "util.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "sulog/tiny_sulog.h"
#include "feature/spoof_uname.h"

#define KSU_DRIVER_PERMISSION_SU_SESSION (1UL << 0)

struct ksu_driver_context {
    unsigned long permissions;
};

struct ksu_install_fd_tw {
    struct callback_head cb;
    int __user *outp;
};

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
    kfree(filp->private_data);
    pr_info("ksu fd released\n");
    return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    return ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);
}

static const struct file_operations anon_ksu_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = anon_ksu_ioctl,
    .compat_ioctl = anon_ksu_ioctl,
    .release = anon_ksu_release,
};

static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)
{
    struct ksu_driver_context *context;
    struct file *filp;
    const char *name;
    int fd;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return -ENOMEM;

    context->permissions = permissions;
    name = permissions & KSU_DRIVER_PERMISSION_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";

    fd = get_unused_fd_flags(fd_flags);
    if (fd < 0) {
        pr_err("ksu_install_fd: failed to get unused fd\n");
        kfree(context);
        return fd;
    }

    filp = anon_inode_getfile(name, &anon_ksu_fops, context, O_RDWR);
    if (IS_ERR(filp)) {
        pr_err("ksu_install_fd: failed to create anon inode file\n");
        put_unused_fd(fd);
        kfree(context);
        return PTR_ERR(filp);
    }

    fd_install(fd, filp);
    pr_info("ksu fd installed: %d for pid %d\n", fd, current->pid);
    return fd;
}

int ksu_install_fd(void)
{
    return ksu_install_fd_with_permissions(O_CLOEXEC, 0);
}

int ksu_install_su_fd(void)
{
    // This descriptor must be installed after the exec into ksud.
    return ksu_install_fd_with_permissions(O_CLOEXEC, KSU_DRIVER_PERMISSION_SU_SESSION);
}

bool ksu_is_su_session_fd(const struct file *filp)
{
    const struct ksu_driver_context *context = filp->private_data;

    return context && (context->permissions & KSU_DRIVER_PERMISSION_SU_SESSION);
}

static void ksu_install_fd_tw_func(struct callback_head *cb)
{
    struct ksu_install_fd_tw *tw = container_of(cb, struct ksu_install_fd_tw, cb);
    int fd = ksu_install_fd();

    pr_info("[%d] install ksu fd: %d\n", current->pid, fd);
    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\n");
        ksu_close_fd(fd);
    }

    kfree(tw);
}

struct ksu_reboot_ext_tw {
    struct callback_head cb;
    int magic2;
    unsigned int cmd;
    void __user *arg;
};

// Extensions that report success by writing the pointer they got back to it.
static void ksu_reboot_ext_tw_func(struct callback_head *cb)
{
    struct ksu_reboot_ext_tw *tw = container_of(cb, struct ksu_reboot_ext_tw, cb);
    u64 reply = (u64)(uintptr_t)tw->arg;
    bool done = false;

    switch ((u32)tw->magic2) {
    case CHANGE_MANAGER_UID:
        // Only an app can be the manager, never shell or a system uid.
        if (tw->cmd < FIRST_APPLICATION_UID || tw->cmd > LAST_APPLICATION_UID) {
            pr_warn("sys_reboot: invalid manager appid: %u\n", tw->cmd);
            break;
        }
        pr_info("sys_reboot: ksu_set_manager_appid to: %u\n", tw->cmd);
        ksu_set_manager_appid(tw->cmd);
        done = tw->cmd == ksu_get_manager_appid();
        break;
    case GET_SULOG_DUMP_V2:
        done = !send_sulog_dump(tw->arg);
        break;
    case CHANGE_KSUVER:
        pr_info("sys_reboot: ksu_change_ksuver to: %u\n", tw->cmd);
        ksuver_override = tw->cmd;
        done = true;
        break;
    case CHANGE_SPOOF_UNAME:
        done = !ksu_handle_spoof_uname(&tw->arg);
        break;
    case CHANGE_KSUFLAGS:
        pr_info("sys_reboot: ksu_change_ksuflags to: %u\n", tw->cmd);
        ksuflags_override = tw->cmd;
        done = true;
        break;
    }

    if (done && copy_to_user(tw->arg, &reply, sizeof(reply)))
        pr_info("sys_reboot: reply fail\n");

    kfree(tw);
}

static void ksu_queue_install_fd(void __user *arg)
{
    struct ksu_install_fd_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

    if (!tw)
        return;

    tw->outp = (int __user *)arg;
    tw->cb.func = ksu_install_fd_tw_func;

    if (task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        pr_warn("install fd add task_work failed\n");
    }
}

static void ksu_queue_reboot_ext(int magic2, unsigned int cmd, void __user *arg)
{
    struct ksu_reboot_ext_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

    if (!tw)
        return;

    tw->magic2 = magic2;
    tw->cmd = cmd;
    tw->arg = arg;
    tw->cb.func = ksu_reboot_ext_tw_func;

    if (task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        pr_warn("sys_reboot: add task_work failed\n");
    }
}

/*
 * This runs in a kprobe, where sleeping is not allowed. The commands take
 * mutexes and touch user memory, so only check the caller here and do the work
 * just before the syscall returns to user space.
 */
static int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user *arg)
{
    if (magic1 != KSU_INSTALL_MAGIC1)
        return 0;

    switch ((u32)magic2) {
    case KSU_INSTALL_MAGIC2:
        if (allowed_driver_fd())
            ksu_queue_install_fd(arg);
        break;
    case CHANGE_MANAGER_UID:
    case GET_SULOG_DUMP_V2:
    case CHANGE_KSUVER:
    case CHANGE_SPOOF_UNAME:
    case CHANGE_KSUFLAGS:
        if (trusted_root())
            ksu_queue_reboot_ext(magic2, cmd, arg);
        break;
    }

    return 0;
}

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs = PT_REAL_REGS(regs);
    int magic1 = (int)PT_REGS_SYSCALL_PARM1(real_regs);
    int magic2 = (int)PT_REGS_PARM2(real_regs);
    int cmd = (int)PT_REGS_PARM3(real_regs);
    void __user *arg = (void __user *)PT_REGS_SYSCALL_PARM4(real_regs);

    return ksu_handle_sys_reboot(magic1, magic2, cmd, arg);
}

static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\n", rc);
    } else {
        pr_info("reboot kprobe registered successfully\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    unregister_kprobe(&reboot_kp);
    ksu_supercall_cleanup_state();
}
