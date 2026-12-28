#include <linux/capability.h>
#include <linux/types.h>
#include <linux/user_namespace.h>

#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"
#include "util.h"
#include "objsec.h"

bool only_manager(void)
{
    return is_manager();
}

bool only_root(void)
{
    return current_uid().val == 0;
}

/*
 * uid 0 alone does not mean full root: system daemons run as uid 0 in confined
 * domains, and a root profile can hand out uid 0 with few capabilities or
 * another domain. Calls that change the driver, or that reveal kernel
 * addresses, would let such a process lift its own limits. ksud and modules run
 * in the ksu domain. The preinit runner asks before the policy is loaded, when
 * it still has an initial SID.
 */
bool trusted_root(void)
{
    u32 sid;

    if (current_uid().val != 0 || !ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN))
        return false;

    if (is_ksu_domain() || is_init(current_cred()))
        return true;

    sid = current_sid();
    return sid == SECINITSID_KERNEL || sid == SECINITSID_INIT;
}

bool manager_or_trusted_root(void)
{
    return is_manager() || trusted_root();
}

/* Who may get a driver fd through sys_reboot. Every call checks again. */
bool allowed_driver_fd(void)
{
    return current_uid().val == 0 || allowed_for_su();
}

bool require_load_policy_perm(void)
{
    return trusted_root() &&
           ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY,
                                   NULL) == 0;
}

bool manager_or_root(void)
{
    return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
    return true;
}

bool allowed_for_su(void)
{
    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);
}
