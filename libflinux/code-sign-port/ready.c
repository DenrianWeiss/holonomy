// SPDX-License-Identifier: GPL-2.0-only
// Included in code_sign_misc.c. All four callbacks must be the actual
// common_modules providers. Never infer readiness from an exported name.
extern typeof(lvh_probe_fl_oh_code_sign_verify_certchain_lhck) code_sign_verify_certchain_message;
static bool fl_bound(struct lite_vendor_hook *slot, void *expected)
{
    struct __lvh_func *funcs = READ_ONCE(slot->funcs);
    return funcs && !funcs->has_data && funcs->func == expected;
}
#define FL_BOUND(name) fl_bound(&__lvh_fl_oh_code_sign_##name##_lhck, code_sign_##name)
int fl_code_sign_ready(void)
{
    return fl_bound(&__lvh_fl_oh_code_sign_verify_certchain_lhck,
                    code_sign_verify_certchain_message) &&
           FL_BOUND(check_descriptor) &&
           FL_BOUND(before_measurement) && FL_BOUND(after_measurement);
}

// The same build prepares transition table slots for vendor policy v31.
int fl_code_sign_policy_v31(void)
{
    return fl_code_sign_ready();
}
