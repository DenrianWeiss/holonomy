// SPDX-License-Identifier: GPL-2.0-only
// Included by service-ta.inc after the AccountMgr persistent backend sources.
static TEEC_Result account_time(TEEC_Operation *op) {
    struct fl_grant_time result = {0};
    if (!op || op->paramTypes != 0x61 ||
        op->params[1].tmpref.size != sizeof result || !op->params[1].tmpref.buffer)
        return TEEC_ERROR_BAD_PARAMETERS;
    TEEC_Value in = op->params[0].value;
    if (!in.b || in.b > INT32_MAX)
        return TEEC_ERROR_BAD_PARAMETERS;
    // Same clock domain as the guest's CLOCK_BOOTTIME. Never trust wall time
    // supplied through the private-device synchronization ioctl.
#ifdef __Fuchsia__
    int64_t now = zx_clock_get_monotonic() / 1000000000;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return TEEC_ERROR_SECURITY;
    int64_t now = ts.tv_sec;
#endif
    if (now < in.a || now > UINT32_MAX)
        return TEEC_ERROR_SECURITY;
    uint32_t elapsed = (uint32_t)now - in.a;
    if (elapsed <= in.b) {
        result.effective = 1;
        result.remaining = in.b - elapsed;
    }
    memcpy(op->params[1].tmpref.buffer, &result, sizeof result);
    return TEEC_SUCCESS;
}

static TEEC_Result account_dispatch(uint32_t cmd, TEEC_Operation *op) {
    if (cmd == FL_ACCOUNT_TIME)
        return account_time(op);
    return fl_account_qemu_dispatch(cmd, op);
}
