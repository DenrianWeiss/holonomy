// SPDX-License-Identifier: GPL-2.0-only
// Commercial ClientToRenderConnection one-way requests whose service
// checks the caller PID. This list excludes capture and policy requests.
static int rs_pid_code(unsigned code) {
    return code == 0 || code == 37 || code == 38 || code == 44 || code == 49154;
}

static int rs_pid_request(unsigned code, unsigned flags, const char *body, size_t size,
                          uint64_t offset_bytes, uint64_t first_offset) {
    static const char token[] = "ohos.rosen.ClientToRenderConnection";
    const size_t start = (12 + 2 * sizeof token + 3) & ~3UL;
    if (!code)
        return rs_commit_request(code, flags, body, size) != NULL;
    if (!(flags & 1) || (flags & 8) || !desktop_interface(body, size, token, sizeof token))
        return 0;
    switch (code) {
    case 37: // RegisterSurfaceBufferCallback(int32, uint64, remote object).
        return size == start + 36 && offset_bytes == 8 && first_offset == start + 12;
    case 38: // UnregisterSurfaceBufferCallback(int32, uint64).
        return size == start + 12 && !offset_bytes;
    case 44: // SetWindowContainer(node, bool).
        return size == start + 12 && !offset_bytes && rs_command_word(body + start + 8) <= 1;
    case 49154: // SetHardwareEnabled(node, bool, uint8, bool).
        return size == start + 20 && !offset_bytes && rs_command_word(body + start + 8) <= 1 &&
               rs_command_word(body + start + 12) <= UINT8_MAX &&
               rs_command_word(body + start + 16) <= 1;
    default:
        return 0;
    }
}
