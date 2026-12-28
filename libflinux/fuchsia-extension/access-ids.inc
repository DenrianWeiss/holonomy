// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 fs/open.c access_override_creds(). Select credentials without
// changing process or thread state. The caller holds the guest gate.
uint64_t guest_access_ids(int effective, unsigned *uid, unsigned *gid);
uint64_t guest_access_ids(int effective, unsigned *uid, unsigned *gid) {
    *uid = effective ? cred.uid : cred.ruid;
    *gid = effective ? cred.gid : cred.rgid;
    if (effective || (cred.bits & FL_SEC_NO_SETUID_FIXUP))
        return cred.effective;
    return *uid ? 0 : cred.allowed;
}
