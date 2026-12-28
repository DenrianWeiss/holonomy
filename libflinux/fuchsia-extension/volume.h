// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

// Single-owner service on the kernel initialization thread. The supervisor
// supplies fresh ram0 (install) and, on fscrypt kernels, ram1 (private).
int fl_volume_mount(void *kernel, const unsigned char *image, size_t size);
int fl_volume_unmount(void);
void fl_volume_finish_worker(void);
#ifdef FL_FSCRYPT_PROBE
// Isolated ram1 only. No key, path, descriptor or ioctl supplied by a guest.
#ifdef FL_FSCRYPT_RESTART
enum { FL_FSCRYPT_TEST_BLOCKS = 8192 };
int fl_volume_fscrypt_restart(void *kernel, int *restore, const uint8_t uuid[16]);
int fl_volume_fscrypt_save(void);
#else
int fl_volume_fscrypt_probe(void *kernel);
#endif
#elif defined(FL_FSCRYPT_RESTART)
#error "FL_FSCRYPT_RESTART requires FL_FSCRYPT_PROBE"
#endif
// Supervisor-only, serialized on the volume thread. The provider must
// validate the leaf against its configured issuer and own signing key.
struct fl_local_signer;
int fl_volume_local_prepare(uint32_t user, struct fl_local_signer *provider,
                            int (*unlocked)(void *, uint32_t), void *context,
                            const unsigned char *der, size_t len);
int fl_volume_local_reset(void);
// 1 exclusive create, 2 write, 3 read, 4 fsync, 5 kstat (160 bytes), 6 unlink.
// 7 measure fs-verity, returning the Linux digest header and up to 64 bytes.
// The caller supplies the whole output structure. No guest pointer is used.
struct fl_volume_digest {
    uint16_t algorithm, size;
    uint8_t bytes[64];
};
// 8 enable fs-verity. Fixed-size wire input with salt followed immediately
// by the complete signature. Do not truncate either field to make it fit.
struct fl_volume_enable {
    uint32_t version, algorithm, block_size, salt_size, sig_size;
    unsigned char data[4000];
};
static inline int fl_volume_enable_fits(uint32_t salt, uint32_t sig) {
    return salt <= 32 && sig <= sizeof(((struct fl_volume_enable *)0)->data) - salt;
}
// 9 read ext4 file flags (one uint32_t).
// 10 native code signing. 11 read the fs-verity keyring listing only.
#define FL_PROC_LINE 192u
// 12 read require_signatures. 13 enforce it and read it back. Both
// return two bytes of kernel text. Neither accepts guest input bytes.
// 14 open code_sign (offset is access mode), 15 close. No payload.
// 21 immutable ARM64 new_utsname snapshot of the running liblinux.
struct fl_utsname {
    char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
};
_Static_assert(sizeof(struct fl_utsname) == 390, "Linux new_utsname ABI");
// 27 ext4 space available to writers in bytes (id 1, offset 0, uint64_t).
// 30 create labeled directory, 31 retire directory, 32 read directory label.
// 33 set security.selinux on an existing file. Offset is the Linux xattr
// flags (0, XATTR_CREATE or XATTR_REPLACE). Input includes a final NUL.
// 34 get security.selinux on that file, offset 0. Like 32, returns the
// actual xattr length or a negative errno. The caller provides capacity.
#define FL_VOLUME_LABEL_MAX 256u
#define FL_VOLUME_FILE_SETLABEL 33u
#define FL_VOLUME_FILE_GETLABEL 34u
// 36 replace a directory label on its existing inode. Both labels include
// their terminating NUL. Offset 1 is a conditional undo after an ambiguous
// RPC result. Never overwrite an unrelated third label.
#define FL_VOLUME_DIRECTORY_RELABEL 36u
struct fl_directory_labels {
    char old[FL_VOLUME_LABEL_MAX], target[FL_VOLUME_LABEL_MAX];
};
// 37 verifies the expected label of a private directory without changing
// its policy. Zero means no policy, -EEXIST means a policy is installed,
// -ESTALE means a label mismatch and -EOPNOTSUPP means no private volume.
#define FL_VOLUME_DIRECTORY_INSPECT 37u
#define FL_VOLUME_APP_POLICY 39u
struct fl_app_policy {
    uint64_t publisher;
    uint32_t user, owner, kind;
    uint8_t id[8];
    char label[256], component[256];
    uint32_t verify_only; // Require the same live binding and read native policy without setting it.
};
// IDs are internal nonzero object numbers, never guest-supplied paths.
long fl_volume_io(unsigned op, uint64_t id, uint64_t offset, void *buf, size_t len);
void fl_volume_prepare_writeback(uint64_t end);
// Local only. Return 1 with the range writeback result (including errors),
// or 0 when the caller must fall back to a full fsync.
int fl_volume_writeback_window(uint64_t id, uint64_t end, long *result);
