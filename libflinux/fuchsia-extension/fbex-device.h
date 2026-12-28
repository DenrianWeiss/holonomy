// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// FBEX::IsFBEXSupported reads the boot device name without trimming it,
// then resolves the version attribute with realpath. This is the simulated
// platform device for the application-key worker only, never a board ID.
static const struct file *fbex_device_file(const char *path) {
    static const unsigned char name[] = "fl-fbex", version[] = "3\n";
    static const struct file nodes[] = {
        {"/proc/bootdevice", NULL, 0, 0040555},
        {"/proc/bootdevice/name", name, sizeof name - 1, 0100444},
        {"/sys/devices", NULL, 0, 0040555},
        {"/sys/devices/platform", NULL, 0, 0040555},
        {"/sys/devices/platform/fl-fbex", NULL, 0, 0040555},
        {"/sys/devices/platform/fl-fbex/ufs_inline_stat", version, sizeof version - 1, 0100444},
    };
    if (strncmp(path, "/proc/bootdevice", 16) && strncmp(path, "/sys/devices", 12))
        return NULL;
    for (unsigned i = 0; i < sizeof nodes / sizeof nodes[0]; ++i)
        if (!strcmp(path, nodes[i].path))
            return binder_el5_appkey() && !fbex_access() && !hub_fscrypt(FL_CRYPT_READY, NULL)
                   ? &nodes[i] : NULL;
    return NULL;
}
