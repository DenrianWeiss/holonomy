// SPDX-License-Identifier: GPL-2.0-only
// The five commercial fstabs mount /log before second-stage init. In
// the volatile build it is a separate tmpfs, never a claimed ext4 device.
// Publish early parents and sub-init directories before service fork. Image
// passwd/group and file_contexts supply the numeric IDs and labels.
static int boot_log_directories(void) {
    static const struct {
        const char *path, *label;
        unsigned mode, uid, gid;
    } roots[] = {
#ifndef FL_BOARD_LOG_VOLUME
        {"/log", "log_file", 0775, 0, 1000},
        {"/log/reliability", "log_file", 0750, 1201, 1007},
        // hiview.cfg creates these in the service child.
        {"/log/reliability/bbox", "log_file", 0740, 1201, 1007},
        {"/log/reliability/bbox/panic_log", "log_file", 0740, 1201, 1007},
        {"/log/charge_monitor", "log_file", 0775, 5001, 5001},
        {"/log/soh", "log_file", 0750, 0, 1000},
        {"/log/bms_log", "log_file", 0775, 5001, 5001},
        {"/log/updater", "log_updater_file", 0750, 0, 1000},
        {"/log/updater/quickfix", "log_quickfix_file", 0750, 0, 1000},
#endif
#ifndef FL_BOARD_DATA_VOLUME
        // /system/etc/init.cfg and file_contexts. Materialize the writable
        // mount root before init's restorecon, chown and first service fork.
        {"/data", "data_file", 0771, 1000, 1000},
        {"/data/data", "data_data_file", 0771, 1000, 1000},
        {"/data/data/hiai", "data_data_file", 0775, 7024, 7024},
#endif
        // audio_driver.cfg runs during init, before init.cfg's post-fs-data.
        {"/data/vendor", "data_vendor", 0771, 0, 0},
        {"/data/vendor/log", "data_vendor", 0755, 1000, 1007},
        {"/data/vendor/log/audio_logs", "data_vendor", 0775, 1041, 1041},
        {"/data/vendor/log/audio_logs/audio_hook", "data_vendor", 0775, 1041, 1041},
        {"/data/log", "data_log", 0775, 1000, 1007},
        {"/data/log/hiaudit", "data_log", 0770, 1201, 1007},
        {"/data/log/xpower", "data_log", 0755, 1201, 1000},
        {"/mnt/user", NULL, 0711, 0, 0},
        {"/mnt/user/0", NULL, 0711, 0, 0},
        {"/mnt/user/0/nosharefs", NULL, 0711, 0, 0},
        {"/mnt/user/0/nosharefs/docs", NULL, 0711, 0, 0},
        {"/mnt/data", NULL, 0755, 0, 0},
        {"/mnt/data/0", NULL, 0711, 0, 0},
        {"/mnt/data/0/media_fuse", NULL, 0711, 1008, 1008},
        {"/mnt/data/0/media_fuse/Photo", NULL, 0711, 1008, 1008},
        {"/mnt/data/0/hmdfs", NULL, 0711, 1006, 1006},
        {"/mnt/hmdfs", NULL, 0711, 0, 0},
        {"/mnt/hmdfs/0", NULL, 0711, 0, 0},
        {"/mnt/hmdfs/0/account", NULL, 0711, 0, 0},
        {"/mnt/hmdfs/0/non_account", NULL, 0711, 0, 0},
        {"/mnt/hmdfs/0/cloud", NULL, 0711, 0, 0},
        {"/mnt/share", NULL, 0711, 0, 0},
        {"/mnt/share/0", NULL, 0711, 0, 0},
    };
    const struct file *root = lookup("/log");
    const struct file *data = lookup("/data");
    if (!root || root->mode >> 12 != 4 || !data || data->mode >> 12 != 4)
        return 0;
    for (unsigned i = 0; i < sizeof roots / sizeof *roots; ++i) {
        const char *path = roots[i].path;
        const struct file *old = workspace(path, 0);
        if (!old && strcmp(path, "/log") && strcmp(path, "/data"))
            old = lookup_link(path);
        if (old) {
            if (old->mode >> 12 != 4)
                return -ENOTDIR;
            continue;
        }
        int rc = storage_parent(path);
        if (rc)
            return rc;
        struct file *dir = workspace_result(path, WS_METADATA, &rc);
        if (!dir)
            return rc;
        int index = param_index(dir);
        if (index < 0)
            return -EINVAL;
        struct hub_dir attr = {.mode = 0040000 | roots[i].mode,
            .uid = roots[i].uid, .gid = roots[i].gid};
        if (roots[i].label)
            snprintf(attr.label, sizeof attr.label, "u:object_r:%s:s0", roots[i].label);
        dir->mode = attr.mode;
        params[index].uid = attr.uid;
        params[index].gid = attr.gid;
        strcpy(params[index].label, attr.label);
        rc = hub_directory_update(path, &attr);
        if (rc)
            return rc;
    }
    return 0;
}
