// The control plane is in the launcher's bootfs, never on a guest-writable disk.
int fl_hilog_boot(void *cfg, size_t capacity) {
    uint32_t offset, size;
    int rc = locate("data/hilog.bin", &offset, &size);
    if (rc == -2)
        return 0;
    if (rc || size != capacity || zx_vmo_read(guest_bootfs, cfg, offset, size))
        return -22;
    return 1;
}
