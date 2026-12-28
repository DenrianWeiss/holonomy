// SPDX-License-Identifier: GPL-2.0-only
// Index by immutable devtmpfs registry slot, never by a guest-controlled path.
// All supervisors in this boot share the task VMO. Zero means use boot defaults.
#include "proc-table.h"
extern struct task_table *tasks;
_Static_assert(sizeof tasks->dev_attrs / sizeof *tasks->dev_attrs >= FL_BOOT_DEVICE_MAX, "registry capacity");
uint64_t guest_access_ids(int effective, unsigned *uid, unsigned *gid);
static struct dev_attrs *device_attr(const struct file *file) {
    if (!tasks || !file || (file->mode >> 12 != 2 && file->mode >> 12 != 8))
        return NULL;
#ifdef FL_NVE
    if (nve_node(file))
        return NULL;
#endif
    int index = boot_device_index(file);
    return index < 0 ? NULL : &tasks->dev_attrs[index];
}
static uint64_t default_device_owner(const struct file *f) {
    // System events must not inherit input-group access before init chown.
    return input_device(f) && strcmp(f->path, "/dev/hdf_kevent") ? (uint64_t)VI_INPUT_GID << 32 : 0;
}
static int dev_slot_view(struct dev_attrs *a, const struct file *file, struct file *view, uint64_t *ids) {
    if (!a)
        return 0;
    *view = *file;
    unsigned mode = atomic_load(&a->mode);
    if (mode)
        view->mode = mode;
    *ids = atomic_load(&a->owner);
    if (!*ids)
        *ids = default_device_owner(file);
    else
        --*ids;
    return 1;
}
static int device_view(const struct file *file, struct file *view, uint64_t *ids) {
    return dev_slot_view(device_attr(file), file, view, ids);
}
static int dev_slot_change(struct dev_attrs *a, const struct file *f, int chmod, unsigned first, unsigned second) {
    if (!a)
        return -ENOENT;
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    uint64_t old = atomic_load(&a->owner);
    do {
        uint64_t owner = old ? old - 1 : default_device_owner(f);
        unsigned u = owner, g = owner >> 32;
        if (chmod) {
            if (uid != u && !(caps & (1UL << 3)))
                return -EPERM;
            if (gid != g && !guest_supplementary_group(g) && !(caps & (1UL << 4)))
                first &= ~02000u;
            atomic_store(&a->mode, (f->mode & 0170000) | (first & 07777));
            return 0;
        }
        if (!(caps & 1) && (uid != u || (first != UINT32_MAX && first != u) ||
            (second != UINT32_MAX && second != g && second != gid && !guest_supplementary_group(second))))
            return -EPERM;
        if (first != UINT32_MAX)
            u = first;
        if (second != UINT32_MAX)
            g = second;
        owner = u | ((uint64_t)g << 32);
        if (atomic_compare_exchange_weak(&a->owner, &old, owner + 1))
            return 0;
    } while (1);
}
static int device_change(const struct file *f, int chmod, unsigned first, unsigned second) {
    return dev_slot_change(device_attr(f), f, chmod, first, second);
}
// Static bootfs nodes such as directories lack a device_attr() slot; use the
// same shared per-boot registry slot so mode/owner changes persist across forks.
static struct dev_attrs *boot_static_attr(const struct file *file) {
    if (!tasks || !file || !file->path)
        return NULL;
#if defined(FL_CORE_IMAGES) || defined(FL_USB_META_TEST)
    int usb = usb_file_id(file);
    if (usb >= 0)
        return &tasks->dev_attrs[FL_USB_META_START + usb];
#endif
    int index = boot_device_index(file);
    return index < 0 ? NULL : &tasks->dev_attrs[index];
}
static int boot_static_change(const struct file *file, int chmod, unsigned first, unsigned second) {
    return dev_slot_change(boot_static_attr(file), file, chmod, first, second);
}
static int boot_static_view(const struct file *file, struct file *view, uint64_t *ids) {
    return dev_slot_view(boot_static_attr(file), file, view, ids);
}
