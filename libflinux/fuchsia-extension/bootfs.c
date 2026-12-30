// Exact ramdisk contents and a read-only extent index for the SDK volumes.
#include "guest.h"
#ifdef FL_CORE_LAUNCH
#include "device.h"
#include <stdio.h>
#endif
#ifdef FL_NVE
#include "../nve-driver/oeminfo.h"
#endif
#include <liblinux/rtc.h>
#include <stdlib.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
#ifdef FL_CORE_LAUNCH
#include "../virtio-block/package-audit.h"
#endif
struct extent {
    uint32_t logical, physical, blocks;
};
struct entry {
    char name[512];
    uint64_t offset, length;
    uint32_t mode, ranges;
};
struct header {
    char magic[8];
    uint64_t count, epoch;
    struct entry index[];
};
#include "bootfs-lookup.inc"
_Static_assert(sizeof(struct entry) == 536, "wrong guest file ABI");
static struct tree early, system_root, *active;
static struct file virt_fstab;
static uint32_t install_grace_ms;
uint32_t fl_board_install_grace(void) { return install_grace_ms; }
const struct file *files;
size_t file_count;
#include "../virtio-block/package-shards.h"
zx_handle_t guest_bootfs, guest_volume, guest_packages[FL_PACKAGE_HANDLES];
unsigned *package_leases;
int package_map_leases(void) {
    uintptr_t addr;
    int rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                         0, guest_packages[FL_PACKAGE_VMOS], 0, 4096, &addr);
    if (!rc)
        package_leases = (unsigned *)addr;
    return rc;
}
static zx_handle_t rom_backing(zx_handle_t source, uint64_t disk) {
    if (source != guest_volume || !guest_packages[0])
        return source;
    return guest_packages[FL_ARCHIVE_SHARDS + rom_stripe(disk)];
}
static zx_handle_t extent_source(const struct entry *r) {
    if (guest_packages[0] && (r->mode >> 12) == 8) {
        const char *ext = strrchr(r->name, '.');
        if (ext && (!strcmp(ext, ".hap") || !strcmp(ext, ".hsp")))
            return guest_packages[package_shard(r->offset)];
    }
    return guest_volume;
}
static int unpack(uint32_t offset, uint32_t size, struct tree *tree) {
    uintptr_t base;
    if (size < sizeof(struct header) || offset % 4096 ||
        zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, guest_bootfs, offset, size, &base))
        return -1;
    const struct header *h = (const void *)base;
    if (memcmp(h->magic, "FLROM002", 8) || h->count > (size - sizeof *h) / sizeof(struct entry) ||
        h->count > 131072 || h->epoch > 9000000000UL)
        return -1;
    struct file *items = calloc(h->count + 1, sizeof *items);
    if (!items)
        return -1;
    for (size_t i = 0; i < h->count; i++) {
        const struct entry *r = h->index + i;
        uint64_t bytes = r->ranges ? (r->ranges - 1UL) * sizeof(struct extent) : r->length;
        if (!memchr(r->name, 0, sizeof r->name) || r->name[0] != '/' || r->offset > size ||
            bytes > size - r->offset || r->offset < sizeof *h + h->count * sizeof *r ||
            (i && strcmp(items[i - 1].path, r->name) >= 0))
            return -1;
#ifdef FL_CORE_LAUNCH
        if (tree == &system_root && r->ranges > 1 && r->length >= (1u << 20) &&
            (r->mode >> 12) == 8) {
            if (extent_source(r) != guest_volume) {
                for (unsigned j = 0; j < r->ranges - 1; ++j) {
                    struct extent e;
                    memcpy(&e, (const char *)h + r->offset + j * sizeof e, sizeof e);
                    if (!strcmp(strrchr(r->name, '.'), ".hap"))
                        audit_register(package_shard(r->offset), e.physical, e.blocks,
                                       e.logical, r->length);
                    pager_package_range(package_shard(r->offset), (uint64_t)e.physical << 12,
                                        (uint64_t)e.blocks << 12);
                }
            }
        }
#endif
        items[i] =
            (struct file){r->name, r->ranges ? NULL : (const unsigned char *)(base + r->offset),
                          r->length, r->mode};
    }
    tree->header = h;
    tree->nodes = items;
    return 0;
}
static int locate(const char *wanted, uint32_t *offset, uint32_t *size) {
    uint32_t header[4];
    uint64_t bytes;
    if (zx_vmo_get_size(guest_bootfs, &bytes) || bytes < sizeof header ||
        zx_vmo_read(guest_bootfs, header, 0, sizeof header) || header[0] != 0xa56d3ff9 ||
        header[1] > bytes - sizeof header)
        return -1;
    for (uint64_t p = 16, end = 16UL + header[1]; p + 12 <= end;) {
        uint32_t dir[3];
        if (zx_vmo_read(guest_bootfs, dir, p, sizeof dir) || !dir[0] || dir[0] > end - p - 12)
            return -1;
        if (dir[0] == strlen(wanted) + 1 && dir[0] <= 64) {
            char name[64];
            if (zx_vmo_read(guest_bootfs, name, p + 12, dir[0]))
                return -1;
            if (!memcmp(name, wanted, dir[0])) {
                if (dir[2] > bytes || dir[1] > bytes - dir[2])
                    return -1;
                *offset = dir[2];
                *size = dir[1];
                return 0;
            }
        }
        p += (12UL + dir[0] + 3) & ~3UL;
    }
    return -2;
}
static int open_index(const char *wanted, struct tree *tree) {
    uint32_t offset, size;
    return locate(wanted, &offset, &size) ? -1 : unpack(offset, size, tree);
}
#ifndef FL_CORE_LAUNCH
#include "hilog-boot.inc"
// The optional QEMU selector lives in bootfs, outside the commercial index.
int guest_graphics_profile(void) {
    uint32_t offset, size;
    char value;
    int rc = locate("data/graphics-api.bin", &offset, &size);
    if (rc == -2)
        return 0;
    if (rc || size != 1 || zx_vmo_read(guest_bootfs, &value, offset, 1) || value != '0')
        return -22;
    return seed_graphics_gl();
}
#endif
void switch_root(void) {
    active = &system_root;
    files = active->nodes;
    file_count = active->header->count;
}
#ifdef FL_CORE_LAUNCH
// Boot configuration is outside the commercial filesystem and guest RPC.
int fl_boot_hw_args(char *buf, size_t capacity) {
    uint32_t offset, size;
    int rc = locate("data/hw-boot-args", &offset, &size);
    if (rc == -2)
        return 0;
    if (rc || !size || size >= capacity || zx_vmo_read(guest_bootfs, buf, offset, size))
        return -22;
    return (int)size;
}
int fl_boot_dev_ca(unsigned char *der, size_t capacity) {
    uint32_t offset, size;
    int rc = locate("data/dev-verity.der", &offset, &size);
    if (rc == -2)
        return 0;
    if (rc || !size || size > capacity || zx_vmo_read(guest_bootfs, der, offset, size))
        return -22;
    return (int)size;
}
int mount_guest_images(uint32_t bootfs, uint32_t volume) {
    guest_bootfs = bootfs;
    guest_volume = volume;
#else
int map_guest_files(void) {
    guest_bootfs = zx_take_startup_handle(PA_HND(PA_USER0, 1));
    guest_volume = zx_take_startup_handle(PA_HND(PA_USER0, 2));
#ifdef FL_CORE_IMAGES
    zx_handle_t bundle = zx_take_startup_handle(PA_HND(PA_USER0, FL_PACKAGE_SLOT));
    if (bundle) {
        unsigned count = 0;
        int rc = zx_channel_read(bundle, 0, NULL, guest_packages, 0, FL_PACKAGE_HANDLES, NULL, &count);
        zx_handle_close(bundle);
        if (rc || count != FL_PACKAGE_HANDLES || package_map_leases()) {
            zx_handle_close_many(guest_packages, count);
            return -1;
        }
    }
#endif
#endif
    if (!guest_volume || open_index("data/harmony.ram", &early) ||
        open_index("data/harmony.root", &system_root))
        return -1;
    // QEMU injects a single boot timestamp shared across fork and exec.
    // Standalone bundles without it retain the original index epoch.
    uint64_t epoch = system_root.header->epoch;
    uint32_t offset, size;
    int rc = locate("data/rtc.bin", &offset, &size);
    if (rc != -2 && (rc || size != sizeof epoch ||
                     zx_vmo_read(guest_bootfs, &epoch, offset, size)))
        return -1;
    if (fl_rtc_bind_epoch(epoch))
        return -1;
    // Trusted board selector, separate from the signed OTA and guest files.
    rc = locate("data/qemu-virt.bin", &offset, &size);
    char version;
    if (rc != -2 && (rc || size != 1 || zx_vmo_read(guest_bootfs, &version, offset, 1) ||
                     attach_virt_board(&system_root, version)))
        return -1;
    if (!rc) {
        rc = locate("data/qemu-install.bin", &offset, &size);
        if (rc != -2 && (rc || size != sizeof install_grace_ms ||
            zx_vmo_read(guest_bootfs,&install_grace_ms,offset,size) || install_grace_ms > 180000))
            return -1;
    }
    // Only the QEMU harness provisions this board configuration. Keep
    // the OTA index and its mapped pages immutable, including on fork.
    rc = locate("data/virt-fstab.KirinX90", &offset, &size);
    if (!rc) {
        const struct file *orig = find(&system_root, "/vendor/etc/fstab.KirinX90");
        uintptr_t data;
        if (!orig || orig->mode >> 12 != 8 || !size || size > 65536 ||
            zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, guest_bootfs, offset, size, &data))
            return -1;
        virt_fstab = (struct file){orig->path, (const unsigned char *)data, size, orig->mode};
    } else if (rc != -2)
        return -1;
    active = &early;
    files = active->nodes;
    file_count = active->header->count;
    return 0;
}
const struct file *guest_board_child(const char *dir) {
    return active && active->board && !strcmp(dir, FL_BOARD_DIR) ? active->board : NULL;
}
static int extent_map(struct tree *t, size_t i) {
    struct file *f = t->nodes + i;
    if (__atomic_load_n(&f->data, __ATOMIC_ACQUIRE) || !f->size)
        return 0;
    if (f->size > (1UL << 32))
        return -1;
    const struct entry *r = t->header->index + i;
    const struct extent *ranges = (const void *)((uintptr_t)t->header + r->offset);
    size_t pages = (f->size + 4095) / 4096;
    uintptr_t base;
    zx_handle_t region;
    if (zx_vmar_allocate(zx_vmar_root_self(), ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_SPECIFIC, 0,
                         pages * 4096, &region, &base))
        return -1;
    size_t cursor = 0;
    zx_handle_t source = extent_source(r);
    for (unsigned j = 0; j < r->ranges; j++) {
        size_t start = j + 1 == r->ranges ? pages : ranges[j].logical;
        if (start < cursor || start > pages)
            goto fail;
        uintptr_t address;
        if (start > cursor) {
            zx_handle_t zero;
            if (zx_vmo_create((start - cursor) * 4096, 0, &zero))
                goto fail;
            int status = zx_vmar_map(region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ, cursor * 4096, zero,
                                     0, (start - cursor) * 4096, &address);
            zx_handle_close(zero);
            if (status)
                goto fail;
        }
        if (start == pages)
            break;
        size_t count = ranges[j].blocks;
        if (!count || count > pages - start ||
            zx_vmar_map(region, ZX_VM_SPECIFIC | ZX_VM_PERM_READ, start * 4096,
                        rom_backing(source, 4096UL * ranges[j].physical),
                        4096UL * ranges[j].physical, count * 4096, &address))
            goto fail;
        cursor = start + count;
    }
    // The policy reader consumes the whole image. Install resident PTEs
    // in this supervisor without forcing IO or changing guest mappings.
    if (!strcmp(r->name, "/vendor/etc/selinux/prebuild_sepolicy/policy.31"))
        (void)zx_vmar_op_range(region, ZX_VMAR_OP_MAP_RANGE, base, pages * 4096, NULL, 0);
    // Concurrent immutable lookups can fault in the same row. Publish
    // exactly one finished mapping and discard any redundant reservation.
    const unsigned char *empty = NULL;
    if (!__atomic_compare_exchange_n(&f->data, &empty, (const unsigned char *)base, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        zx_vmar_destroy(region);
    zx_handle_close(region);
    return 0;
fail:
    zx_vmar_destroy(region);
    zx_handle_close(region);
    return -1;
}
#include "dma-heaps.h"
#include "panel-sysfs.h"
#include "power-sysfs.h"
#include <threads.h>
#ifdef FL_CORE_IMAGES
#include "extra-dev.h"
#include "input-tree.h"
#endif
#include "bbox.h"
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
#include "cpu-sysfs.h"
_Static_assert(ZX_CPU_SET_MAX_CPUS <= FL_SYS_CPU_MAX, "cpu registry capacity");
_Static_assert(FL_BOOT_DEVICE_MAX + FL_CPU_ROWS <= FL_USB_META_START, "cpu metadata capacity");
static struct fl_cpu_tree cpu_tree;
static once_flag cpu_once = ONCE_FLAG_INIT;
static void index_cpu_tree(void) {
    fl_cpu_tree_init(&cpu_tree, zx_system_get_num_cpus());
}
const struct file *boot_cpu_devices(size_t *count) {
    call_once(&cpu_once, index_cpu_tree);
    *count = cpu_tree.count;
    return cpu_tree.rows;
}
#endif
#define VX_TABLES_MACRO_ONLY
#include "vx-tables.h"
#include "devfreq-sysfs.h"
static const struct file devices[] = {
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    {FL_BBOX_NODE, NULL, 0, 0020600},
    {"/sys/devices/virtual/bbox", NULL, 0, 0040555},
    {"/sys/devices/virtual/bbox/bbox", NULL, 0, 0040555},
    {FL_BBOX_SYS, (const unsigned char *)FL_BBOX_DEV, sizeof FL_BBOX_DEV - 1, 0100444},
#define PANEL_DIR(path) {path, NULL, 0, 0040755},
#define PANEL_RO(path) {path, NULL, 4096, 0100444},
#define PANEL_RW(path) {path, NULL, 4096, 0100644},
#define PANEL_RWW(path) {path, NULL, 4096, 0100666},
    FL_PANEL_PATHS(PANEL_DIR,PANEL_RO,PANEL_RW)
    FL_POWER_PATHS(PANEL_DIR,PANEL_RO,PANEL_RW)
    FL_DEVFREQ_PATHS(PANEL_DIR,PANEL_RO,PANEL_RWW,PANEL_RWW)
#undef PANEL_RWW
#undef PANEL_DIR
#undef PANEL_RO
#undef PANEL_RW
#endif
    {"/dev/dma_heap", NULL, 0, 0040755},
#define HEAP_DEVICE(path) {path, NULL, 0, 0020666},
    FL_DMA_HEAPS(HEAP_DEVICE)
#undef HEAP_DEVICE
    {"/dev/console", NULL, 0, 0020600},
    {"/dev/pts", NULL, 0, 0040755},
    {"/dev/unix", NULL, 0, 0040755},
    {"/dev/unix/socket", NULL, 0, 0040755},
    {"/sys/kernel", NULL, 0, 0040555},
    {"/sys/fs", NULL, 0, 0040755},
    {"/sys/fs/cgroup", NULL, 0, 0040755},
    {"/sys/fs/bpf", NULL, 0, 0040755},
    {"/sys/fs/pstore", NULL, 0, 0040755},
    {"/sys/kernel/tracing", NULL, 0, 0040755},
#ifdef FL_NVE
    {"/dev/nve0", NULL, 0, 0020600},
    {"/dev/block", NULL, 0, 0040755},
    {"/dev/block/by-name", NULL, 0, 0040755},
    {"/dev/block/bootdevice", NULL, 0, 0040755},
    {"/dev/block/bootdevice/by-name", NULL, 0, 0040755},
    {FL_OEMINFO_PATH, NULL, 0, 0060660},
    {FL_OEMINFO_BOOT_PATH, NULL, 0, 0060660},
#else
    {"/dev/block", NULL, 0, 0040755},
    {"/dev/block/by-name", NULL, 0, 0040755},
#endif
    {"/dev/ram2", NULL, 0, 0060660},
    {"/sec_storage", NULL, 0, 0040700},
    {"/dev/nor_agent0", NULL, 0, 0020660},
    {"/dev/hicrypto", NULL, 0, 0020660},
    {"/dev/binder", NULL, 0, 0020666},
    {"/dev/kmsg", NULL, 0, 0020666},
    {"/dev/access_token_id", NULL, 0, 0020666},
    {"/dev/zero", NULL, 0, 0020666},
    {"/dev/null", NULL, 0, 0020666},
    {"/dev/random", NULL, 0, 0020666},
    {"/dev/urandom", NULL, 0, 0020666},
    FL_VDEV_BOOT_ROWS,
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
    FL_EXTRA_DEVS
    VI_ROOTS
    {"/dev/input", NULL, 0, 0040755},
    {"/dev/input/event0", NULL, 0, 0020660},
    FL_EXTRA_INPUT(1)
    VI_NODE("0","64")
    {"/dev/input/event1", NULL, 0, 0020660},
    FL_EXTRA_INPUT(2)
    VI_NODE("1","65")
    {"/dev/input/event2", NULL, 0, 0020660},
    FL_EXTRA_INPUT(3)
    VI_NODE("2","66")
#endif
    {0}};
_Static_assert(sizeof devices / sizeof *devices - 1 <= FL_BOOT_DEVICE_MAX, "device metadata slots");
int boot_device_index(const struct file *f) {
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    uintptr_t cpu = (uintptr_t)f - (uintptr_t)cpu_tree.rows;
    if (cpu < sizeof cpu_tree.rows && !(cpu % sizeof *f) && cpu / sizeof *f < cpu_tree.count)
        return FL_BOOT_DEVICE_MAX + cpu / sizeof *f;
#endif
    uintptr_t off = (uintptr_t)f - (uintptr_t)devices;
    if (off >= sizeof devices - sizeof *devices || off % sizeof *devices)
        return -1;
    return off / sizeof *devices;
}
const struct file *boot_sys_devices(size_t *count) {
    // sysfs entries precede the dynamic input tail. Reading a sysfs directory
    // does not require an input hub RPC, even when evdev hotplug is enabled.
    *count = sizeof devices / sizeof devices[0] - 1;
    return devices;
}
const struct file *boot_devices(size_t *count) {
    *count = sizeof devices / sizeof devices[0] - 1;
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
    extern unsigned input_available(void);
    unsigned n = input_available();
    *count -= (2 + VI_ROWS(VI_NODE("0","64"))) * (3 - n);
    if (!n)
        *count -= 1 + VI_ROWS(VI_ROOTS);
#endif
    return devices;
}
static const struct file proc_nodes[] = {
#define PROC(path, s)                                                                              \
    { path, (const unsigned char *)s, sizeof(s) - 1, 0100444 }
    PROC("/proc/filesystems",
#ifdef FL_CORE_IMAGES
                              "nodev\tfunctionfs\n"
#endif
                              "nodev\tsysfs\nnodev\tproc\nnodev\tdevpts\nnodev\ttmpfs\n"
                              "nodev\tconfigfs\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tbpf\n"
                              "nodev\ttracefs\nnodev\tdebugfs\nnodev\tpstore\nnodev\tromfs\n"
                              "nodev\tselinuxfs\n"),
    PROC("/proc/mounts", "selinuxfs /sys/fs/selinux selinuxfs rw 0 0\n"),
#ifndef FL_CORE_IMAGES
    // Integrated guests read FL_P_CMDLINE via proc_extra_path and the volume hub.
    PROC("/proc/cmdline",
         "console=ttyAMA0 ohos.boot.uapp_ctx.auth_role=0 ohos.boot.uapp_ctx.match_nonce=1\n"),
#endif
    {0}};
#ifdef FL_CORE_LAUNCH
// Keep the system mount stable while kernel workers and PID 1 read both images.
const struct file *lookup_initrd(const char *path) { return resolve(&early, path, 1); }
const struct file *lookup_initrd_link(const char *path) { return resolve(&early, path, 0); }
#endif
// Stable inode addresses and cookies, independent of lookup order. Do not
// scan the whole sysfs registry for every linker and package-manager probe.
enum { DEVICE_BUCKETS = FL_BOOT_DEVICE_MAX * 2 };
static uint16_t device_index[DEVICE_BUCKETS];
static once_flag device_once = ONCE_FLAG_INIT;
static unsigned device_bucket(const char *p) {
    unsigned key = 2166136261u;
    while (*p)
        key = (key ^ (unsigned char)*p++) * 16777619u;
    return key % DEVICE_BUCKETS;
}
static void index_boot_devices(void) {
    for (unsigned i = 0; devices[i].path; ++i) {
        unsigned j = device_bucket(devices[i].path);
        while (device_index[j])
            j = (j + 1) % DEVICE_BUCKETS;
        device_index[j] = i + 1;
    }
}
static const struct file *find_device(const char *name) {
    if (strncmp(name, "/dev/", 5) && strncmp(name, "/sys/", 5))
        return NULL;
    // Vendor init changes ownership through the device path, whereas
    // composer uses the class path. Both must select the same inode.
    static const char *const phys_names[] = {
        "/sys/devices/virtual/graphics/fb0", "/sys/devices/virtual/graphics/dpu_res"
    };
    static const char *const log_names[] = {
        "/sys/class/graphics/fb0", "/sys/class/graphics/dpu_res"
    };
    char alias[128];
    for (unsigned p = 0; p < sizeof phys_names / sizeof *phys_names; ++p) {
        size_t plen = strlen(phys_names[p]), llen = strlen(log_names[p]);
        if (!strncmp(name, phys_names[p], plen) && (!name[plen] || name[plen] == '/')) {
            const char *suffix = name + plen;
            size_t n = strlen(suffix);
            if (n > sizeof alias - llen - 1)
                return NULL;
            memcpy(alias, log_names[p], llen);
            memcpy(alias + llen, suffix, n + 1);
            name = alias;
            break;
        }
    }
    call_once(&device_once, index_boot_devices);
    for (unsigned i = device_bucket(name); device_index[i]; i = (i + 1) % DEVICE_BUCKETS) {
        const struct file *f = devices + device_index[i] - 1;
        if (!strcmp(name, f->path))
            return f;
    }
    return NULL;
}
static const struct file *boot_lookup(const char *name, int follow) {
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    if (!strncmp(name, FL_CPU_ROOT "/", sizeof FL_CPU_ROOT)) {
        call_once(&cpu_once, index_cpu_tree);
        const struct file *node = fl_cpu_find(&cpu_tree, name + sizeof FL_CPU_ROOT);
        if (node)
            return node;
    }
#endif
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
    char vi_path[512];
    if (!strncmp(name, VI_CLASS "/", sizeof VI_CLASS) ||
        !strncmp(name, "/sys/dev/char/13:", sizeof "/sys/dev/char/13:" - 1) ||
        !strncmp(name, VI_SYS "/", sizeof VI_SYS)) {
        // Follow intermediate class, character-device and parent links even
        // when lstat/readlink requires the final component itself.
        size_t len = strlen(name);
        if (len >= sizeof vi_path)
            return NULL;
        memcpy(vi_path, name, len+1);
        name = vi_path;
        for (unsigned depth = 0; depth < 40; ++depth) {
            char *end = vi_path + 4;
            int changed = 0;
            while (*end) {
                ++end;
                while (*end && *end != '/') ++end;
                if (!*end && !follow) break;
                char saved = *end;
                *end = 0;
                const struct file *link = find_device(vi_path);
                *end = saved;
                if (!link || link->mode >> 12 != 10) continue;
                if (vi_resolve_link(vi_path, end, link)) return NULL;
                changed = 1;
                break;
            }
            if (!changed) break;
        }
    }
#endif
    const struct file *f = find_device(name);
    if (f) {
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
        size_t count;
        boot_devices(&count);
        if (f >= devices + count)
            return NULL;
#endif
        return f;
    }
    if (follow && !strncmp(name, "/proc/", 6))
        for (f = proc_nodes; f->path; ++f)
            if (!strcmp(name, f->path))
                return f;
    if (active == &system_root && virt_fstab.path && !strcmp(name, virt_fstab.path))
        return &virt_fstab;
    return resolve(active, name, follow);
}
const struct file *lookup(const char *name) { return boot_lookup(name, 1); }
const struct file *lookup_link(const char *name) { return boot_lookup(name, 0); }
const struct file *vendor_policy(void) {
    return resolve(&system_root, "/vendor/etc/selinux/prebuild_sepolicy/policy.31", 1);
}

// Slice only complete pages within a single extent. This lets executables
// share clean read-only library pages without exposing neighboring files.
static const struct entry *volume_entry(const struct file *file) {
    uintptr_t start = (uintptr_t)system_root.nodes, p = (uintptr_t)file;
    if (!system_root.header || !start || p < start || (p - start) % sizeof *file ||
        (p - start) / sizeof *file >= system_root.header->count)
        return NULL;
    return system_root.header->index + (p - start) / sizeof *file;
}
// Binder row numbers have meaning only within the same immutable index.
unsigned guest_rom_image(void) { return active == &system_root ? 2 : active == &early ? 1 : 0; }
// ROM nodes and their read-only data mappings outlive all guest descriptors.
int guest_rom_file(const struct file *file) {
    if (!file || !file->data || (file->mode >> 12) != 8)
        return 0;
    uintptr_t start = (uintptr_t)early.nodes, p = (uintptr_t)file;
    return volume_entry(file) || (early.header && start && p >= start &&
           !((p - start) % sizeof *file) && (p - start) / sizeof *file < early.header->count);
}
// Only immutable pager slices can be reconstructed in the child. Keep
// their koids across *every* generation of fork. AppSpawn has thousands
// of mappings and drops the handles once they are installed. Under the
// guest VM gate, prune dead koids before growing this sorted index.
#include <zircon/syscalls/object.h>
#include "mapping-snapshot.inc"
static struct immutable_slice {
    zx_koid_t id;
    uint64_t offset, length;
    unsigned live;
} *slices;
static size_t slice_count, slice_capacity;
static size_t slice_position(zx_koid_t id) {
    size_t lo = 0, hi = slice_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (slices[mid].id < id)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static void prune_slices(void) {
    struct snapshot_storage storage __attribute__((cleanup(free_snapshot_storage))) = {0};
    size_t total;
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
    // Slice mappings are confined to the guest regions. A process-wide
    // walk also gathers resident page counts for the supervisor's many
    // ROM mappings. Avoid that walk in the middle of loader mmap.
    const zx_handle_t regions[] = {guest_code_region(0), guest_code_region(1),
                                   guest_code_region(2), guest_arena(), guest_low_arena()};
    if (snapshot_vmars(&storage, &total, regions, sizeof regions / sizeof *regions,
                       slice_count + 512) &&
        snapshot_maps(&storage, &total))
        return;
#else
    if (snapshot_maps(&storage, &total))
        return;
#endif
    for (size_t i = 0; i < total; ++i) {
        const zx_info_maps_t *m = &storage.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING)
            continue;
        zx_koid_t id = m->u.mapping.vmo_koid;
        size_t n = slice_position(id);
        if (n < slice_count && slices[n].id == id)
            slices[n].live = 1;
    }
    size_t n = 0;
    for (size_t i = 0; i < slice_count; ++i) {
        if (!slices[i].live)
            continue;
        slices[i].live = 0;
        slices[n++] = slices[i];
    }
    slice_count = n;
}
static void remember_slice(zx_handle_t slice, size_t disk, size_t bytes) {
    zx_info_handle_basic_t info;
    if (zx_object_get_info(slice, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        (info.rights & ZX_RIGHT_WRITE))
        return;
    if (slice_count == slice_capacity) {
        // Avoid repeated map queries while building the initial ELF
        // image. The threshold is a bound on metadata, not retained VMOs.
        if (slice_count >= 4096)
            prune_slices();
        if (!slice_capacity || slice_count > slice_capacity / 2) {
            size_t cap = slice_capacity ? slice_capacity * 2 : 128;
            if (cap <= slice_capacity || cap > SIZE_MAX / sizeof *slices)
                return;
            struct immutable_slice *next = realloc(slices, cap * sizeof *next);
            if (!next)
                return; // fork can always fall back to copying the bytes
            slices = next;
            slice_capacity = cap;
        }
    }
    size_t n = slice_position(info.koid);
    memmove(slices + n + 1, slices + n, (slice_count - n) * sizeof *slices);
    slices[n] = (struct immutable_slice){info.koid, disk, bytes, 0};
    ++slice_count;
}
int volume_snapshot(uint64_t id, size_t off, size_t length, size_t *disk) {
    size_t n = slice_position(id);
    if (!id || !length || n == slice_count || slices[n].id != id ||
        off > slices[n].length || length > slices[n].length - off)
        return 0;
    *disk = slices[n].offset + off;
    return 1;
}
static uint32_t extent_slice(zx_handle_t source, size_t disk, size_t length) {
    zx_handle_t slice;
    if (zx_vmo_create_child(source, ZX_VMO_CHILD_SLICE, disk, length, &slice))
        return 0;
    remember_slice(slice, disk, length);
    return slice;
}
uint32_t volume_restore(size_t disk, size_t length) {
    // Legacy fork records carry physical offsets only. Either read-only
    // pager returns the exact same bytes, including at disk boundaries.
    return extent_slice(rom_backing(guest_volume, disk), 0, length);
}
uint32_t volume_slice(const struct file *file, uint64_t off, size_t bytes) {
    const struct entry *r = volume_entry(file);
    if (!r || off > file->size || bytes > file->size - off)
        return 0;
    const struct extent *e = (const void *)((uintptr_t)system_root.header + r->offset);
    for (unsigned j = 1; j < r->ranges; j++, e++) {
        uint64_t at = 4096UL * e->logical;
        if (off >= at && off + bytes <= at + 4096UL * e->blocks) {
            size_t disk = 4096UL * e->physical + off - at;
            return extent_slice(rom_backing(extent_source(r), disk), disk, bytes);
        }
    }
    return 0;
}

// Like Starnix create_private_child: immutable disk pages can be faulted
// lazily, but writes must always land in a private child. Do not register
// these as reconstructible disk slices: fork must retain private changes.
uint32_t volume_private(const struct file *file, uint64_t off, size_t bytes) {
    const struct entry *r = volume_entry(file);
    if (!r || r->ranges < 2 || !guest_rom_file(file) || !bytes || ((off | bytes) & 4095) ||
        off >= file->size || bytes - 4096 >= file->size - off || extent_source(r) != guest_volume)
        return 0;
    const struct extent *e = (const void *)((uintptr_t)system_root.header + r->offset);
    for (unsigned j = 1; j < r->ranges; ++j, ++e) {
        size_t start = (size_t)e->logical << 12;
        if (off < start)
            break;
        size_t delta = off - start, len = (size_t)e->blocks << 12;
        if (delta >= len)
            continue;
        if (bytes > len - delta)
            break;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(guest_volume, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
            (info.rights & ZX_RIGHT_WRITE))
            break;
        static int can_fork;
        if (can_fork < 0)
            break;
        zx_handle_t child;
        size_t disk = ((size_t)e->physical << 12) + delta;
        if (zx_vmo_create_child(guest_volume, ZX_VMO_CHILD_SNAPSHOT_AT_LEAST_ON_WRITE,
                                disk, bytes, &child))
            break;
        // Probe the actual kernel before publishing a pager clone. Older
        // Zircon builds cannot snapshot this ancestry at fork. The VM gate
        // serializes this check; no probe handle is retained.
        if (!can_fork) {
            zx_handle_t probe;
            int rc = zx_object_get_info(child, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL);
            if (!rc && !(info.rights & ZX_RIGHT_WRITE))
                rc = ZX_ERR_ACCESS_DENIED;
            if (!rc)
                rc = zx_vmo_create_child(child, ZX_VMO_CHILD_SNAPSHOT_MODIFIED, 0, 4096, &probe);
            if (rc) {
                if (rc == ZX_ERR_NOT_SUPPORTED || rc == ZX_ERR_INVALID_ARGS || rc == ZX_ERR_ACCESS_DENIED)
                    can_fork = -1;
                zx_handle_close(child);
                break;
            }
            zx_handle_close(probe);
            can_fork = 1;
        }
        // The final physical block may have nonzero padding. Never expose
        // it, even transiently. Keep the eager copy fallback on error.
        static const unsigned char zeros[4096];
        size_t valid = file->size - off;
        if (valid < bytes && zx_vmo_write(child, zeros, valid, bytes - valid)) {
            zx_handle_close(child);
            break;
        }
        return child;
    }
    return 0;
}

// Overlay complete disk pages on a newly reserved zero-filled guest range.
// extent_map already validated the logical ordering and physical VMO bounds.
// Caller owns the reservation and removes the entire mapping on any failure.
int volume_pages(const struct file *file, size_t off, size_t bytes,
                 uint32_t region, size_t dest) {
    const struct entry *r = volume_entry(file);
    if (!r || !r->ranges || !file->data || !bytes || ((off | bytes | dest) & 4095) ||
        off > file->size || bytes > file->size - off)
        return -1;
    const struct extent *e = (const void *)((uintptr_t)system_root.header + r->offset);
    for (unsigned j = 1; j < r->ranges; j++, e++) {
        size_t at = 4096UL * e->logical;
        if (at >= off + bytes)
            break;
        size_t begin = at > off ? at : off;
        size_t end = at + 4096UL * e->blocks;
        if (end > off + bytes)
            end = off + bytes;
        if (begin >= end)
            continue;
        uintptr_t mapped;
        // Register each extent for SNAP_DISK just like a single-extent
        // mapping. Otherwise every fork copies the entire read-only file.
        size_t disk = 4096UL * e->physical + (begin - at);
        zx_handle_t part = extent_slice(rom_backing(extent_source(r), disk), disk, end - begin);
        if (!part)
            return -1;
        int status = zx_vmar_map(region, ZX_VM_PERM_READ | ZX_VM_SPECIFIC_OVERWRITE,
                                 dest + (begin - off), part, 0, end - begin, &mapped);
        zx_handle_close(part);
        if (status)
            return -1;
    }
    return 0;
}

// Both the launcher audit and ordinary package reads use this exact path.
// Return 2 for the stable source to distinguish fallback in the audit.
static int package_copy(zx_handle_t source, uint64_t disk, size_t bytes, void *dest) {
    unsigned slot = package_stream(disk) - FL_PACKAGE_SHARDS;
    zx_handle_t stream = guest_packages[FL_PACKAGE_SHARDS + slot];
    if (stream && package_get(slot)) {
        uint64_t base = package_base(package_window(slot));
        int rc = zx_vmo_read(stream, dest, base + disk, bytes);
        package_put(slot);
        if (!rc)
            return 1;
    }
    return zx_vmo_read(source, dest, disk, bytes) ? 0 : 2;
}

// Stream bulk reads from the pager without faulting the whole archive into
// the supervisor mapping. A mapped read leaves accessed PTEs that the kernel
// must revisit before it can reclaim the pages. The immutable mapping remains
// available for mmap, holes, fragmented reads and the normal uaccess fallback.
int volume_package_read(const struct file *file, size_t off, size_t bytes, uintptr_t dest) {
    const struct entry *r = volume_entry(file);
    if (!r || r->ranges < 2 || !file->data || !bytes || off > file->size ||
        bytes > file->size - off || !dest || dest + bytes < dest)
        return 0;
    zx_handle_t source = extent_source(r);
    if (source == guest_volume)
        return 0;
    const struct extent *e = (const void *)((uintptr_t)system_root.header + r->offset);
    for (unsigned j = 1; j < r->ranges; ++j, ++e) {
        size_t begin = (size_t)e->logical << 12;
        if (off < begin)
            break;
        size_t delta = off - begin, span = (size_t)e->blocks << 12;
        if (delta >= span)
            continue;
        if (bytes > span - delta)
            break;
        uint64_t disk = ((uint64_t)e->physical << 12) + delta;
        // If a stripe is being recycled or its read failed after a prefix,
        // retry the entire range on the permanent pager.
        // No stream is ever mapped or exposed to the guest.
        return package_copy(source, disk, bytes, (void *)dest) != 0;
    }
    return 0;
}

// The immutable extent table and the supervisor's pager handle both live
// until process exit. This is an advisory warmup only, never a replacement
// for the actual read. Skip holes and the sentinel, and limit each request
// to the pages covered by the caller's validated range.
int volume_prefetch(const struct file *file, size_t off, size_t bytes) {
    const struct entry *r = volume_entry(file);
    if (!r || !r->ranges || !bytes || off > file->size || bytes > file->size - off)
        return ZX_ERR_INVALID_ARGS;
    const struct extent *e = (const void *)((uintptr_t)system_root.header + r->offset);
    size_t first = off / 4096, last = (off + bytes + 4095) / 4096;
    for (unsigned j = 1; j < r->ranges; ++j, ++e) {
        size_t start = e->logical;
        if (start >= last)
            break;
        size_t begin = first > start ? first : start;
        size_t end = start + e->blocks;
        if (end > last)
            end = last;
        if (begin >= end)
            continue;
        uint64_t disk = ((uint64_t)e->physical + begin - start) * 4096;
        int rc = zx_vmo_op_range(rom_backing(extent_source(r), disk), ZX_VMO_OP_PREFETCH, disk,
                                 (end - begin) * 4096, NULL, 0);
        if (rc)
            return rc;
    }
    return 0;
}
