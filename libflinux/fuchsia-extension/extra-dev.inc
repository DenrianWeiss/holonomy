// SPDX-License-Identifier: GPL-2.0-only
// OpenHarmony drivers_hdf_core hdf_io_service.h, hdf_vnode_adapter.c,
// event_hub.c and drivers_peripheral input_type.h, vibrator_controller.c.
// SBUF_RAW scalar widths are rounded to four bytes. Buffer lengths exclude
// the length word and any alignment padding. No supervisor pointer crosses.
#include "extra-dev.h"
struct extra_wr {
    uint32_t wsize, written;
    uint64_t input;
    uint32_t rsize, consumed;
    uint64_t output;
    int32_t cmd;
    uint32_t reserved;
};
struct extra_input_axes {
    uint16_t id[4];
    int32_t axis[64][6];
};
struct extra_input_ability {
    uint64_t properties, types, abs, rel, keys[12], leds, misc, sound, force[2], switches;
    uint64_t pressed[12], lit, active, flipped;
};
_Static_assert(sizeof(struct extra_wr) == 40 && sizeof(struct extra_input_axes) == 1544 &&
               sizeof(struct extra_input_ability) == 296, "HDF arm64 layout");
struct extra_reply {
    unsigned char data[VI_QUEUE * 28 + 4];
    unsigned used;
};
static void extra_word(struct extra_reply *r, uint32_t v) {
    memcpy(r->data + r->used, &v, 4);
    r->used += 4;
}
static void extra_buf(struct extra_reply *r, const void *p, unsigned n) {
    extra_word(r, n);
    memcpy(r->data + r->used, p, n);
    r->used += (n + 3) & ~3u;
}
static unsigned extra_input_type(const struct vi_caps *cap) {
    if (cap->abs[0x35 / 8] & (1u << (0x35 % 8)))
        return 0; // touch
    if (cap->keys[0x110 / 8] || cap->rel[0] || cap->abs[0])
        return 35; // mouse/tablet
    return cap->keys[30 / 8] & (1u << (30 % 8)) ? 36 : 1; // keyboard or buttons
}
// Both HDF controllers request a 1700-byte RAW reply for GET_DEV_ATTR.
// The name prefix changes the offsets of the ID and all 64 absolute axes.
// Match the installed controller ABI, never infer it from the reply capacity.
static unsigned extra_input_name_size(void) {
    static const unsigned char note[] = {
        4,0,0,0, 16,0,0,0, 3,0,0,0, 'G','N','U',0,
        0x3d,0x91,0x48,0xda,0x94,0xfd,0xe3,0xfa,0x17,0x84,0x09,0x3a,0xfb,0xbf,0x4b,0x8b,
    };
    const struct file *lib = lookup("/vendor/lib64/passthrough/indirect/libhdi_input.z.so");
    return lib && lib->data && lib->size >= 0x2fc + sizeof note &&
           !memcmp(lib->data + 0x2fc, note, sizeof note) ? 128u : 64u;
}
static int extra_input_dispatch(unsigned id, int host, const struct extra_wr *w,
                                struct vi_reply *vi, struct extra_reply *r) {
    if (host) {
        if (w->cmd)
            return -EOPNOTSUPP;
        for (unsigned i = 0; i < VI_MAX; i++) {
            int rc = hub_input(VI_HDF_ENUM, id, i, 0, vi, NULL);
            if (rc == -ENODEV)
                break;
            if (rc)
                return rc;
            uint32_t item[2] = {i + 1, extra_input_type(&vi->caps)};
            extra_buf(r, item, sizeof item);
        }
        extra_word(r, 0);
        return 0;
    }
    int rc = hub_input(VI_CAPS, id, 0, 0, vi, NULL);
    if (rc)
        return rc;
    struct vi_caps *c = &vi->caps;
    switch (w->cmd) {
    case 0: extra_word(r, extra_input_type(c)); break;
    case 1: {
        uint32_t state;
        if (w->wsize != 4)
            return -EINVAL;
        if (__arch_copy_from_user(&state, (void *)w->input, 4))
            return -EFAULT;
        if (state > 2)
            return -EINVAL;
        return hub_input(VI_HDF_POWER, id, state, 0, vi, NULL);
    }
    case 2:
        rc = hub_input(VI_HDF_POWER, id, 3, 0, vi, NULL);
        if (rc < 0)
            return rc;
        extra_word(r, rc);
        break;
    case 3: case 4: case 5: {
        char info[10];
        if (w->cmd == 3)
            snprintf(info, sizeof info, "%04x:%04x", c->id[1], c->id[2]);
        else
            snprintf(info, sizeof info, "%04x", c->id[w->cmd == 4 ? 1 : 2]);
        extra_buf(r, info, strlen(info) + 1);
        break;
    }
    case 6: {
        struct extra_input_axes attr = {0};
        unsigned name_size = extra_input_name_size();
        memcpy(attr.id, c->id, sizeof attr.id);
        for (int i = 0; i < 64; ++i) {
            if (!(c->abs[i / 8] & (1u << (i % 8))))
                continue;
            const struct vi_abs *axis = &c->axes[i];
            int32_t row[6] = {i, axis->min, axis->max, axis->fuzz, axis->flat, axis->resolution};
            memcpy(attr.axis[i], row, sizeof row);
        }
        extra_word(r, name_size + sizeof attr);
        memset(r->data + r->used, 0, name_size);
        memcpy(r->data + r->used, c->name, strnlen(c->name, name_size - 1));
        r->used += name_size;
        memcpy(r->data + r->used, &attr, sizeof attr);
        r->used += sizeof attr;
        break;
    }
    case 7: {
        struct extra_input_ability a = {.properties = c->properties, .types = c->types};
        memcpy(&a.abs, c->abs, sizeof c->abs);
        memcpy(&a.rel, c->rel, sizeof c->rel);
        memcpy(a.keys, c->keys, sizeof c->keys);
        memcpy(a.pressed, c->pressed, sizeof c->pressed);
        extra_buf(r, &a, sizeof a);
        break;
    }
    default: return -EOPNOTSUPP;
    }
    return 0;
}

static uint64_t extra_now(void) {
    return (uint64_t)zx_clock_get_monotonic() / 1000000;
}
static uint32_t extra_remaining(void) {
    uint64_t end = atomic_load(&tasks->extra.motor) >> 16;
    uint64_t now = extra_now();
    return end > now ? (uint32_t)(end - now) : 0;
}
static int extra_start(uint32_t duration, uint16_t amplitude, int16_t hz) {
    if (duration > 1800000 || amplitude > 100 || hz < 0 || hz > 500)
        return -EINVAL;
    uint64_t end = (extra_now() + duration) << 16;
    atomic_store(&tasks->extra.motor, duration && amplitude ?
        end | ((uint64_t)hz << 7) | amplitude : 0);
    return 0;
}
// Virtual effect bank. Raw haptics writes use the one-based index convention
// in VOL_AL00 linear_vibrator_haptic_cfg. Hardware tables stay board-specific.
static const struct extra_effect {
    const char *name;
    unsigned duration, intensity;
} extra_effects[] = {
    {"haptic.clock.timer", 2000, 80}, {"haptic.long_press.heavy", 80, 100},
    {"haptic.long_press.medium", 80, 60}, {"haptic.long_press.light", 80, 30},
    {"haptic.fail", 60, 80}, {"haptic.charging", 100, 70},
    {"haptic.slide.light", 10, 30}, {"haptic.threshold", 42, 50}
};
#define EXTRA_EFFECTS (sizeof extra_effects / sizeof *extra_effects)
static int extra_effect_play(unsigned n) {
    if (!n || n > EXTRA_EFFECTS)
        return -EINVAL;
    return extra_start(extra_effects[n-1].duration, extra_effects[n-1].intensity, 0);
}
static int extra_vibrator_dispatch(const struct extra_wr *w, struct extra_reply *r) {
    uint32_t args[3] = {0};
    size_t needed = w->cmd == 4 ? 12 : w->cmd == 0 || w->cmd == 2 ? 4 : 0;
    if (needed) {
        if (w->wsize != needed)
            return -EINVAL;
        if (__arch_copy_from_user(args, (void *)w->input, needed))
            return -EFAULT;
    }
    switch (w->cmd) {
    case 0: return extra_start(args[0], 100, 0);
    case 1: {
        uint32_t bytes;
        char name[128];
        if (w->wsize < 5)
            return -EINVAL;
        if (__arch_copy_from_user(&bytes, (void *)w->input, 4))
            return -EFAULT;
        if (!bytes || bytes > sizeof name || bytes > w->wsize - 4 || w->input > UINTPTR_MAX - 4)
            return -EINVAL;
        if (__arch_copy_from_user(name, (void *)(w->input + 4), bytes))
            return -EFAULT;
        if (name[bytes-1] || memchr(name, 0, bytes-1))
            return -EINVAL;
        for (unsigned i = 0; i < EXTRA_EFFECTS; ++i)
            if (!strcmp(name, extra_effects[i].name))
                return extra_effect_play(i + 1);
        return -EOPNOTSUPP;
    }
    case 2: return args[0] > 2 ? -EINVAL : extra_start(0, 0, 0);
    case 3: {
        // Two bools, intensity max/min, frequency max/min.
        uint16_t info[] = {0x0101, 100, 0, 500, 0};
        extra_buf(r, info, sizeof info);
        return 0;
    }
    case 4: return extra_start(args[0], (uint16_t)args[1], (int16_t)args[2]);
    case 5: extra_word(r, !!extra_remaining()); return 0;
    default: return -EOPNOTSUPP;
    }
}
#include "extra-dev-kevent.inc"
// devmgr_service_start.c, devsvc_manager.c and devmgr_service.c.
// Built-in devices remain registered when the last subscription drops.
static int extra_manager(const struct extra_wr *w, struct extra_reply *r) {
    static const char *const names[] = {"hdf_misc_vibrator", "hdf_kevent", "hdf_input_host",
        "hdf_input_event1", "hdf_input_event2", "hdf_input_event3"};
    _Static_assert(sizeof names / sizeof *names == VI_MAX + 3, "HDF registry size");
    unsigned count = 3 + input_available(), filter = 0;
    if (w->cmd == 0 || w->cmd == 1) {
        uint32_t bytes;
        char name[64];
        if (w->wsize < 5)
            return -EINVAL;
        if (__arch_copy_from_user(&bytes, (void *)w->input, 4))
            return -EFAULT;
        if (!bytes || bytes > sizeof name || bytes > w->wsize - 4 || w->input > UINTPTR_MAX - 4)
            return -EINVAL;
        if (__arch_copy_from_user(name, (void *)(w->input + 4), bytes))
            return -EFAULT;
        if (name[bytes-1] || memchr(name, 0, bytes-1))
            return -EINVAL;
        for (unsigned i = 0; i < count; ++i) {
            if (strcmp(name, names[i]))
                continue;
            _Atomic uint32_t *ref = &tasks->extra.subscriptions[i];
            uint32_t old = atomic_load(ref);
            do {
                if (w->cmd && !old)
                    return -ENOENT;
                if (!w->cmd && old == UINT32_MAX)
                    return -EOVERFLOW;
            } while (!atomic_compare_exchange_weak(ref, &old, w->cmd ? old - 1 : old + 1));
            return 0;
        }
        return extra_module(name, w->cmd);
    }
    if (w->cmd == 2) {
        if (w->wsize != 4)
            return -EINVAL;
        if (__arch_copy_from_user(&filter, (void *)w->input, 4))
            return -EFAULT;
    } else if (w->cmd == 4) {
        extra_buf(r, "zircon", sizeof "zircon");
        extra_word(r, 1);
        extra_word(r, count);
    } else if (w->cmd != 3)
        return -EOPNOTSUPP;
    for (unsigned i = 0; i < count; ++i) {
        unsigned cls = i >= 2 ? 8 : 1, id = (1u << 16) | (i + 1);
        if (w->cmd == 2 && filter != cls)
            continue;
        unsigned len = strlen(names[i]) + 1;
        extra_buf(r, names[i], len);
        if (w->cmd == 3) {
            extra_word(r, cls);
            extra_word(r, id);
        } else if (w->cmd == 4) {
            extra_word(r, id);
            extra_buf(r, names[i], len);
        }
    }
    extra_word(r, 0);
    return 0;
}
static int extra_hdf(unsigned fd, int index, int manager, unsigned cmd, uintptr_t address) {
    unsigned id = handles[fd].kind;
    if (cmd < 0x6201 || cmd > 0x6206)
        return -ENOTTY;
    struct extra_wr w = {0};
    if (cmd < 0x6203) {
        if (__arch_copy_from_user(&w, (void *)address, sizeof w))
            return -EFAULT;
        if (w.wsize > 1024u * 1204 || w.rsize > 1024u * 1204)
            return -3; // HDF_ERR_INVALID_PARAM
    }
    if (index == VI_KEVENT + 1)
        return extra_kevent(id, cmd, &w, address);
    struct vi_reply *vi = index ? malloc(sizeof *vi) : NULL;
    if (index && !vi)
        return -ENOMEM;
    if (cmd >= 0x6203) {
        int rc = index ? hub_input(VI_HDF_LISTEN, id, cmd & 255, 0, vi, NULL) : -EOPNOTSUPP;
        free(vi);
        return rc;
    }
    struct extra_reply *r = calloc(1, sizeof *r);
    if (!r) {
        free(vi);
        return -ENOMEM;
    }
    int rc = 0, count = 0;
    if (cmd == 0x6202) {
        if (!index) {
            rc = -EOPNOTSUPP;
            goto done;
        }
        count = hub_input(VI_HDF_PEEK, id, 0, 0, vi, NULL);
        if (count < 1 || count > VI_QUEUE) {
            rc = count < 0 ? count : -EIO;
            goto done;
        }
        for (int i = 0; i < count; ++i) {
            const struct vi_event *e = vi->frame + i;
            struct {
                uint32_t type, code;
                int32_t value;
                uint32_t padding;
                uint64_t timestamp;
            } pkg = {e->event.type, e->event.code, e->event.value, 0,
                     (uint64_t)e->sec * 1000000 + e->usec};
            extra_buf(r, &pkg, sizeof pkg);
        }
        extra_word(r, 0);
        w.cmd = 0;
    } else {
        rc = index ? extra_input_dispatch(id, index == VI_MAX + 1, &w, vi, r) :
                     manager ? extra_manager(&w, r) : extra_vibrator_dispatch(&w, r);
        if (rc)
            goto done;
    }
    if (cmd == 0x6201 && w.rsize && w.rsize < r->used) {
        rc = -17; // HDF_ERR_IO from the synchronous vnode dispatcher
        goto done;
    }
    if (cmd == 0x6202 && w.rsize < r->used) {
        w.rsize = r->used;
        rc = -208; // HDF_DEV_ERR_NORANGE
    } else {
        if (w.rsize && r->used && copyout(w.output, r->data, r->used) < 0) {
            rc = -EFAULT;
            goto done;
        }
        w.consumed = r->used;
    }
    if (copyout(address, &w, sizeof w) < 0)
        rc = -EFAULT;
    if (!rc && count)
        rc = hub_input(VI_HDF_COMMIT, id, count, 0, vi, NULL);
done:
    free(r);
    free(vi);
    return rc;
}
static long extra_actuator(const struct file *f, unsigned fd, long nr, const uint64_t *x) {
    int raw = f->mode >> 12 == 2;
    int write = nr == FL_write || nr == FL_pwrite64;
    unsigned lead = description(fd), flags = handles[lead].flags;
    if (raw && nr != FL_write)
        return -EINVAL;
    if (write ? !(flags & 3) : (flags & 3) == 1)
        return -EBADF;
    if (!x[2])
        return 0;
    const char *key = strrchr(f->path, '/') + 1;
    char buf[48];
    if (write) {
        if (x[2] >= sizeof buf)
            return -EINVAL;
        if (__arch_copy_from_user(buf, (void *)x[1], x[2]))
            return -EFAULT;
        size_t n = x[2] - (buf[x[2] - 1] == '\n');
        if (!n)
            return -EINVAL;
        unsigned v = 0;
        for (size_t i = 0; i < n; ++i) {
            unsigned d = buf[i] - '0';
            if (d > 9 || v > (UINT32_MAX - d) / 10)
                return -EINVAL;
            v = 10 * v + d;
        }
        int rc = 0;
        if (raw)
            rc = extra_effect_play(v);
        else if (!strcmp(key, "duration")) {
            if (v > 1800000)
                return -EINVAL;
            atomic_store(&tasks->extra.duration, v);
        } else {
            if (v > 1)
                return -EINVAL;
            unsigned duration = atomic_load(&tasks->extra.duration);
            if (v && !duration)
                return -EINVAL;
            rc = extra_start(v ? duration : 0, 100, 0);
        }
        if (rc)
            return rc;
        if (!raw && nr == FL_write)
            handles[lead].pos += x[2];
        return x[2];
    }
    unsigned remaining = extra_remaining();
    // VOL_AL00 aw869xx_{duration,activate,state}_show.
    size_t size = !strcmp(key, "duration") ?
        (size_t)snprintf(buf, sizeof buf, "duration = %ums\n", remaining) :
        (size_t)snprintf(buf, sizeof buf, "%s = %d\n", key, !!remaining);
    size_t pos = nr == FL_read ? handles[lead].pos : x[3];
    if ((long)pos < 0)
        return -EINVAL;
    if (pos >= size)
        return 0;
    long rc = copyout(x[1], buf + pos, size - pos < x[2] ? size - pos : x[2]);
    if (nr == FL_read && rc > 0)
        handles[lead].pos += rc;
    return rc;
}
long extra_dev_io(const struct file *f, unsigned fd, long nr, const uint64_t *x) {
    int attr = f->mode >> 12 == 8;
    switch (nr) {
    case FL_lseek: return attr ? -ENOSYS : -ESPIPE;
    case FL_pread64: case FL_pwrite64:
        if (!attr)
            return -ESPIPE;
        break;
    case FL_read: case FL_write: case FL_ioctl: break;
    default: return -ENOSYS;
    }
    if (handles[description(fd)].flags & 0x200000)
        return -EBADF;
    if (fl_board_extra_dev)
        return fl_board_extra_dev(f->path, fd, nr, x);
    if (!tasks)
        return -ENODEV;
    if (nr != FL_ioctl)
        return attr || !strcmp(f->path, "/dev/haptics") ? extra_actuator(f, fd, nr, x) : -EINVAL;
    if (!strcmp(f->path, "/dev/qos_sched_ctrl"))
        return guest_qos_ioctl((unsigned)x[1], x[2]);
    int index = extra_input_index(f);
    int manager = !strcmp(f->path, "/dev/dev_mgr");
    return index || manager || !strcmp(f->path, "/dev/hdf_misc_vibrator") ?
           extra_hdf(fd, index, manager, (unsigned)x[1], x[2]) : -ENOTTY;
}
