// SPDX-License-Identifier: GPL-2.0-only
// Huawei drivers/dma-buf/dma-buf.c and heaps/mm_heap_helpers.c.
// Lazy supervisor-only sidecar. Never expose these bytes to guest mmap.
// Serialize descriptor changes through the same gate as DMA close/import.
// Use one VMO per buffer so dup, Binder, and SCM_RIGHTS see later updates.
_Static_assert(sizeof(struct fl_dma_ahost) == 16, "ARM64 dma_buf_ahost_set");
_Static_assert(sizeof(struct fl_dma_tags) <= 4096, "DMA metadata must fit one page");
static int dma_tags_prepare(struct fl_dma *d) {
    if (d->metadata)
        return 0;
    zx_handle_t meta;
    if (zx_vmo_create(4096, 0, &meta))
        return -12;
    uint64_t id = d->koid;
    if (zx_vmo_write(meta, &id, 0, sizeof id)) {
        zx_handle_close(meta);
        return -5;
    }
    d->metadata = meta;
    return 0;
}

int fl_dma_set_exporter(struct fl_dma *d, const char *path) {
    const char *name = strrchr(path, '/');
    name = name ? name + 1 : path;
    if (!strcmp(name, "system_heap") && !d->metadata)
        return 0;
    if (!*name || strlen(name) >= sizeof(((struct fl_dma_tags *)0)->exporter))
        return -22;
    int rc = dma_tags_prepare(d);
    if (rc)
        return rc;
    return zx_vmo_write(d->metadata, name, offsetof(struct fl_dma_tags, exporter), strlen(name) + 1) ? -5 : 0;
}

int fl_dma_snapshot(struct fl_dma *d, struct fl_dma_tags *t) {
    if (!d->vmo)
        return -9;
    *t = (struct fl_dma_tags){.koid = d->koid};
    if (d->metadata && zx_vmo_read(d->metadata, t, 0, sizeof *t))
        return -5;
    t->exporter[sizeof t->exporter - 1] = 0;
    if (!t->exporter[0])
        strcpy(t->exporter, "system_heap");
    t->name[sizeof t->name - 1] = 0;
    t->reclaim[sizeof t->reclaim - 1] = 0;
    t->leak[sizeof t->leak - 1] = 0;
    return 0;
}

int fl_dma_export_pair(struct fl_dma *d, zx_handle_t pair[2]) {
    if (!d->vmo)
        return -9;
    int rc = dma_tags_prepare(d);
    if (rc)
        return rc;
    zx_rights_t rights = ZX_RIGHT_TRANSFER | ZX_RIGHT_DUPLICATE | ZX_RIGHT_INSPECT |
                         ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_MAP | ZX_RIGHT_READ;
    zx_handle_t v;
    if (zx_handle_duplicate(d->vmo, rights | ((d->flags & 3) ? ZX_RIGHT_WRITE : 0), &v))
        return -13;
    if (zx_handle_duplicate(d->metadata, rights | ZX_RIGHT_WRITE, &pair[1])) {
        zx_handle_close(v);
        return -13;
    }
    pair[0] = v;
    return 0;
}

int fl_dma_import_pair(struct fl_dma *d, struct dma_buf *key, const zx_handle_t pair[2], unsigned flags) {
    uint64_t id, size;
    zx_info_handle_basic_t data, meta;
    if (zx_object_get_info(pair[0], ZX_INFO_HANDLE_BASIC, &data, sizeof data, NULL, NULL) ||
        zx_object_get_info(pair[1], ZX_INFO_HANDLE_BASIC, &meta, sizeof meta, NULL, NULL) ||
        meta.koid == data.koid || zx_vmo_get_size(pair[1], &size) || size != 4096 ||
        zx_vmo_read(pair[1], &id, 0, sizeof id) || id != data.koid)
        return -22;
    int rc = fl_dma_import(d, key, pair[0], flags);
    if (!rc)
        d->metadata = pair[1];
    return rc;
}

// A type is chosen once, except for XComponent/Web's last_buffer promotion.
// A process-local mutex cannot serialize concurrent binder recipients.
static int dma_tags_type(struct fl_dma *d, const char *name) {
    unsigned type = !strcmp(name, "pixelmap") ? FL_DMA_PIXELMAP :
                    !strcmp(name, "xcomponent") ? FL_DMA_XCOMPONENT :
                    !strcmp(name, "web") ? FL_DMA_WEB :
                    !strcmp(name, "last_buffer") ? FL_DMA_LAST_BUFFER : FL_DMA_UNTYPED;
    if (!type)
        return 0;
    int rc = dma_tags_prepare(d);
    if (rc)
        return rc;
    uintptr_t base;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0,
                    d->metadata, 0, 4096, &base))
        return -12;
    uint32_t *field = &((struct fl_dma_tags *)base)->type;
    uint32_t previous = __atomic_load_n(field, __ATOMIC_RELAXED);
    if ((type != FL_DMA_LAST_BUFFER && previous == FL_DMA_UNTYPED) ||
        (type == FL_DMA_LAST_BUFFER && (previous == FL_DMA_WEB || previous == FL_DMA_XCOMPONENT)))
        __atomic_compare_exchange_n(field, &previous, type, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    return zx_vmar_unmap(zx_vmar_root_self(), base, 4096) ? -5 : 0;
}

static int dma_metadata_ioctl(struct fl_dma *d, unsigned req, uintptr_t arg, unsigned uid) {
    if (req == FL_DMA_SET_AHOST) {
        struct fl_dma_ahost host;
        if (__arch_copy_from_user(&host, (void *)arg, sizeof host))
            return -14;
        int rc = dma_tags_prepare(d);
        if (rc)
            return rc;
        if (zx_vmo_write(d->metadata, &host.info, offsetof(struct fl_dma_tags, ahost), sizeof host.info))
            return -5;
        host.magic = d->koid;
        return __arch_copy_to_user((void *)arg, &host, sizeof host) ? -14 : 0;
    }
    if (req == FL_DMA_SET_PROT) {
        unsigned flags;
        if (__arch_copy_from_user(&flags, (void *)arg, sizeof flags))
            return -14;
        // The ordinary system heap does not support NPU_SHARE. Only the
        // idempotent operation is allowed, never escalate VMO rights.
        return (flags & ~0x80003u) || (flags & 3) == 1 || (flags & 3) != (d->flags & 3) ? -22 : 0;
    }
    size_t limit, offset;
    int name = req == FL_DMA_SET_NAME_A || req == FL_DMA_SET_NAME_B;
    if (name) {
        limit = 256;
        offset = offsetof(struct fl_dma_tags, name);
    } else if (req == FL_DMA_SET_TYPE) {
        limit = 32;
        offset = 0;
    } else if (req == FL_DMA_SET_INFO) {
        limit = 8;
        offset = offsetof(struct fl_dma_tags, reclaim);
    } else if (req == FL_DMA_SET_LEAK_TYPE) {
        limit = 128;
        offset = offsetof(struct fl_dma_tags, leak);
    } else {
        return -25;
    }
    char text[256];
    int rc = liblinux_pal_strcpy_from_user(text, (const void *)arg, limit);
    if (rc && rc != -36)
        return rc;
    if (rc && !name && req != FL_DMA_SET_LEAK_TYPE)
        return -22;
    text[limit - 1] = 0;
    if (req == FL_DMA_SET_TYPE)
        return dma_tags_type(d, text);
    if (req == FL_DMA_SET_INFO && uid != 1003)
        return 0;
    size_t used = 0;
    for (size_t i = 0; text[i]; ++i)
        if (!name || (text[i] != ' ' && !(text[i] >= '\t' && text[i] <= '\r')))
            text[used++] = text[i];
    if (name && !used)
        return -1;
    memset(text + used, 0, limit - used);
    rc = dma_tags_prepare(d);
    if (rc)
        return rc;
    return zx_vmo_write(d->metadata, text, offset, limit) ? -5 : 0;
}
