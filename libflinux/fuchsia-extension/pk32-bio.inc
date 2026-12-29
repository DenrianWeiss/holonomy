// SPDX-License-Identifier: GPL-2.0-only
// Batched VMO <-> guest IO. Each large span moves with one zx_vmo_read or
// zx_vmo_write syscall directly to/from the guest address, avoiding the
// per-4KB double-syscall bounce loop. On a failed chunk only that chunk runs
// the page-granular bounce loop, keeping partial byte counts and first-page
// errno (-EIO from VMO access, -EFAULT from guest memory access) identical to
// the original page loop. Callers manage gate ownership and duplicated VMO
// handle lifetime around these pure transfer loops.
// SQLite database and WAL pages frequently straddle two guest pages.
// Direct transfers avoid both the bounce copy and a second VMO syscall.
enum { PK32_BIO_MIN = 4096, PK32_BIO_GROW_MIN = 8192, PK32_BIO_CHUNK = 256 * 1024 };

static size_t pk32_bio_page_chunk(uintptr_t addr, size_t rem) {
    size_t page = 4096 - (addr & 4095);
    return rem < page ? rem : page;
}

static long pk32_vmo_read_batch(zx_handle_t vmo, uintptr_t dst, size_t pos, size_t count,
                               void *buf) {
    for (size_t at = 0; at < count;) {
        size_t chunk = count - at < PK32_BIO_CHUNK ? count - at : PK32_BIO_CHUNK;
        size_t end = at + chunk;
        if (dst + at >= dst && !zx_vmo_read(vmo, (void *)(dst + at), pos + at, chunk)) {
            at = end;
            continue;
        }
        for (size_t sub = at; sub < end;) {
            size_t k = pk32_bio_page_chunk(dst + sub, end - sub);
            if (sub + k < sub || sub + k > end)
                k = end - sub;
            if (dst + sub < dst || zx_vmo_read(vmo, buf, pos + sub, k))
                return sub ? (long)sub : -EIO;
            if (copyout(dst + sub, buf, k) < 0)
                return sub ? (long)sub : -EFAULT;
            sub += k;
        }
        at = end;
    }
    return (long)count;
}

static long pk32_vmo_write_batch(zx_handle_t vmo, uintptr_t src, size_t pos, size_t count,
                                void *buf, size_t *done_out) {
    size_t done = 0;
    for (; done < count;) {
        size_t chunk = count - done < PK32_BIO_CHUNK ? count - done : PK32_BIO_CHUNK;
        size_t end = done + chunk;
        if (src + done >= src && !zx_vmo_write(vmo, (const void *)(src + done), pos + done, chunk)) {
            done = end;
            continue;
        }
        for (size_t sub = done; sub < end;) {
            size_t k = pk32_bio_page_chunk(src + sub, end - sub);
            int fault = src + sub < src || __arch_copy_from_user(buf, (const void *)(src + sub), k);
            if (fault) {
                *done_out = sub;
                return sub ? (long)sub : -EFAULT;
            }
            if (zx_vmo_write(vmo, buf, pos + sub, k)) {
                *done_out = sub;
                return sub ? (long)sub : -EIO;
            }
            sub += k;
        }
        done = end;
    }
    *done_out = done;
    return (long)count;
}
