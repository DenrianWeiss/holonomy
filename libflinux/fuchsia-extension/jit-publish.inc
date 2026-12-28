// SPDX-License-Identifier: GPL-2.0-only
// Supervisor publication, separate from Ark's thread-local alternate page
// table ABI. No guest mapping of the staging VMO, including at fork. Each
// published generation has its own RX-only child VMAR outside the Linux
// arenas. A failed publication cannot displace a still-running generation.
struct jit_generation {
    zx_handle_t region;
    struct jit_generation *next;
};
struct guest_jit_image {
    struct guest_jit_policy policy;
    zx_handle_t staging;
    size_t bytes, span;
    struct jit_generation *published;
    struct guest_jit_image *next;
};
static struct guest_jit_image *jit_images;

static struct guest_jit_image **jit_lookup(struct guest_jit_image *image) {
    struct guest_jit_image **p = &jit_images;
    while (*p && *p != image)
        p = &(*p)->next;
    return p;
}
static int jit_publish_authorize(const struct guest_jit_policy *p) {
    if (!p || !p->authorize || !p->verify)
        return -13;
    int rc = p->authorize(p->ctx, 1); // JITFORT_ENCAPS_EXECUTABLE
    if (!rc)
        rc = p->authorize(p->ctx, 2); // JITFORT_ENCAPS_INTERFACE
    return rc > 0 ? -13 : rc;
}
int guest_jit_create(struct guest_jit_image **out, size_t bytes,
                     const struct guest_jit_policy *policy) {
    if (!out || !bytes || (bytes & 3) || bytes > arena_capacity)
        return -22;
    int rc = jit_publish_authorize(policy);
    if (rc)
        return rc;
    struct guest_jit_image *image = calloc(1, sizeof *image);
    if (!image)
        return -12;
    image->policy = *policy;
    image->bytes = bytes;
    image->span = (bytes + 4095) & ~4095UL;
    // Fresh zero-filled pages. The private staging handle is never exported
    // and a write cannot address the padding beyond the last instruction.
    if (zx_vmo_create(image->span, 0, &image->staging)) {
        free(image);
        return -12;
    }
    image->next = jit_images;
    jit_images = image;
    *out = image;
    return 0;
}
int guest_jit_write(struct guest_jit_image *image, size_t offset, const void *src, size_t bytes) {
    if (!*jit_lookup(image) || !src || !bytes || ((offset | bytes) & 3) ||
        offset > image->bytes || bytes > image->bytes - offset)
        return -22;
    int rc = jit_publish_authorize(&image->policy);
    if (rc)
        return rc;
    return zx_vmo_write(image->staging, src, offset, bytes) ? -14 : 0;
}
static void jit_release_generation(struct jit_generation *g) {
    if (g->region) {
        zx_vmar_destroy(g->region);
        zx_handle_close(g->region);
    }
    free(g);
}
// Both independently placed code and fixed-address JITFORT windows pass
// the same immutable, reauthorized snapshot through the verifier and VMEX.
static int jit_verified_exec(struct guest_jit_image *image, zx_handle_t *out) {
    int rc = jit_publish_authorize(&image->policy);
    if (rc)
        return rc;
    zx_handle_t frozen, verify;
    if (zx_vmo_create_child(image->staging, ZX_VMO_CHILD_SNAPSHOT | ZX_VMO_CHILD_NO_WRITE,
                            0, image->span, &frozen))
        return -12;
    // Even a verifier cannot write, map, duplicate or execute the snapshot.
    if (zx_handle_duplicate(frozen, ZX_RIGHT_READ | ZX_RIGHT_INSPECT, &verify)) {
        zx_handle_close(frozen);
        return -13;
    }
    rc = image->policy.verify(image->policy.ctx, verify, image->bytes);
    zx_handle_close(verify);
    if (!rc)
        rc = jit_publish_authorize(&image->policy);
    if (rc) {
        zx_handle_close(frozen);
        return rc > 0 ? -13 : rc;
    }
    // Consume the verified handle. Drop every right except READ and MAP
    // before VMEX promotion. The resulting handle has no WRITE right.
    zx_handle_t ro, executable;
    if (zx_handle_replace(frozen, ZX_RIGHT_READ | ZX_RIGHT_MAP, &ro) ||
        zx_vmo_replace_as_executable(ro, ZX_HANDLE_INVALID, &executable))
        return -13;
    *out = executable;
    return 0;
}
int guest_jit_publish(struct guest_jit_image *image, uintptr_t *entry) {
    if (!entry || !*jit_lookup(image))
        return -22;
    zx_handle_t executable;
    int rc = jit_verified_exec(image, &executable);
    if (rc)
        return rc;
    struct jit_generation *g = calloc(1, sizeof *g);
    if (!g) {
        zx_handle_close(executable);
        return -12;
    }
    uintptr_t base_address, address;
    zx_status_t status = zx_vmar_allocate(zx_vmar_root_self(),
        ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_EXECUTE, 0, image->span,
        &g->region, &base_address);
    if (!status)
        status = zx_vmar_map(g->region, ZX_VM_PERM_READ | ZX_VM_PERM_EXECUTE,
                             0, executable, 0, image->span, &address);
    zx_handle_close(executable);
    if (status) {
        jit_release_generation(g);
        return -12;
    }
    if (zx_cache_flush((const void *)address, image->span,
                       ZX_CACHE_FLUSH_DATA | ZX_CACHE_FLUSH_INSN)) {
        jit_release_generation(g);
        return -5;
    }
    g->next = image->published;
    image->published = g;
    *entry = address;
    return 0;
}
void guest_jit_destroy(struct guest_jit_image **image) {
    if (!image || !*image)
        return;
    struct guest_jit_image *obj = *image;
    struct guest_jit_image **slot = jit_lookup(obj);
    if (*slot) {
        *slot = obj->next;
        while (obj->published) {
            struct jit_generation *g = obj->published;
            obj->published = g->next;
            jit_release_generation(g);
        }
        zx_handle_close(obj->staging);
        free(obj);
    }
    *image = NULL;
}
static void jit_reset_images(void) {
    while (jit_images) {
        struct guest_jit_image *image = jit_images;
        guest_jit_destroy(&image);
    }
}
