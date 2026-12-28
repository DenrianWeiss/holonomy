// SPDX-License-Identifier: GPL-2.0-only
// Local provider only. HDI passes a ParamSet for migration and four wrapped
// slots for batch unwrap. Only locally authenticated envelopes are portable
// here. A board provider handles its own format before software dispatch.
static TEEC_Result fl_hks_migrate(const struct fl_hks_paramset *input,
                                  TEEC_TempMemoryReference *out) {
    struct fl_hks_blob sealed;
    if (input->count != 1 || fl_hks_wrapped_get(input, 0, &sealed, NULL) || !sealed.size)
        return TEEC_ERROR_BAD_PARAMETERS;
    struct fl_hks_key key = {0};
    TEEC_Result rc = fl_hks_open(&sealed, &key);
    // Rewrap in the same installation, preserving the authenticated alias,
    // access restrictions, key material and purpose. Never return plaintext.
    if (!rc)
        rc = fl_hks_seal(&key, out);
    fl_hks_clear(&key, sizeof key);
    return rc;
}

static TEEC_Result fl_hks_batch_unwrap(const struct fl_hks_blob *slots,
                                       const struct fl_hks_paramset *query,
                                       TEEC_TempMemoryReference *out) {
    // Software WrapKey has no external wrapping alias or auxiliary context.
    // Reject foreign contexts instead of discarding them.
    if (slots[0].size || slots[2].size)
        return TEEC_ERROR_NOT_SUPPORTED;
    struct fl_hks_paramset batch = {0};
    TEEC_Result rc = fl_hks_decode(slots + 3, &batch);
    if (rc)
        return rc;
    enum { LIMIT = 5, CAP = FL_HKS_SEALED_MAX };
    struct fl_hks_param entries[LIMIT] = {0};
    uint8_t *scratch = NULL;
    if (!batch.count || batch.count > LIMIT) {
        rc = TEEC_ERROR_BAD_PARAMETERS;
        goto done;
    }
    scratch = calloc(batch.count, CAP);
    if (!scratch) {
        rc = TEEC_ERROR_OUT_OF_MEMORY;
        goto done;
    }
    for (unsigned i = 0; i < batch.count; ++i) {
        struct fl_hks_blob wrapped;
        rc = fl_hks_wrapped_get(&batch, i, &wrapped, NULL);
        if (rc || !wrapped.size) {
            rc = TEEC_ERROR_BAD_PARAMETERS;
            goto done;
        }
        TEEC_TempMemoryReference part = {.buffer = scratch + i * CAP, .size = CAP};
        rc = fl_hks_unwrap_key(&wrapped, query, &part);
        if (rc)
            goto done;
        entries[i].tag = FL_HKS_PARAM0_BUFFER + i;
        entries[i].blob = (struct fl_hks_blob){(uint32_t)part.size, part.buffer};
    }
    // No caller-visible prefix on failure, including short buffers.
    size_t size = out->size;
    rc = fl_hks_paramset_encode(entries, batch.count, out->buffer, &size);
    if (!rc || rc == TEEC_ERROR_SHORT_BUFFER)
        out->size = size;
done:
    if (scratch) {
        fl_hks_clear(scratch, batch.count * CAP);
        free(scratch);
    }
    fl_hks_paramset_clear(&batch);
    return rc;
}
