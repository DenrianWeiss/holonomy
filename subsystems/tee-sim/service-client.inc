// SPDX-License-Identifier: GPL-2.0-only
static enum fl_service_kind service_kind(const TEEC_UUID *id) {
    if (!memcmp(id, &fl_huks_uuid, sizeof *id))
        return FL_HUKS;
    if (!memcmp(id, &fl_account_uuid, sizeof *id))
        return FL_ACCOUNT;
    if (!memcmp(id, &fl_companion_uuid, sizeof *id))
        return FL_COMPANION;
    return FL_NO_SERVICE;
}

static bool service_allowed(const struct fl_tc_file *f, enum fl_service_kind kind) {
    if (kind == FL_COMPANION)
        return iam_client(f);
#if defined(FL_TEE_SIM) || defined(FL_TEE_HOST)
    const char *domain = guest_domain();
    unsigned uid = kind == FL_ACCOUNT ? 3058 : 3510;
#ifdef FL_TEE_SIM
    unsigned pid, effective, gid;
    guest_ids(&pid, &effective, &gid);
    if (!pid || effective != uid)
        return false;
#endif
    return (kind == FL_ACCOUNT || kind == FL_HUKS) &&
           f->imported && f->login_setup && f->package_len && !f->privileged &&
           exe_path && !strcmp(exe_path, "/system/bin/sa_main") &&
           guest_real_uid() == uid && domain &&
           !strcmp(domain, kind == FL_ACCOUNT ? "u:r:accountmgr:s0" : "u:r:huks_service:s0");
#else
    return false;
#endif
}

static int service_open(enum fl_service_kind kind, struct fl_tc_file *f, TEEC_Session *s,
                        struct fl_tc_request *r) {
    if (r->command != GLOBAL_CMD_ID_OPEN_SESSION || r->login != TEEC_LOGIN_IDENTIFY ||
        r->login_data || r->session || r->types != (kind == FL_HUKS ? TEEC_VALUE_OUTPUT : 0) ||
        !!r->file_buffer != !!r->file_size || r->file_size > (8u << 20))
        return -22;
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    r->result = fl_iz_active()
        ? TEEK_OpenSession(&f->ctx, s, &r->uuid, r->login, NULL, &op, &r->origin)
        : fl_service_open(&f->ctx, s, kind, &op, &r->origin);
    if (!r->result) {
        if (kind == FL_HUKS && (store(r->params[0].buffer, &op.params[0].value.a, 4) ||
                                store(r->params[0].offset, &op.params[0].value.b, 4))) {
            TEEK_CloseSession(s);
            return -14;
        }
        r->session = s->session_id;
    }
    return 0;
}

// Decode only buffers belonging to the negotiated command ABI. Unsupported
// commands and cancelled requests never read key material or TA images.
static int service_request(enum fl_service_kind kind, TEEC_Session *s, struct fl_tc_request *r) {
    TEEC_Operation op = {.started = 1, .paramTypes = r->types, .cancel_flag = !!r->started};
    uint32_t required = 0;
    const struct fl_huks_command *huks_call = NULL;
    if (kind == FL_HUKS) {
        huks_call = fl_huks_command(r->command);
        if (huks_call)
            required = huks_call->types;
    }
    if (kind == FL_ACCOUNT) {
        if (r->command == FL_ACCOUNT_GET)
            required = 0x21;
        if (r->command == FL_ACCOUNT_TIME)
            required = 0x61;
        if (r->command == FL_ACCOUNT_MIGRATE)
            required = 0x55;
        if (r->command == FL_ACCOUNT_SET)
            required = 0x5511;
        if (r->command == FL_ACCOUNT_DELETE)
            required = 0x51;
        if (r->command == FL_ACCOUNT_APPLY)
            required = 0x65;
        if (r->command == FL_ACCOUNT_VERIFY)
            required = 0x655;
    }
    if (kind == FL_COMPANION && fl_companion_command(r->command))
        required = FL_COMPANION_TYPES;
    if (!required || r->types != required || op.cancel_flag) {
        r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
        return 0;
    }
    uint32_t capacities[4] = {0};
    // The wire contains independent memrefs. Align their private copies
    // even when an earlier input has an odd length (e.g. companion data).
    size_t total = 0, allocated = 0, offsets[4] = {0};
    for (unsigned i = 0; i < 4; ++i) {
        struct fl_tc_param p = r->params[i];
        unsigned type = (required >> (4 * i)) & 15;
        if (type == TEEC_VALUE_INPUT || type == TEEC_VALUE_INOUT) {
            if (load(&op.params[i].value.a, p.buffer, 4) || load(&op.params[i].value.b, p.offset, 4))
                return -14;
        } else if (type == TEEC_MEMREF_TEMP_INPUT || type == TEEC_MEMREF_TEMP_OUTPUT ||
                   type == TEEC_MEMREF_TEMP_INOUT) {
            if (p.offset)
                return -22;
            if (load(&capacities[i], p.size_addr, 4))
                return -14;
            if (capacities[i] > FL_SERVICE_MAX_BYTES - total ||
                (capacities[i] && !p.buffer))
                return -22;
            total += capacities[i];
            const size_t align = _Alignof(max_align_t);
            offsets[i] = (allocated + align - 1) & ~(align - 1);
            allocated = offsets[i] + capacities[i];
        }
    }
    unsigned char *scratch = total ? calloc(1, allocated) : NULL;
    if (total && !scratch)
        return -12;
    int rc = -14;

    for (unsigned i = 0; i < 4; ++i) {
        unsigned type = (required >> (4 * i)) & 15;
        if (type < TEEC_MEMREF_TEMP_INPUT || type > TEEC_MEMREF_TEMP_INOUT)
            continue;
        if (capacities[i])
            op.params[i].tmpref = (TEEC_TempMemoryReference){scratch + offsets[i], capacities[i]};
        bool output = type == TEEC_MEMREF_TEMP_OUTPUT ||
                      (huks_call && (huks_call->output_mask & (1u << i)));
        if (!output && (type == TEEC_MEMREF_TEMP_INPUT || type == TEEC_MEMREF_TEMP_INOUT) &&
            capacities[i] && load(scratch + offsets[i], r->params[i].buffer, capacities[i]))
            goto done;
    }
#ifdef FL_TEE_SIM
    zx_time_t started = zx_clock_get_monotonic();
#endif
#if defined(FL_TEE_SIM) || defined(FL_TEE_GATE_TEST)
    // The remote service owns its storage, including first-use setup.
    // Only the local provider may call back into the guest during setup.
    bool remote = fl_iz_active();
    bool detached = kind == FL_HUKS && r->command == FL_HUKS_GENERATE_KEY &&
                    (remote || fl_huks_local_generation_ready());
    if (detached) {
        pthread_mutex_lock(&tc_work);
        tc_busy = s;
        unlock_guest();
        r->result = remote ? TEEK_InvokeCommand(s, r->command, &op, &r->origin)
                           : fl_huks_local_generate(s, &op, &r->origin);
        lock_guest();
        tc_busy = NULL;
        pthread_mutex_unlock(&tc_work);
    } else
#endif
        r->result = TEEK_InvokeCommand(s, r->command, &op, &r->origin);
#ifdef FL_TEE_SIM
    zx_time_t finished = zx_clock_get_monotonic();
    if (remote && detached) {
        // Capture even sub-100 ms generations. The measurement includes
        // the round trip and reacquiring the guest gate, as FL_HUKS_SLOW does.
        char line[144];
        snprintf(line, sizeof line,
                 "FL_HUKS_RPC tid=%u cmd=%u start_ms=%ld dt_us=%ld result=%x\n",
                 fl_signal_reader(), r->command, (long)(started / 1000000),
                 (long)((finished - started) / 1000), r->result);
        zx_debug_write(line, strlen(line));
    }
    if (kind == FL_HUKS && finished - started >= 100000000) {
        static unsigned slow;
        unsigned n = ++slow;
        if (n <= 16 || !(n & (n - 1))) {
            char line[144];
            snprintf(line, sizeof line,
                     "FL_HUKS_SLOW tid=%u cmd=%u start_ms=%ld dt_ms=%ld unlocked=%u n=%u\n",
                     fl_signal_reader(), r->command, (long)(started / 1000000),
                     (long)((finished - started) / 1000000), (unsigned)detached, n);
            zx_debug_write(line, strlen(line));
        }
    }
#endif
    for (unsigned i = 0; i < 4; ++i) {
        struct fl_tc_param p = r->params[i];
        unsigned type = (required >> (4 * i)) & 15;
        if (r->result == TEEC_SUCCESS && (type == TEEC_VALUE_OUTPUT || type == TEEC_VALUE_INOUT) &&
            (store(p.buffer, &op.params[i].value.a, 4) || store(p.offset, &op.params[i].value.b, 4)))
            goto done;
        bool writeback = type == TEEC_MEMREF_TEMP_OUTPUT || type == TEEC_MEMREF_TEMP_INOUT ||
                         (huks_call && (huks_call->output_mask & (1u << i)));
        bool size_writeback = writeback || (huks_call && (huks_call->size_mask & (1u << i)));
        if (!size_writeback || (r->result != TEEC_SUCCESS && r->result != TEEC_ERROR_SHORT_BUFFER))
            continue;
        uint32_t returned = op.params[i].tmpref.size;
        if (r->result == TEEC_SUCCESS && returned > capacities[i])
            goto done;
        if (r->result != TEEC_SUCCESS && returned > FL_SERVICE_MAX_BYTES)
            goto done;
        if (r->result == TEEC_SUCCESS && writeback && returned &&
            store(p.buffer, op.params[i].tmpref.buffer, returned))
            goto companion_failure;
        if (store(p.size_addr, &returned, 4))
            goto companion_failure;
        continue;
companion_failure:
        if (kind == FL_COMPANION)
            TEEK_CloseSession(s);
        goto done;
    }
    rc = 0;
done:
    for (size_t i = 0; i < allocated; ++i)
        ((volatile unsigned char *)scratch)[i] = 0;
    free(scratch);
    return rc;
}

static void service_sample(enum fl_service_kind kind, unsigned cmd, const struct fl_tc_request *r,
                           long rc) {
#ifdef FL_TEE_SIM
    // A hot failure in one command must not mask other operations.
    if (kind == FL_HUKS && cmd == FL_TC_SEND) {
        static unsigned hits[65][3];
        unsigned index = r->command < 64 ? r->command : 64;
        unsigned n = ++hits[index][rc ? 2 : r->result ? 1 : 0];
        if (n <= 4 || !(n & (n - 1))) {
            char line[164];
            snprintf(line, sizeof line,
                     "FL_HUKS_CMD tid=%u cmd=%u rc=%ld result=%x n=%u ms=%llu\n",
                     fl_signal_reader(), r->command, rc, rc ? 0 : r->result, n,
                     (unsigned long long)(zx_clock_get_monotonic()/1000000));
            zx_debug_write(line, strlen(line));
        }
    }
    static unsigned counts[4][3][2];
    unsigned which = cmd == FL_TC_OPEN ? 0 : cmd == FL_TC_SEND ? 1 : 2;
    unsigned n = ++counts[kind][which][rc != 0 || (cmd != FL_TC_CLOSE && r->result)];
    if (n <= 8 || !(n & (n - 1))) {
        char line[160];
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        snprintf(line, sizeof line,
                 "FL_TA_SERVICE pid=%u service=%s ioctl=%x cmd=%u types=%x rc=%ld result=%x samples=%u\n",
                 pid, kind == FL_HUKS ? "huks" : kind == FL_ACCOUNT ? "account" : "companion",
                 cmd, r->command, r->types, rc, rc || cmd == FL_TC_CLOSE ? 0 : r->result, n);
        zx_debug_write(line, strlen(line));
    }
#else
    (void)kind;
    (void)cmd;
    (void)r;
    (void)rc;
#endif
}
