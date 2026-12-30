// SPDX-License-Identifier: GPL-2.0-only
// OpenHarmony drivers/android/binder.c keeps the most recently delivered
// sender on the Binder thread, independently of the reply routing stack.
struct sender_tokens {
    uint64_t self, first;
};
struct binder_sender {
    struct sender_tokens tokens;
    uint64_t pid;
};
struct incoming_sender {
    struct binder_sender value;
    int ready;
};
static _Thread_local struct binder_sender last_sender;

// The caller's binder_transaction_data may contain arbitrary pid/uid fields.
// Resolve credentials under the guest gate after any endpoint wait.
static void stamp_sender(struct tx *tx, struct sender_tokens *identity) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    tx->pid = pid;
    tx->uid = uid;
    *identity = (struct sender_tokens){native_id(), native_first_id()};
}

// The commercial invoker uses a distinct 40-byte sender-info layout.
// Record it only after successful copyout, scoped to this Binder generation.
// The service-specific one-way extension is opt-in at the delivery site.
static _Atomic unsigned sender_info_owner;

static void sender_info_received(unsigned long req, unsigned owner) {
    if (req == 0xc0286220UL && owner)
        atomic_store_explicit(&sender_info_owner, owner, memory_order_relaxed);
}

static unsigned async_sender_generation(unsigned pid) {
    return fl_pidns_root() ? 0 : fl_session_generation(pid);
}

static int live_async_sender(unsigned owner, unsigned pid, unsigned generation) {
    int sid, group;
    return owner && owner == atomic_load_explicit(&sender_info_owner, memory_order_relaxed) &&
           pid && pid < FL_PID_LIMIT && generation && !fl_pidns_root() &&
           !fl_session_query(pid, &sid, &group) && fl_session_generation(pid) == generation;
}

static void prepare_sender(struct incoming_sender *pending, struct tx *tx, struct sender_tokens identity,
                           unsigned cmd, int retain_async_pid) {
    // Linux binder_transaction() supplies t->from only for synchronous
    // requests. An explicitly negotiated receiver may also consume the
    // authenticated PID for one-way calls. Replies never carry it.
    if (cmd == 0x80407203U || ((tx->flags & 1U) && !retain_async_pid))
        tx->pid = 0;
    pending->value = (struct binder_sender){identity, tx->pid};
    pending->ready = 1;
}

static void commit_sender(const struct incoming_sender *pending) {
    if (pending->ready)
        last_sender = pending->value;
}

static size_t sender_ioctl(unsigned long req, uint64_t out[5]) {
    // bit 0 = access token, bit 2 = real sender pid. There is no PID
    // namespace translation here.
    if (req == 0xc008621eUL) {
        out[0] = 1U | (1U << 2);
        return 8;
    }
    // The downloaded ARM64 BinderInvoker uses a 32-byte access_token
    // instead of the 16-byte OpenHarmony layout. PID follows that record.
    switch (req) {
    case 0xc010621fUL: case 0xc020621fUL:
    case 0xc0186220UL: case 0xc0286220UL:
        break;
    default:
        return 0;
    }
    size_t size = (req >> 16) & 0x3fff;
    memset(out, 0, size);
    out[0] = last_sender.tokens.self;
    out[1] = last_sender.tokens.first;
    if ((req & 0xffff) == 0x6220)
        out[size / 8 - 1] = last_sender.pid;
    return size;
}
