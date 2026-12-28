// SPDX-License-Identifier: GPL-2.0-only
// Each runner is the sole writer of its public process summary. Readers
// cannot request argv, guest addresses, handles or per-thread data. The
// private OOM VMO is shared only by supervisors. Never wait on a writer
// that might die while publishing.
static struct proc_summary proc_local;
static void proc_publish(int sample) {
    if (!tasks || pid <= 0 || pid >= FL_PID_LIMIT)
        return;
    struct proc_pages pages = {0};
    int have_pages = sample && !proc_page_sample(&pages, sample == 2);
    unsigned generation = fl_session_generation(pid);
    if (!generation || !(unsigned)tasks->owner[pid])
        return;
    struct proc_slot *slot = &tasks->proc[pid];
    const char *domain = guest_domain();
    struct proc_summary *s = &proc_local;
    s->generation = generation;
    s->parent = fl_session_parent();
    s->parent_generation = fl_session_generation(s->parent);
    s->started = proc_started[1];
    s->nice = cred.nice;
    s->uid[0] = cred.ruid;
    s->uid[1] = cred.uid;
    s->uid[2] = cred.suid;
    s->gid[0] = cred.rgid;
    s->gid[1] = cred.gid;
    s->gid[2] = cred.sgid;
    s->rsslim = limits[5][0];
    s->domain[0] = 0;
    if (domain && strlen(domain) < sizeof s->domain)
        strcpy(s->domain, domain);
    proc_task_comm(1, s->comm);
    if (sample) {
        if (have_pages) {
            s->pages[0] = pages.total;
            s->pages[1] = pages.resident;
            if (pages.resident > s->peak_pages)
                s->peak_pages = pages.resident;
            s->pages[2] = pages.shared;
            s->pages[3] = pages.text;
            s->pages[4] = pages.data;
        }
        int64_t cpu = retired_cpu;
        for (unsigned i = 1; i < FL_THREAD_SLOTS; ++i) {
            if (!signals[i].live)
                continue;
            int64_t t = itimer_runtime(i);
            if (t > 0)
                cpu = itimer_add(cpu, t);
        }
        s->ticks = cpu / itimer_tick;
        s->sampled = zx_clock_get_monotonic();
    }
    unsigned sequence = atomic_load(&slot->sequence) & ~1u;
    atomic_store(&slot->sequence, sequence + 1);
    for (unsigned i = 0; i < PROC_WORDS; ++i) {
        uint64_t word;
        memcpy(&word, (const char *)s + i * sizeof word, sizeof word);
        atomic_store_explicit(&slot->words[i], word, memory_order_release);
    }
    atomic_store(&slot->sequence, sequence + 2);
}

void proc_task_domain_changed(void) {
    proc_publish(0);
}

// Sampling all VMARs for every syscall would make polling a service
// expensive. Refresh at a syscall boundary only when a reader requested it.
static void proc_refresh(void) {
    // A remote stat reader requests a sample, not one scan per worker.
    // Claim before waiting on the guest gate. A new request racing the
    // map walk is satisfied by this publication if still fresh.
    static atomic_flag busy = ATOMIC_FLAG_INIT;
    if (!tasks || pid <= 0 || pid >= FL_PID_LIMIT ||
        !atomic_load_explicit(&tasks->proc[pid].refresh, memory_order_relaxed) ||
        atomic_flag_test_and_set_explicit(&busy, memory_order_acquire))
        return;
#ifdef LOG
    int64_t start = zx_clock_get_monotonic();
#endif
    lock_guest();
    if (atomic_exchange(&tasks->proc[pid].refresh, 0) &&
        (!proc_local.sampled || zx_clock_get_monotonic() - proc_local.sampled > 1000000000)) {
#ifdef LOG
        int64_t acquired = zx_clock_get_monotonic();
#endif
        proc_publish(2);
#ifdef LOG
        static unsigned slow;
        int64_t end = zx_clock_get_monotonic();
        if (end - start >= 25000000 && ++slow <= 8)
            LOG("FL_PROC_REFRESH pid=%d start_ms=%lld queue_us=%lld sample_us=%lld\n",
                pid, (long long)(start / 1000000), (long long)((acquired - start) / 1000),
                (long long)((end - acquired) / 1000));
#endif
    }
    unlock_guest();
    atomic_flag_clear_explicit(&busy, memory_order_release);
}

static int proc_summary_read(unsigned id, struct proc_summary *s, unsigned *thread_count) {
    if (!tasks || !id || id >= FL_PID_LIMIT)
        return -2;
    const struct proc_slot *slot = &tasks->proc[id];
    unsigned seq = atomic_load(&slot->sequence);
    uint64_t owner = tasks->owner[id];
    if (!seq || (seq & 1) || !(unsigned)owner)
        return -2;
    for (unsigned i = 0; i < PROC_WORDS; ++i) {
        uint64_t word = atomic_load_explicit(&slot->words[i], memory_order_acquire);
        memcpy((char *)s + i * sizeof word, &word, sizeof word);
    }
    if (atomic_load(&slot->sequence) != seq || !s->generation ||
        s->generation != fl_session_generation(id) || (owner >> 32) != s->uid[0] ||
        s->domain[sizeof s->domain - 1] || !s->domain[0])
        return -2;
    if (cred.uid && !(cred.effective & (1ull << 19)) &&
        (cred.uid != s->uid[0] || cred.uid != s->uid[1] || cred.uid != s->uid[2])) {
        if (!guest_hidepid())
            return -13;
        if (cred.gid != 3009 && !guest_supplementary_group(3009))
            return -2;
    }
    if (!security_proc_read(guest_domain(), s->domain))
        return -13;
    if (atomic_load(&slot->sequence) != seq || tasks->owner[id] != owner ||
        s->generation != fl_session_generation(id))
        return -2;
    *thread_count = (unsigned)owner;
    if (s->parent && (s->parent_generation != fl_session_generation(s->parent) ||
                      !(unsigned)tasks->owner[s->parent]))
        s->parent = 1;
    return 0;
}

unsigned proc_next_pid(unsigned start) {
    if (!start)
        start = 1;
    if (!tasks)
        return start <= (unsigned)pid ? (unsigned)pid : 0;
    for (unsigned word = start / 64; word < TASK_WORDS; ++word) {
        if (!(tasks->groups[word / 64] & (1ull << (word % 64)))) {
            word |= 63;
            continue;
        }
        uint64_t bits = tasks->bits[word];
        if (word == start / 64)
            bits &= UINT64_MAX << (start % 64);
        while (bits) {
            unsigned id = 64 * word + __builtin_ctzll(bits);
            struct proc_summary s;
            unsigned threads;
            if (id == (unsigned)pid || !proc_summary_read(id, &s, &threads))
                return id;
            bits &= bits - 1;
        }
    }
    return 0;
}

static int proc_public_text(unsigned id, const char *p, char *buf, size_t capacity) {
    if (!strncmp(p, "/task/", 6)) {
        p += 6;
        if (proc_task_number(&p) != id)
            return -2;
    }
    if (strcmp(p, "/comm") && strcmp(p, "/stat") && strcmp(p, "/statm") && strcmp(p, "/status"))
        return -2;
    struct proc_summary s;
    unsigned threads;
    int rc = proc_summary_read(id, &s, &threads);
    if (rc)
        return rc;
    int sid, pg;
    if (fl_session_query(id, &sid, &pg))
        return -2;
    char state = tasks->proc[id].zombie ? 'Z' : 'R';
    if (children[id] && !zx_object_wait_one(children[id], ZX_PROCESS_TERMINATED, 0, NULL))
        state = 'Z';
    if ((!strcmp(p, "/stat") || !strcmp(p, "/statm")) &&
        zx_clock_get_monotonic() - s.sampled > 1000000000)
        atomic_store(&tasks->proc[id].refresh, 1);
    int n;
    if (!strcmp(p, "/comm"))
        n = snprintf(buf, capacity, "%s\n", s.comm);
    else if (!strcmp(p, "/statm"))
        n = snprintf(buf, capacity, "%lu %lu %lu %lu 0 %lu 0\n",
                     (unsigned long)s.pages[0], (unsigned long)s.pages[1], (unsigned long)s.pages[2],
                     (unsigned long)s.pages[3], (unsigned long)s.pages[4]);
    else if (!strcmp(p, "/stat"))
        n = proc_stat_format(buf, capacity, id, s.comm, state, s.parent, pg, sid,
                             s.ticks, s.nice, threads, s.started, s.pages[0], s.pages[1],
                             s.rsslim, 0, 0, 17, 0);
    else {
        for (size_t i = 0; s.comm[i]; ++i)
            if (s.comm[i] == '\r' || s.comm[i] == '\n')
                s.comm[i] = '?';
        n = snprintf(buf, capacity, "Name:\t%s\nState:\t%c (%s)\nTgid:\t%u\nPid:\t%u\nPPid:\t%u\n"
                     "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\nThreads:\t%u\n",
                     s.comm, state, state == 'Z' ? "zombie" : "running", id, id, s.parent,
                     s.uid[0], s.uid[1], s.uid[2], s.uid[1],
                     s.gid[0], s.gid[1], s.gid[2], s.gid[1], threads);
    }
    if (fl_session_generation(id) != s.generation || !(unsigned)tasks->owner[id])
        return -2;
    return n < 0 || (size_t)n >= capacity ? -75 : n;
}
