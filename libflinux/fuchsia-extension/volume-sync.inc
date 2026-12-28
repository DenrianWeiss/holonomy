#define IO_CACHE_SLOTS 32
static struct {
    pthread_mutex_t lock;
    void *file;
    uint64_t id;
    unsigned op;
} io_cache[IO_CACHE_SLOTS];
static pthread_once_t io_cache_once = PTHREAD_ONCE_INIT;
static void io_cache_init(void) {
    for (size_t i = 0; i < IO_CACHE_SLOTS; ++i)
        pthread_mutex_init(&io_cache[i].lock, NULL);
}

static size_t io_cache_index(uint64_t id, unsigned op) {
    uint64_t h = id * 0x9e3779b97f4a7c15ULL + (uint64_t)op * 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 31;
    return (size_t)h & (IO_CACHE_SLOTS - 1);
}

static void *io_cache_take(uint64_t id, unsigned op) {
    size_t i = io_cache_index(id, op);
    void *file = NULL;
    pthread_mutex_lock(&io_cache[i].lock);
    if (io_cache[i].file && io_cache[i].id == id && io_cache[i].op == op) {
        file = io_cache[i].file;
        io_cache[i].file = NULL;
        io_cache[i].id = 0;
        io_cache[i].op = 0;
    }
    pthread_mutex_unlock(&io_cache[i].lock);
    return file;
}

// The same worker performs all writes, label, final fsync and rollback of a
// combined store. Never lend this open file to an unrelated cache lookup.
struct fl_staged_writer {
    void *file;
    uint64_t id, pending_end;
    unsigned submits;
    uint64_t submit_ns, wait_ns;
};
static _Thread_local struct fl_staged_writer staged_writer;

// A staged writer belongs to its worker. Its last reference must be
// released before that worker signals completion and loses its TLS.
void fl_volume_finish_worker(void) {
    void *file = staged_writer.file;
    staged_writer = (struct fl_staged_writer){0};
    if (file)
        fs.__fput_sync(file);
}

// After all RPC workers have joined, drop every file reference, including
// read-only hits which never go through the writeback/rollback path.
static unsigned io_cache_drain(void) {
    pthread_once(&io_cache_once, io_cache_init);
    fl_volume_finish_worker();
    unsigned count = 0;
    for (size_t i = 0; i < IO_CACHE_SLOTS; ++i) {
        pthread_mutex_lock(&io_cache[i].lock);
        void *file = io_cache[i].file;
        io_cache[i].file = NULL;
        io_cache[i].id = 0;
        io_cache[i].op = 0;
        pthread_mutex_unlock(&io_cache[i].lock);
        if (file) {
            fs.__fput_sync(file);
            ++count;
        }
    }
    return count;
}

static int io_cache_retire(uint64_t id, int sync, long *result) {
    pthread_once(&io_cache_once, io_cache_init);
    void *writer = io_cache_take(id, 2);
    void *reader = io_cache_take(id, 3);
    if (staged_writer.file && staged_writer.id == id) {
        // An unpublished object has only one writer. Release a collateral
        // cache entry as well if a caller populated one during this store.
        if (writer)
            fs.__fput_sync(writer);
        writer = staged_writer.file;
#ifdef FL_CORE_LAUNCH
        char msg[192];
        snprintf(msg, sizeof msg,
                 "FL_VOL_PIPE object=%llu submits=%u submit_ms=%llu wait_ms=%llu final=%d\n",
                 (unsigned long long)id, staged_writer.submits,
                 (unsigned long long)(staged_writer.submit_ns / 1000000),
                 (unsigned long long)(staged_writer.wait_ns / 1000000), sync);
        zx_debug_write(msg, strlen(msg));
#endif
        staged_writer = (struct fl_staged_writer){0};
    }
    int handled = sync && writer;
    if (handled)
        *result = fs.vfs_fsync(writer, 0);
    if (writer)
        fs.__fput_sync(writer);
    if (reader)
        fs.__fput_sync(reader);
    return handled;
}

// Linux sync_file_range(WRITE) starts WB_SYNC_NONE and may skip busy
// pages. Submit the newest full window before draining its predecessor via
// WB_SYNC_ALL, which both retries skipped pages and reports deferred errors.
// At most two windows per worker are outstanding. Final vfs_fsync drains
// the last submitted range, any partial tail and the label. On timeout or
// error the existing op 6 closes this writer and unlinks the private inode.
int fl_volume_writeback_window(uint64_t id, uint64_t end, long *result) {
    if (!fs.file_write_and_wait_range || !end || end > INT64_MAX ||
        end % FL_VOLUME_DIRTY_WINDOW)
        return 0;
    pthread_once(&io_cache_once, io_cache_init);
    const uint64_t start = end - FL_VOLUME_DIRTY_WINDOW;
    struct fl_staged_writer *w = &staged_writer;
    if (w->file && (w->id != id || w->pending_end != start))
        return 0;
    void *writer = w->file ? w->file : io_cache_take(id, 2);
    if (!writer)
        return 0;
    if (!fs.sync_file_range) {
        *result = fs.file_write_and_wait_range(writer, (int64_t)start, (int64_t)(end - 1));
        fs.__fput_sync(writer);
        return 1;
    }
    w->file = writer;
    w->id = id;
    uint64_t at = zx_deadline_after(0);
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    struct sign_window before = sample_sign_window();
    long free_before = buddy_free_pages ? __atomic_load_n(buddy_free_pages, __ATOMIC_RELAXED) : -1;
#endif
    enum { FL_SYNC_FILE_RANGE_WRITE = 2 };
    *result = fs.sync_file_range(writer, (int64_t)start, FL_VOLUME_DIRTY_WINDOW,
                                 FL_SYNC_FILE_RANGE_WRITE);
    uint64_t elapsed = zx_deadline_after(0) - at;
    w->submit_ns += elapsed;
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    if (elapsed >= 100000000 || *result) {
        struct sign_window after = sample_sign_window();
        long free_after = buddy_free_pages ? __atomic_load_n(buddy_free_pages, __ATOMIC_RELAXED) : -1;
        char line[320];
        int n = snprintf(line, sizeof line,
            "FL_VOL_SUBMIT object=%llu end=%llu ms=%llu buddy=%ld/%ld cpu_ms=%lld queue_ms=%lld fault_ms=%lld lock_ms=%lld bio=%u/%u rc=%ld\n",
            (unsigned long long)id, (unsigned long long)end, (unsigned long long)elapsed / 1000000,
            free_before, free_after,
            before.valid && after.valid ?
                (long long)(after.runtime.cpu_time - before.runtime.cpu_time) / 1000000 : -1LL,
            before.valid && after.valid ?
                (long long)(after.runtime.queue_time - before.runtime.queue_time) / 1000000 : -1LL,
            before.valid && after.valid ?
                (long long)(after.runtime.page_fault_time - before.runtime.page_fault_time) / 1000000 : -1LL,
            before.valid && after.valid ?
                (long long)(after.runtime.lock_contention_time - before.runtime.lock_contention_time) / 1000000 : -1LL,
            after.queued - before.queued, after.completed - before.completed, *result);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, (size_t)n);
    }
#endif
    if (*result)
        return 1;
    ++w->submits;
    if (w->pending_end) {
        at = zx_deadline_after(0);
        *result = fs.file_write_and_wait_range(writer, (int64_t)(start - FL_VOLUME_DIRTY_WINDOW),
                                                (int64_t)(start - 1));
        w->wait_ns += zx_deadline_after(0) - at;
    }
    w->pending_end = end;
    return 1;
}
