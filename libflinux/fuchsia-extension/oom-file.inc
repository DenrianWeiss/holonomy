// proc/<pid>/oom_score_adj is a live proc entry, never a workspace file.
static const struct file oom_node = {"/proc/self/oom_score_adj", NULL, 0, 0100644};
static int oom_target(const char *path) {
    if (strncmp(path, "/proc/", 6))
        return 0;
    const char *s = path + 6;
    if (!strcmp(s, "self/oom_score_adj") || !strcmp(s, "thread-self/oom_score_adj")) {
        unsigned p, u, g;
        guest_ids(&p, &u, &g);
        return p;
    }
    if (*s < '1' || *s > '9')
        return 0;
    unsigned p = 0;
    while (*s >= '0' && *s <= '9') {
        p = p * 10 + (*s++ - '0');
        if (p >= FL_PID_LIMIT)
            return 0;
    }
    return !strcmp(s, "/oom_score_adj") ? (int)p : 0;
}

static long oom_path_call(int target, long nr, uint64_t *x) {
    unsigned uid, gid;
    int writing = (nr == FL_openat && !(x[2] & 0x200000) && (x[2] & 3)) ||
                  (nr == FL_faccessat && (x[2] & 2));
    int rc = guest_oom_adj(target, writing, NULL, &uid, &gid);
    if (rc)
        return rc == -3 && nr != FL_fstat ? -2 : rc;
    if (nr == FL_faccessat)
        return x[2] & 1 ? -13 : 0;
    if (nr == FL_readlinkat)
        return -22;
    if (nr == FL_openat) {
        if ((x[2] & 192) == 192)
            return -17;
        if (x[2] & 0x10000)
            return -20;
        if ((x[2] & 3) == 3)
            return -22;
        for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; i++) {
            if (handles[i].file)
                continue;
            fd_set_file(i, &oom_node);
            handles[i].oom_pid = target;
            handles[i].oom_generation = fl_session_generation(target);
            handles[i].flags = x[2] & (3 | 0x200000);
            handles[i].cloexec = x[2] & 0x80000;
            return i;
        }
        return -24;
    }
    uint64_t st[16] = {1, 0x100000UL + target, oom_node.mode | (1UL << 32),
                       uid | ((uint64_t)gid << 32), 0, 0, 0, 4096};
    return copyout(nr == FL_fstat ? x[1] : x[2], st, sizeof st) < 0 ? -14 : 0;
}

static int parse_oom(const char *s, size_t n, int *score) {
    if (n && s[n - 1] == '\n')
        n--;
    int negative = n && *s == '-';
    if (negative || (n && *s == '+')) {
        n--;
        s++;
    }
    if (!n)
        return -22;
    int v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9')
            return -22;
        v = 10 * v + s[i] - '0';
        if (v > 1000)
            return -22;
    }
    *score = negative ? -v : v;
    return 0;
}

static long oom_io(int fd, long nr, uint64_t *x) {
    int target = handles[fd].oom_pid;
    int writing = nr == FL_write || nr == FL_pwrite64;
    unsigned flags = handles[description(fd)].flags;
    if ((flags & 0x200000) || (flags & 3) == (writing ? 0u : 1u))
        return -9;
    size_t pos = nr == FL_read || nr == FL_write ? handles[description(fd)].pos : x[3];
    if (pos > INT64_MAX)
        return -22;
    if (!x[2])
        return 0;
    char text[32];
    int score, rc;
    if (writing) {
        if (x[2] > sizeof text)
            return -22;
        if (__arch_copy_from_user(text, (void *)x[1], x[2]))
            return -14;
        rc = parse_oom(text, x[2], &score);
        if (!rc)
            rc = guest_oom_adj(target, 1, &score, NULL, NULL);
        if (rc)
            return rc;
        if (nr == FL_write)
            handles[description(fd)].pos += x[2];
        return x[2];
    }
    rc = guest_oom_adj(target, 0, &score, NULL, NULL);
    if (rc)
        return rc;
    size_t n = snprintf(text, sizeof text, "%d\n", score);
    if (pos >= n)
        return 0;
    n -= pos;
    if (x[2] < n)
        n = x[2];
    if (copyout(x[1], text + pos, n) < 0)
        return -14;
    if (nr == FL_read)
        handles[description(fd)].pos += n;
    return n;
}
