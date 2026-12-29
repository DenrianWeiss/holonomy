// SPDX-License-Identifier: GPL-2.0-only
// Per-guest session table, never host task IDs.
unsigned fl_session_netns(void) {
    return sessions ? sessions->netns[self] : 0;
}
int fl_netns_alive(unsigned id) {
    if (!sessions || !id)
        return 1;
    for (int i = 1; i < FL_PID_LIMIT; ++i)
        if (sessions->netns[i] == id && sessions->member[i])
            return 1;
    return 0;
}
int fl_pidns_root(void) {
    return sessions ? (unsigned)sessions->pidns[self] : 0;
}
int fl_pidns_outer(int id) {
    uint64_t ns = sessions ? sessions->pidns[self] : 0;
    if (!ns || !id || id >= FL_PID_LIMIT)
        return id;
    int root = (unsigned)ns;
    if (id == root)
        return -3;
    int target = id == 1 ? root : id;
    if (!valid(target) || sessions->pidns[target] != ns || !sessions->member[target])
        return -3;
    return target;
}
int fl_pidns_inner(int id) {
    uint64_t ns = sessions ? sessions->pidns[self] : 0;
    if (!ns || !valid(id))
        return id;
    if (sessions->pidns[id] != ns || !sessions->member[id])
        return 0;
    return (unsigned)id == (unsigned)ns ? 1 : id;
}
