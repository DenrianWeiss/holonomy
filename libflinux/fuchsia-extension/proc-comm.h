#pragma once
#include <stddef.h>
#include <stdint.h>

struct proc_comm_ref {
    uint64_t generation;
    unsigned id, tid;
    int own, tid_node;
};
int proc_comm_path(const char *, struct proc_comm_ref *);
int proc_comm_owner(unsigned, unsigned *, unsigned *);
int proc_comm_read(const struct proc_comm_ref *, char *, size_t);
long proc_comm_write(const struct proc_comm_ref *, unsigned, const void *, size_t);
