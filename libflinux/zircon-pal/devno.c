// SPDX-License-Identifier: GPL-2.0-only
// One device-number namespace per LibLinux core. The callbacks in
// arch/liblinux/fs/devno.c pass major_out as both input and output.
#include <liblinux/devno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum { MAJORS = 512, MINORS = 1 << 20 };
struct region {
    unsigned first, end;
    struct region *next;
    char name[];
};
static struct region *characters[MAJORS], *blocks[MAJORS];
static pthread_mutex_t registry = PTHREAD_MUTEX_INITIALIZER;

static unsigned allocate_major(struct region **table) {
    // Linux 6.6 fs/char_dev.c and block/genhd.c first look for an empty
    // hash bucket. Only char devices have an extended dynamic range.
    unsigned low = table == characters ? 234 : 1;
    for (unsigned i = 254; i >= low; --i)
        if (!table[i] && !table[i + 255] && (i + 510 >= MAJORS || !table[i + 510]))
            return i;
    if (table == characters)
        for (unsigned i = 511; i >= 384; --i)
            if (!table[i])
                return i;
    return 0;
}

static int reserve(struct region **table, unsigned major, unsigned first, int count,
                   const char *name, unsigned *out) {
    if (!name || !out || major >= MAJORS || first >= MINORS || count < 1 ||
        (unsigned)count > MINORS - first)
        return -22;
    unsigned end = first + (unsigned)count;
    pthread_mutex_lock(&registry);
    int rc = -16;
    if (!major)
        major = allocate_major(table);
    if (!major)
        goto done;
    struct region **link = &table[major];
    while (*link && (*link)->end <= first)
        link = &(*link)->next;
    if (*link && (*link)->first < end)
        goto done;
    size_t bytes = strlen(name) + 1;
    struct region *p = malloc(sizeof *p + bytes);
    if (!p) {
        rc = -12;
        goto done;
    }
    p->first = first;
    p->end = end;
    memcpy(p->name, name, bytes);
    p->next = *link;
    *link = p;
    *out = major;
    rc = 0;
done:
    pthread_mutex_unlock(&registry);
    return rc;
}

static void release(struct region **table, unsigned major, unsigned first, int count,
                    const char *name) {
    if (!major || major >= MAJORS || first >= MINORS || count < 1 ||
        (unsigned)count > MINORS - first)
        return;
    pthread_mutex_lock(&registry);
    for (struct region **link = &table[major]; *link; link = &(*link)->next) {
        struct region *p = *link;
        if (p->first == first && p->end == first + (unsigned)count &&
            (!name || !strcmp(name, p->name))) {
            *link = p->next;
            free(p);
            break;
        }
    }
    pthread_mutex_unlock(&registry);
}

int liblinux_pal_register_chrdev_region(unsigned major, unsigned first, int count,
                                        const char *name, unsigned *out) {
    return reserve(characters, major, first, count, name, out);
}
void liblinux_pal_unregister_chrdev_region(unsigned major, unsigned first, int count) {
    release(characters, major, first, count, NULL);
}
int liblinux_pal_register_blkdev_region(unsigned major, const char *name, unsigned *out) {
    return reserve(blocks, major, 0, MINORS, name, out);
}
void liblinux_pal_unregister_blkdev_region(unsigned major, const char *name) {
    if (name)
        release(blocks, major, 0, MINORS, name);
}
