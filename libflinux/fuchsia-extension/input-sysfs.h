// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "input-tree.h"
#include <stdio.h>
#include <string.h>
// Linux bitmap_print_to_pagebuf uses the most significant nonzero word first.
static void vi_bitmap(char out[208], const uint8_t *bits, size_t bytes) {
    size_t used = 0;
    for (size_t i = (bytes+7)/8; i--;) {
        uint64_t word = 0;
        memcpy(&word, bits+i*8, bytes-i*8 < 8 ? bytes-i*8 : 8);
        if (word || used || !i)
            used += snprintf(out+used, 208-used, "%s%llx", used ? " " : "", (unsigned long long)word);
    }
}
static int vi_sys_text(char *buf, size_t cap, unsigned i, const struct vi_caps *d, const char *attr) {
    if (!strncmp(attr,"event",5)) {
        if (!strcmp(attr+6,"/dev"))
            return snprintf(buf,cap,"13:%u\n",64+i);
        if (!strcmp(attr+6,"/uevent"))
            return snprintf(buf,cap,"MAJOR=13\nMINOR=%u\nDEVNAME=input/event%u\n",64+i,i);
        return -ENOENT;
    }
    const char *const ids[] = {"id/bustype","id/vendor","id/product","id/version"};
    for (unsigned j=0;j<4;j++)
        if (!strcmp(attr,ids[j]))
            return snprintf(buf,cap,"%04x\n",d->id[j]);
    if (!strcmp(attr,"name")) return snprintf(buf,cap,"%s\n",d->name);
    if (!strcmp(attr,"phys")) return snprintf(buf,cap,"virtio-mmio.%u/input%u\n",d->source,i);
    if (!strcmp(attr,"uniq")) return snprintf(buf,cap,"\n");
    if (!strcmp(attr,"properties")) return snprintf(buf,cap,"%x\n",d->properties);
    char key[208],rel[208],absbits[208];
    vi_bitmap(key,d->keys,sizeof d->keys);
    vi_bitmap(rel,d->rel,sizeof d->rel);
    vi_bitmap(absbits,d->abs,sizeof d->abs);
    if (!strncmp(attr,"capabilities/",13)) {
        const char *k=attr+13;
        if (!strcmp(k,"ev")) return snprintf(buf,cap,"%x\n",d->types);
        return snprintf(buf,cap,"%s\n",!strcmp(k,"key") ? key : !strcmp(k,"rel") ? rel :
                        !strcmp(k,"abs") ? absbits : "0");
    }
    if (strcmp(attr,"uevent")) return -ENOENT;
    return snprintf(buf,cap,"PRODUCT=%x/%x/%x/%x\nNAME=\"%s\"\nPHYS=\"virtio-mmio.%u/input%u\"\nPROP=%x\nEV=%x\n%s%s%s%s%s%s%s%s%s",
        d->id[0],d->id[1],d->id[2],d->id[3],d->name,d->source,i,d->properties,d->types,
        d->types&2?"KEY=":"",d->types&2?key:"",d->types&2?"\n":"",
        d->types&4?"REL=":"",d->types&4?rel:"",d->types&4?"\n":"",
        d->types&8?"ABS=":"",d->types&8?absbits:"",d->types&8?"\n":"");
}
