#pragma once
#include <stddef.h>
#include <string.h>

// One interpreter level, using the Linux 256-byte script header limit.
// Keep the argument tail and environment together during the insertion.
static int script_args(const unsigned char *data, size_t size, const char *path,
                       char args[64][512], unsigned *argc, unsigned *total) {
    if (!data || size < 2 || data[0] != '#' || data[1] != '!')
        return 0;
    char line[257];
    size_t n = size < 256 ? size : 256;
    const unsigned char *end = memchr(data, '\n', n);
    if (!end && size >= 256)
        return -8;
    if (end)
        n = end - data;
    if (memchr(data, 0, n))
        return -8;
    memcpy(line, data, n);
    while (n && (line[n-1] == ' ' || line[n-1] == '\t'))
        --n;
    line[n] = 0;
    char *interp = line + 2;
    interp += strspn(interp, " \t");
    if (*interp != '/')
        return -8;
    char *opt = interp + strcspn(interp, " \t");
    if (*opt) {
        *opt++ = 0;
        opt += strspn(opt, " \t");
    }
    unsigned drop = *argc != 0, add = *opt ? 3 : 2;
    if (*total < *argc || *total > 64 - add + drop || strlen(path) >= 512)
        return -7;
    memmove(args[add], args[drop], (*total - drop) * sizeof args[0]);
    strcpy(args[0], interp);
    if (*opt)
        strcpy(args[1], opt);
    strcpy(args[add-1], path);
    *argc += add - drop;
    *total += add - drop;
    return 1;
}
