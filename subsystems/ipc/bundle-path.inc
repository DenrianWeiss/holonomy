// SPDX-License-Identifier: GPL-2.0-only
static const char public_bundle_root[] = "/data/app/el1/bundle/public/";
int hub_bundle_path(const char *path) {
    if (!path || strncmp(path, public_bundle_root, sizeof public_bundle_root - 1) ||
        strlen(path) >= sizeof bundles[0].path)
        return 0;
    const char *part = path + sizeof public_bundle_root - 1;
    unsigned depth = 0;
    for (;;) {
        size_t n = strcspn(part, "/");
        if (!n || n > 255 || (n == 1 && *part == '.') || (n == 2 && !strncmp(part, "..", 2)))
            return 0;
        ++depth;
        if (!part[n])
            return depth >= 2;
        part += n + 1;
    }
}
