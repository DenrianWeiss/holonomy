// SPDX-License-Identifier: GPL-2.0-only
// InvoiceService.hap stores its libyundun.so zip member uncompressed and
// page-aligned at YUNDUN_HAP_OFF. Its bytes are the 1.0.2-301 build used by
// LocationEnhanceService (sha256 b428e903...26dc, SONAME libyundun.so).
#define YUNDUN_HAP_PATH "/system/app/InvoiceService/InvoiceService.hap"
enum { YUNDUN_HAP_OFF = 12910592, YUNDUN_SO_SIZE = 130792 };

static int yundun_lib_path_match(const char *path) {
    if (!path || path[0] != '/')
        return 0;
    size_t len = strnlen(path, 512);
    if (len < 32 || len >= 512)
        return 0;
    const char *base = path + len;
    while (base > path && base[-1] != '/')
        --base;
    const char name[] = "libyundun.so";
    if ((size_t)(path + len - base) != sizeof name - 1 || memcmp(base, name, sizeof name - 1))
        return 0;
    size_t dlen = (size_t)(base - path);
    if (dlen < 2)
        return 0;
    size_t plen = dlen - 1;
    const char dir64[] = "/libs/arm64", dirv8[] = "/libs/arm64-v8a";
    int in_libdir =
        (plen >= sizeof dir64 - 1 && !memcmp(path + plen - (sizeof dir64 - 1), dir64, sizeof dir64 - 1)) ||
        (plen >= sizeof dirv8 - 1 && !memcmp(path + plen - (sizeof dirv8 - 1), dirv8, sizeof dirv8 - 1));
    if (!in_libdir)
        return 0;
    const char p1[] = "/data/app/el1/bundle/", p2[] = "/data/storage/el1/bundle/",
               p3[] = "/mnt/sandbox/";
    return !strncmp(path, p1, sizeof p1 - 1) || !strncmp(path, p2, sizeof p2 - 1) ||
           !strncmp(path, p3, sizeof p3 - 1);
}

#define YD_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void yundun_sha256(const unsigned char *data, size_t size, unsigned char out[32]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    size_t padded = size + 1 + 8;
    padded = (padded + 63) & ~(size_t)63;
    for (size_t base = 0; base < padded; base += 64) {
        uint32_t w[64];
        unsigned char block[64] = {0};
        for (size_t i = 0; i < 64; ++i) {
            size_t at = base + i;
            if (at < size)
                block[i] = data[at];
            else if (at == size)
                block[i] = 0x80;
            else if (at >= padded - 8) {
                uint64_t bits = (uint64_t)size * 8;
                unsigned shift = (unsigned)(padded - 1 - at) * 8;
                block[i] = (unsigned char)(bits >> shift);
            }
        }
        for (unsigned i = 0; i < 16; ++i)
            w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
                   ((uint32_t)block[4 * i + 2] << 8) | block[4 * i + 3];
        for (unsigned i = 16; i < 64; ++i) {
            uint32_t s0 = YD_ROTR(w[i - 15], 7) ^ YD_ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = YD_ROTR(w[i - 2], 17) ^ YD_ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t s1 = YD_ROTR(e, 6) ^ YD_ROTR(e, 11) ^ YD_ROTR(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            uint32_t s0 = YD_ROTR(a, 2) ^ YD_ROTR(a, 13) ^ YD_ROTR(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for (unsigned i = 0; i < 8; ++i) {
        out[4 * i] = (unsigned char)(h[i] >> 24);
        out[4 * i + 1] = (unsigned char)(h[i] >> 16);
        out[4 * i + 2] = (unsigned char)(h[i] >> 8);
        out[4 * i + 3] = (unsigned char)h[i];
    }
}

#undef YD_ROTR

static const struct file *yundun_lib_fallback(const char *path) {
    static struct file node;
    static char node_path[512];
    static unsigned char bytes[YUNDUN_SO_SIZE];
    static int state;
    if (!yundun_lib_path_match(path))
        return NULL;
    if (state < 0)
        return NULL;
    if (!state) {
        static const unsigned char want[32] = {
            0xb4, 0x28, 0xe9, 0x03, 0x6f, 0xa0, 0x49, 0x49, 0x0b, 0x44, 0xd4, 0x82, 0x3f, 0x4b, 0x2c, 0xcc,
            0xd7, 0xc9, 0xfb, 0x2d, 0x93, 0x0a, 0xa9, 0x02, 0xff, 0x36, 0xae, 0xd7, 0xbd, 0x49, 0x26, 0xdc
        };
        const struct file *hap = lookup(YUNDUN_HAP_PATH);
        unsigned char digest[32];
        if (!hap || !hap->data || hap->size < (size_t)YUNDUN_HAP_OFF + YUNDUN_SO_SIZE) {
            state = -1;
            return NULL;
        }
        memcpy(bytes, hap->data + YUNDUN_HAP_OFF, YUNDUN_SO_SIZE);
        yundun_sha256(bytes, sizeof bytes, digest);
        if (memcmp(digest, want, sizeof want) || memcmp(bytes, "\177ELF", 4)) {
            state = -1;
            return NULL;
        }
        node.path = node_path;
        node.data = bytes;
        node.size = YUNDUN_SO_SIZE;
        node.mode = 0100755;
        state = 1;
        static const char msg[] = "FL_YUNDUN_LIB real 1.0.2-301 so ready size=130792\n";
        zx_debug_write(msg, sizeof msg - 1);
    }
    strcpy(node_path, path);
    return &node;
}
