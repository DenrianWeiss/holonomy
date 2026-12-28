// SPDX-License-Identifier: GPL-2.0-only
// Only tag observed reads of this ROM's stored configuration and welcome
// media. Confirm the corresponding local ZIP record before attributing it.
static void player_zip_sample(const struct file *file, size_t pos, long result) {
    if (file->size != 9504465 || !file->data || pos >= file->size || !file->path ||
        strcmp(file->path, "/system/app/HwStartupGuide/HwStartupGuide.hap") ||
        strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0"))
        return;
    static const struct {
        uint32_t header, data, size, crc;
        const char *entry;
    } records[] = {
        {7301334, 7301400, 461, 0xcca717af, "media_configs.json"},
        {7301861, 7301928, 6169, 0xd5394d9d, "page_configs.json"},
        {7842374, 7842444, 160153, 0xd4b5def0, "welcome_land_one.mp4"},
        {8002597, 8002668, 687594, 0x173178f6, "welcome_land_two.mp4"},
        {8690262, 8690332, 148982, 0x1c2be79f, "welcome_port_one.mp4"},
        {8839314, 8839384, 611512, 0xe829dc8b, "welcome_port_two.mp4"}
    };
    static unsigned samples[sizeof records / sizeof *records][2];
    for (unsigned i = 0; i < sizeof records / sizeof *records; ++i) {
        if (pos != records[i].header && pos != records[i].data)
            continue;
        unsigned part = pos == records[i].data;
        if (samples[i][part] >= 8)
            return;
        const unsigned char *header = file->data + records[i].header;
        uint32_t fields[3];
        uint16_t lengths[2];
        memcpy(fields, header + 14, sizeof fields);
        memcpy(lengths, header + 26, sizeof lengths);
        if (memcmp(header, "PK\003\004", 4) || header[8] || header[9] ||
            fields[0] != records[i].crc || fields[1] != records[i].size || fields[2] != fields[1] ||
            records[i].header + 30 + lengths[0] + lengths[1] != records[i].data ||
            lengths[0] != 18 + strlen(records[i].entry) || memcmp(header+30, "resources/rawfile/", 18) ||
            memcmp(header+48, records[i].entry, lengths[0]-18))
            return;
        ++samples[i][part];
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char line[160];
        int n = snprintf(line, sizeof line,
            "FL_PLAYER_ZIP pid=%u tid=%u ms=%ld item=%u data=%u rc=%ld complete=%u\n",
            pid, fl_signal_reader(), (long)(zx_clock_get_monotonic() / 1000000), i + 1, part,
            result, (unsigned)(part && result >= (long)fields[1]));
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, (size_t)n);
        return;
    }
}
