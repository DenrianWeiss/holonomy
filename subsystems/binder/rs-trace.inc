// SPDX-License-Identifier: GPL-2.0-only
#include <stdatomic.h>
// ROM CommitTransaction sends code 0 with TF_ONE_WAY. Unlike the ordinary
// proxy methods, it writes a transport selector before the version header.
static const char *rs_commit_request(unsigned code, unsigned flags, const char *body, size_t size) {
    static const char token[] = "ohos.rosen.ClientToRenderConnection";
    if (code || !(flags & 1u) || (flags & 8u) || !body || size < 12)
        return NULL;
    if (desktop_interface(body, size, token, sizeof token))
        return "token";

    uint32_t storage;
    memcpy(&storage, body, sizeof storage);
    if (storage == 0 && size >= 44) {
        uint64_t marker;
        memcpy(&marker, body + 4, sizeof marker);
        if (marker == UINT64_MAX)
            return "inline";
    }
    if (storage == 1 && size >= 32) {
        uint32_t parcel_size, object_type;
        memcpy(&parcel_size, body + 4, sizeof parcel_size);
        memcpy(&object_type, body + 8, sizeof object_type);
        if (parcel_size > 100 * 1024 && object_type == 0x66642a85u)
            return "ashmem";
    }
    return NULL;
}

static int rs_render_target(const char *domain) {
    return !strcmp(domain, "u:r:render_service:s0");
}

// Registration shape in RSClientToRenderConnectionStub: NodeId, one
// remote object and isFromRenderThread. Keep the opcode for ROM comparison.
// Do not interpret other methods or the callback object itself.
static uint64_t rs_listener_shape(const char *body, size_t size, uint64_t offset, unsigned *render) {
    static const char token[] = "ohos.rosen.ClientToRenderConnection";
    const size_t start = (12 + 2 * sizeof token + 3) & ~3UL;
    if (offset != start + 8 || size != offset + 24 + 4 ||
        !desktop_interface(body, size, token, sizeof token))
        return 0;
    uint64_t id;
    unsigned is_render;
    memcpy(&id, body + start, sizeof id);
    memcpy(&is_render, body + size - 4, sizeof is_render);
    if (is_render > 1 || !(id >> 32))
        return 0;
    *render = is_render;
    return id;
}

static int rs_trace_sample(unsigned seq) {
    return seq && (seq <= 32 || (seq <= 65536 && !(seq & (seq - 1))));
}

// Commercial transaction version: int64 sentinel and four uint64 feature
// words after the transport selector. The inline body then contains two
// Parcel markers, the command count, and the UniRender flag. Parcel widens
// bool/uint8/uint16 to one 32-bit slot, including type and subtype.
enum rs_command_action {
    RS_COMMAND_DESTROY, RS_COMMAND_ADD_CHILD, RS_COMMAND_REMOVE_CHILD,
    RS_COMMAND_REMOVE_TREE, RS_COMMAND_RECORDING, RS_COMMAND_CANVAS_RESET,
    RS_COMMAND_ANIMATION_FINISH, RS_COMMAND_ANIMATION_CANCEL, RS_COMMAND_SURFACE_CREATE,
    RS_COMMAND_BUFFER_NOTIFY, RS_COMMAND_CLEAR_CHILDREN, RS_COMMAND_ROOT_CREATE,
    RS_COMMAND_ROOT_ATTACH, RS_COMMAND_UI_LIFECYCLE, RS_COMMAND_NODE_NAME,
    RS_COMMAND_BACKGROUND, RS_COMMAND_ROOT_ENABLE, RS_COMMAND_ACTIONS
};
struct rs_draw_list {
    unsigned width, height, ops, opaque_black, transparent_black, other;
    unsigned op0, op1, op2;
};
struct rs_command_hit {
    unsigned action, index, type, subtype;
    uint64_t node, detail;
    struct rs_draw_list draw;
};
struct rs_geometry {
    uint64_t node, property;
    unsigned index, kind, key, width, height;
};
struct rs_command_scan {
    unsigned geometries, vector_updates, ranges, consumed;
    struct rs_geometry geometry[12];
    unsigned count, checked, hits, stop_type, stop_sub, stop_stage, first_type, first_sub;
    unsigned stop_modifier, stop_property;
    struct rs_command_hit hit[24];
};
static uint32_t rs_command_word(const char *p) {
    uint32_t word;
    memcpy(&word, p, sizeof word);
    return word;
}

// Read only the bounded inline buffer and never emit the encoded color.
static struct rs_draw_list rs_scan_draw_list(const char *command, size_t length) {
    struct rs_draw_list draw = {0};
    if (length < 48)
        return draw;
    unsigned bytes = rs_command_word(command + 16);
    unsigned width = rs_command_word(command + 20), height = rs_command_word(command + 24);
    unsigned replaced = rs_command_word(command + 40);
    if (bytes < 8 || bytes >= 8192 || !width || width > 16384 || !height || height > 16384 ||
        rs_command_word(command + 28) > 1 || rs_command_word(command + 32) > 1 ||
        rs_command_word(command + 36) > 1 || replaced > (length - 48) / 8)
        return draw;
    size_t start = 48 + (size_t)replaced * 8;
    if (bytes > length - start || rs_command_word(command + start - 4) != bytes)
        return draw;
    const char *data = command + start;
    if (rs_command_word(data) != width || rs_command_word(data + 4) != height)
        return draw;
    draw.width = width;
    draw.height = height;
    draw.op0 = draw.op1 = draw.op2 = 0xffffffffu;
    size_t pos = 8;
    if (pos == bytes)
        return draw;
    for (unsigned i = 0; i < 341; ++i) {
        if (bytes - pos < 24)
            break;
        uint64_t next;
        memcpy(&next, data + pos + 8, sizeof next);
        if (next && (next < pos + 24 || next > bytes - 24 || (next & 3)))
            break;
        unsigned op_type = rs_command_word(data + pos + 16);
        if (i == 0)
            draw.op0 = op_type < 1024 ? op_type : 0xffffffffu;
        else if (i == 1)
            draw.op1 = op_type < 1024 ? op_type : 0xffffffffu;
        else if (i == 2)
            draw.op2 = op_type < 1024 ? op_type : 0xffffffffu;
        if (op_type == 38) {
            unsigned color = rs_command_word(data + pos + 20);
            if (color == 0xff000000)
                draw.opaque_black++;
            else if (!color)
                draw.transparent_black++;
            else
                draw.other++;
        }
        draw.ops++;
        if (!next)
            return draw;
        pos = next;
    }
    return (struct rs_draw_list){0};
}

// The sRGB integer constructor stores B, G, R, A as 16-bit components.
static unsigned rs_background_class(const char *color) {
    uint16_t rgba[4];
    memcpy(rgba, color, sizeof rgba);
    if (rs_command_word(color + 8) != 0x3c000004)
        return 0;
    if (!rgba[3])
        return 1;
    if (rgba[3] == 255 && !rgba[0] && !rgba[1] && !rgba[2])
        return 2;
    return 3;
}

// ROM DrawCmdList (RSMarshallingHelper 0x8d2680). Follow only inline
// lists with no external objects. Never guess boundaries from pixels.
static size_t rs_draw_list_width(const char *p, size_t length) {
    if (length < 4)
        return 0;
    unsigned bytes = rs_command_word(p);
    if (bytes == UINT32_MAX)
        return 4;
    if (!bytes || length < 28 || rs_command_word(p + 12) > 1 ||
        rs_command_word(p + 16) > 1 || rs_command_word(p + 20) > 1)
        return 0;
    unsigned replaced = rs_command_word(p + 24);
    if (replaced > (length - 28) / 8)
        return 0;
    size_t offset = 28 + (size_t)replaced * 8;
    // Draw commands, image data and bitmap data. WriteToParcel repeats
    // the nonempty block size and can switch to ashmem at 8192 bytes.
    for (unsigned block = 0; block < 3; ++block) {
        if (block) {
            if (length - offset < 4)
                return 0;
            bytes = rs_command_word(p + offset);
            offset += 4;
            if (!bytes)
                continue;
        }
        size_t padded = (bytes + 3u) & ~3u;
        if (bytes >= 8192 || length - offset < 4 + padded ||
            rs_command_word(p + offset) != bytes)
            return 0;
        offset += 4 + padded;
    }
    // Image, base, nine-patch, lattice, extension, drawing, surface, record.
    if (length - offset < 32)
        return 0;
    for (unsigned i = 0; i < 8; ++i)
        if (rs_command_word(p + offset + i * 4))
            return 0;
    return offset + 32;
}

static size_t rs_property_width(const char *property, size_t length, unsigned kind,
                                unsigned *background, unsigned *type_out) {
    if (length < 4)
        return 0;
    unsigned type = rs_command_word(property);
    *type_out = type;
    if (!type)
        return 4;
    if (length < 16)
        return 0;
    unsigned animatable = rs_command_word(property + 4);
    if (animatable > 1)
        return 0;
    size_t value_size;
    switch (type) {
        case 1: case 2: case 19: case 38: // Bool, int, Gravity and widened short.
            if (animatable)
                return 0;
            value_size = 4;
            break;
        case 3: value_size = 4; break; // Float.
        case 4: value_size = 16; break; // Vector4<uint32_t>.
        case 6: value_size = 36; break; // Matrix3<float>.
        case 7: value_size = 16; break; // Quaternion.
        case 13: value_size = 80; break; // RRect and four widened radii.
        case 9: value_size = 12; break; // Vector3<float>.
        case 14:
            value_size = rs_draw_list_width(property + 16, length - 16);
            if (!value_size)
                return 0;
            break;
        case 5: value_size = 12; break; // RSColor.
        case 8: // Vector2<float> is stored in a 16-byte slot.
        case 10: value_size = 16; break; // Vector4<float>.
        case 11: value_size = 48; break; // Vector4<RSColor>.
        default: return 0;
    }
    size_t width = 16 + value_size + 4 * animatable;
    if (width > length)
        return 0;
    if (kind == 6 && type == 5)
        *background = rs_background_class(property + 16);
    return width;
}

// Retain only early geometry, separately from the lifecycle ring. Sizes
// are IEEE754 words to avoid using floating-point in the supervisor.
static void rs_geometry_read(struct rs_command_scan *s, const char *cmd, unsigned kind,
                             unsigned key, const char *id, const char *value) {
    if (s->geometries >= sizeof s->geometry / sizeof *s->geometry)
        return;
    uint64_t node;
    memcpy(&node, cmd + 8, 8);
    if (!node || (uint32_t)node > 16)
        return;
    struct rs_geometry *g = &s->geometry[s->geometries++];
    g->node = node;
    g->index = s->checked;
    g->kind = kind;
    g->key = key;
    if (id)
        memcpy(&g->property, id, 8);
    else
        g->property = 0;
    g->width = rs_command_word(value);
    g->height = rs_command_word(value + 4);
}

static size_t rs_modifier_width(struct rs_command_scan *s, const char *command, size_t length, unsigned subtype,
                                unsigned *background, unsigned *modifier, unsigned *property) {
    if (length < 32)
        return 0;
    if (subtype == 2818) {
        unsigned kind = rs_command_word(command + 24);
        *modifier = kind;
        if (!kind || kind > UINT16_MAX || rs_command_word(command + 28) > UINT16_MAX)
            return 0;
        size_t width = rs_property_width(command + 32, length - 32, kind, background, property);
        if (width && *property == 10)
            rs_geometry_read(s, command, kind, rs_command_word(command + 28), command + 40, command + 56);
        return width ? 32 + width : 0;
    }
    unsigned kind = rs_command_word(command + 16);
    *modifier = kind;
    if (!kind || kind > 42 || kind == 25 || kind == 26 || kind == 28 || kind == 30)
        return 0;
    size_t offset = 28;
    if (kind == 1 || kind == 2) {
        if (length < 36 || rs_command_word(command + offset) > 1)
            return 0;
        offset += 4;
    }
    unsigned count = rs_command_word(command + offset);
    offset += 4;
    if (count > 128 || count > (length - offset) / 8)
        return 0;
    for (unsigned i = 0; i < count; ++i) {
        if (length - offset < 4 || rs_command_word(command + offset) > UINT16_MAX)
            return 0;
        offset += 4; // Property key.
        size_t width = rs_property_width(command + offset, length - offset, kind, background, property);
        if (!width)
            return 0;
        if (*property == 10)
            rs_geometry_read(s, command, kind, rs_command_word(command + offset - 4),
                             command + offset + 8, command + offset + 24);
        offset += width;
    }
    return offset;
}

/* Commercial command templates with audited scalar-only payloads.
 * Table widths include the type/subtype and the leading node ID. */
static unsigned rs_fixed_command_width(uint32_t type, uint32_t sub) {
    static const unsigned char base[] = {16, 28, 28, 28, 24, 32, 20, 40, 24, 16, 16};
    if (type == 0 && sub < sizeof base)
        return base[sub];
    if (type == 1) {
        switch (sub) {
            case 256: case 257: case 258: case 260: case 295: case 307: return 32;
            case 261: return 64; // Matrix3<float> plus property ID and update mode.
            case 262: return 44; // Quaternion.
            case 515: case 2820: case 3840: return 16;
            case 518: case 520: case 1028: return 20;
            case 259: case 273: return 40;
            case 277: return 108; // RRect, property ID and update mode.
            case 275: return 76; // Vector4<RSColor>, property ID and update mode.
            // Commercial Vector2<float> uses the same 16-byte write as Vector4.
            case 272: case 274: case 276: return 44;
            case 2048: return 24;
            case 1024: return 28;
            case 2817: return 28;
            case 2819: return 32;
            case 768: return 28;
            case 769: return 24;
        }
    }
    if (type == 2) {
        switch (sub) {
            case 0: case 3: case 5: return 20;
            case 2: return 16;
        }
    }
    if (type == 3) {
        switch (sub) {
            case 0: case 3: case 5: case 6: case 7: case 8: case 12: case 14:
            case 15: case 16: case 19: case 20: case 23: case 24: case 25: case 26:
            case 29: case 30: case 32: case 34: case 36: case 37: case 41: case 45:
            case 46: case 48: case 49: case 51: case 54: return 20;
            case 10: case 21: case 22: case 27: case 35: case 38: case 39: case 40:
            case 50: return 24;
            case 28: return 32;
        }
    }
    if (type == 5) {
        static const unsigned char root[] = {20, 32, 24, 20, 24};
        if (sub < sizeof root)
            return root[sub];
    }
    if (type == 12 && sub <= 1)
        return sub ? 44 : 16; // FrameRateRange is a 24-byte Parcel block.
    if (type == 13 && sub == 0)
        return 20;
    if (type == 17 && sub <= 5)
        return 28;
    if ((type == 7 || type == 8) && sub == 0)
        return 20;
    return 0;
}

static size_t rs_recording_width(const char *command, size_t limit, size_t trailing) {
    if (limit < 20 + trailing)
        return 0;
    size_t width = rs_draw_list_width(command + 16, limit - 16 - trailing);
    return width ? 16 + width + trailing : 0;
}

static int rs_lifecycle_action(unsigned action) {
    return action == RS_COMMAND_DESTROY || action == RS_COMMAND_REMOVE_CHILD ||
           action == RS_COMMAND_REMOVE_TREE || action == RS_COMMAND_CLEAR_CHILDREN ||
           action == RS_COMMAND_NODE_NAME;
}

// Report each (action, node) key once within the latest 1024 reported keys so
// new removals cannot be starved by unrelated high-frequency lifecycle noise.
static int rs_lifecycle_once(unsigned action, uint64_t node) {
    static _Atomic uint64_t ring[1024];
    static _Atomic unsigned next;
    uint64_t key = (node | 1) ^ ((uint64_t)action * 0x9e3779b97f4a7c15ULL);
    for (unsigned i = 0; i < 1024; ++i)
        if (atomic_load_explicit(&ring[i], memory_order_relaxed) == key)
            return 0;
    unsigned slot = atomic_fetch_add_explicit(&next, 1, memory_order_relaxed) & 1023u;
    atomic_store_explicit(&ring[slot], key, memory_order_relaxed);
    return 1;
}

static void rs_keep_command_hit(struct rs_command_scan *scan, struct rs_command_hit hit) {
    if (scan->hits < sizeof scan->hit / sizeof *scan->hit) {
        scan->hit[scan->hits++] = hit;
        return;
    }
    if (!rs_lifecycle_action(hit.action))
        return;
    // Preserve wire order while evicting the earliest lower-priority hit.
    for (unsigned i = 0; i < scan->hits; ++i) {
        if (!rs_lifecycle_action(scan->hit[i].action)) {
            memmove(&scan->hit[i], &scan->hit[i + 1],
                    (scan->hits - i - 1) * sizeof *scan->hit);
            scan->hit[scan->hits - 1] = hit;
            return;
        }
    }
}

static struct rs_command_scan rs_scan_inline_commands(const char *body, size_t size) {
    struct rs_command_scan result = {0};
    if (size < 60 || rs_command_word(body) != 0 ||
        rs_command_word(body + 4) != UINT32_MAX || rs_command_word(body + 8) != UINT32_MAX ||
        rs_command_word(body + 44) > 1 || rs_command_word(body + 48) != 1)
        return result;
    const unsigned count = rs_command_word(body + 52);
    const unsigned uni = rs_command_word(body + 56);
    if (!count || count > (size - 60) / 4 || uni > 1)
        return result;
    result.count = count;
    size_t offset = 60;
    for (unsigned i = 0; i < count && i < 4096; ++i) {
        result.stop_stage = 1; // Command presence/metadata.
        result.stop_type = result.stop_sub = 0;
        result.stop_modifier = result.stop_property = 0;
        size_t entry = uni ? 4 : 16;
        if (entry > size - offset)
            break;
        uint32_t present = rs_command_word(body + offset + entry - 4);
        offset += entry;
        if (present > 1)
            break;
        if (!present) {
            result.checked++;
            continue;
        }
        result.stop_stage = 2; // Length flag or declared extent.
        if (size - offset < 4)
            break;
        uint32_t prefixed = rs_command_word(body + offset);
        offset += 4;
        if (prefixed > 1 || (prefixed && size - offset < 4))
            break;
        size_t length = prefixed ? rs_command_word(body + offset) : size - offset;
        if (prefixed)
            offset += 4;
        if (length < 8 || length > size - offset)
            break;

        const char *command = body + offset;
        uint32_t type = rs_command_word(command), subtype = rs_command_word(command + 4);
        if (type > UINT16_MAX || subtype > UINT16_MAX)
            break;
        if (!result.checked) {
            result.first_type = type;
            result.first_sub = subtype;
        }
        result.stop_type = type;
        result.stop_sub = subtype;
        result.stop_stage = 3; // Known header, unknown or truncated payload.
        unsigned action = RS_COMMAND_ACTIONS;
        size_t width = rs_fixed_command_width(type, subtype);
        int pair = 0;
        unsigned background = 0;
        if (type == 0) {
            switch (subtype) {
                case 0: action = RS_COMMAND_DESTROY; width = 16; break;
                case 1: case 3: action = RS_COMMAND_ADD_CHILD; pair = 1; break;
                case 4: case 5: case 8: action = RS_COMMAND_REMOVE_CHILD; pair = 1; break;
                case 10: action = RS_COMMAND_CLEAR_CHILDREN; break;
                case 9: action = RS_COMMAND_REMOVE_TREE; width = 16; break;
            }
        } else if ((type == 2 && subtype == 1) || (type == 1 && (subtype == 288 || subtype == 296))) {
            action = RS_COMMAND_RECORDING;
            width = prefixed ? length : rs_recording_width(command, length,
                      type == 2 ? 4 : (subtype == 288 ? 8 : 12));
        } else if (type == 1 && subtype == 513 && length >= 20) {
            // SetDrawRegion writes -1 for null, 1 followed by four floats otherwise.
            uint32_t region = rs_command_word(command + 16);
            width = region == UINT32_MAX ? 20 : region == 1 ? 36 : 0;
        } else if (type == 1 && subtype == 1536 && length >= 24) {
            unsigned name_len = rs_command_word(command + 16);
            if (name_len < 4096 && name_len < length - 20 && !command[20 + name_len]) {
                action = RS_COMMAND_NODE_NAME;
                width = 20 + ((name_len + 4) & ~3u);
            }
        } else if (type == 1 && (subtype == 2816 || subtype == 2818)) {
            unsigned before = result.geometries;
            width = rs_modifier_width(&result, command, length, subtype, &background,
                                      &result.stop_modifier, &result.stop_property);
            if (!width || (prefixed && width != length))
                result.geometries = before;
            if (width && background)
                action = RS_COMMAND_BACKGROUND;
        } else if (type == 3 && subtype == 1 && length >= 28) {
            unsigned name_len = rs_command_word(command + 16);
            if (name_len < 4096 && name_len < length - 20 && !command[20 + name_len]) {
                action = RS_COMMAND_SURFACE_CREATE;
                width = 28 + ((name_len + 4) & ~3u);
            }
        } else if (type == 3 && subtype == 15) {
            action = RS_COMMAND_BUFFER_NOTIFY;
        } else if (type == 5 && subtype <= 2) {
            action = subtype == 0 ? RS_COMMAND_ROOT_CREATE : RS_COMMAND_ROOT_ATTACH;
            pair = subtype != 0;
        } else if (type == 5 && subtype == 3 && length >= 20 && rs_command_word(command + 16) <= 1) {
            action = RS_COMMAND_ROOT_ENABLE;
        } else if (type == 17 && subtype <= 5) {
            action = RS_COMMAND_UI_LIFECYCLE;
        } else if (type == 8 && subtype == 1) {
            action = RS_COMMAND_CANVAS_RESET;
            width = 28;
        } else if (type == 9 && (subtype == 515 || subtype == 518)) {
            action = subtype == 515 ? RS_COMMAND_ANIMATION_FINISH : RS_COMMAND_ANIMATION_CANCEL;
            width = 24;
            pair = 1;
        }
        if (width && width <= length && (!prefixed || width == length)) {
            // UpdateSuggestedBufferSize carries width/height directly and
            // has no property ID. Reserve UINT32_MAX to distinguish it.
            if (type == 5 && subtype == 4)
                rs_geometry_read(&result, command, UINT32_MAX, 0, NULL, command + 16);
            if (type == 1 && subtype == 276) {
                ++result.vector_updates;
                rs_geometry_read(&result, command, 0, rs_command_word(command + 40),
                                 command + 32, command + 24);
            }
            if (type == 12 && subtype == 1)
                ++result.ranges;
        }
        if (action != RS_COMMAND_ACTIONS && length >= 16 &&
            (width ? width <= length && (!prefixed || width == length) : action == RS_COMMAND_RECORDING)) {
            uint64_t node, detail = 0;
            memcpy(&node, command + 8, sizeof node);
            if (pair)
                memcpy(&detail, command + 16, sizeof detail);
            else if (action == RS_COMMAND_BUFFER_NOTIFY || action == RS_COMMAND_ROOT_ENABLE)
                detail = rs_command_word(command + 16);
            else if (action == RS_COMMAND_BACKGROUND)
                detail = background;
            else if (action == RS_COMMAND_SURFACE_CREATE || action == RS_COMMAND_NODE_NAME) {
                // Classify only the fixed startup-window literal; never log names.
                const char *name = command + 20;
                if (strstr(name, "startupguide") || strstr(name, "StartupGuide"))
                    detail = 1;
                if (action == RS_COMMAND_NODE_NAME && !detail)
                    action = RS_COMMAND_ACTIONS;
            }
            if (action != RS_COMMAND_ACTIONS && node) {
                struct rs_command_hit hit = {
                    .action = action, .index = i, .type = type, .subtype = subtype,
                    .node = node, .detail = detail,
                };
                if (action == RS_COMMAND_RECORDING)
                    hit.draw = rs_scan_draw_list(command, length);
                rs_keep_command_hit(&result, hit);
            }
        }
        if (!prefixed && (!width || width > length))
            break; // No proven boundary for this command.
        result.checked++;
        offset += prefixed ? length : width;
    }
    result.consumed = (unsigned)offset;
    if (result.checked == count) {
        result.stop_stage = result.stop_type = result.stop_sub = 0;
        result.stop_modifier = result.stop_property = 0;
    }
    return result;
}
