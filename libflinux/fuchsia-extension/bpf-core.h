// SPDX-License-Identifier: GPL-2.0-only
// BPF map, program and bpffs namespace core. Pure C11 with no Zircon or runner
// dependencies so host unit tests compile it directly. Map and program objects
// serialize all shared offsets (never raw pointers) so the same bytes in a Zircon
// VMO work for every supervisor process that maps it.
#pragma once
#include <stddef.h>
#include <stdint.h>

// Linux UAPI guest errno values (asm-generic, used by ARM64 Linux and Zircon).
#define BPF_ERR_EPERM 1
#define BPF_ERR_ENOENT 2
#define BPF_ERR_E2BIG 7
#define BPF_ERR_EIO 5
#define BPF_ERR_EBADF 9
#define BPF_ERR_EAGAIN 11
#define BPF_ERR_ENOMEM 12
#define BPF_ERR_EACCES 13
#define BPF_ERR_EFAULT 14
#define BPF_ERR_EBUSY 16
#define BPF_ERR_EEXIST 17
#define BPF_ERR_ENODEV 19
#define BPF_ERR_ENOTDIR 20
#define BPF_ERR_EISDIR 21
#define BPF_ERR_EINVAL 22
#define BPF_ERR_ENFILE 23
#define BPF_ERR_EMFILE 24
#define BPF_ERR_ENOTTY 25
#define BPF_ERR_ESPIPE 29
#define BPF_ERR_EROFS 30
#define BPF_ERR_ENOSPC 28
#define BPF_ERR_ENAMETOOLONG 36
#define BPF_ERR_ENOTEMPTY 39
#define BPF_ERR_ENOSYS 38
#define BPF_ERR_EBADFD 77
#define BPF_ERR_EOPNOTSUPP 95
#define BPF_ERR_ETIMEDOUT 110

// enum bpf_cmd (Linux 6.6 include/uapi/linux/bpf.h).
#ifndef BPF_MAP_CREATE
#define BPF_MAP_CREATE 0
#define BPF_MAP_LOOKUP_ELEM 1
#define BPF_MAP_UPDATE_ELEM 2
#define BPF_MAP_DELETE_ELEM 3
#define BPF_MAP_GET_NEXT_KEY 4
#define BPF_PROG_LOAD 5
#define BPF_OBJ_PIN 6
#define BPF_OBJ_GET 7
#define BPF_PROG_ATTACH 8
#define BPF_PROG_DETACH 9
#define BPF_PROG_TEST_RUN 10
#define BPF_PROG_RUN BPF_PROG_TEST_RUN
#define BPF_PROG_GET_NEXT_ID 11
#define BPF_MAP_GET_NEXT_ID 12
#define BPF_PROG_GET_FD_BY_ID 13
#define BPF_MAP_GET_FD_BY_ID 14
#define BPF_OBJ_GET_INFO_BY_FD 15
#define BPF_PROG_QUERY 16
#define BPF_RAW_TRACEPOINT_OPEN 17
#define BPF_BTF_LOAD 18
#define BPF_BTF_GET_FD_BY_ID 19
#define BPF_TASK_FD_QUERY 20
#define BPF_MAP_LOOKUP_AND_DELETE_ELEM 21
#define BPF_MAP_FREEZE 22
#define BPF_BTF_GET_NEXT_ID 23
#define BPF_MAP_LOOKUP_BATCH 24
#define BPF_MAP_LOOKUP_AND_DELETE_BATCH 25
#define BPF_MAP_UPDATE_BATCH 26
#define BPF_MAP_DELETE_BATCH 27
#define BPF_LINK_CREATE 28
#define BPF_LINK_UPDATE 29
#define BPF_LINK_GET_FD_BY_ID 30
#define BPF_LINK_GET_NEXT_ID 31
#define BPF_ENABLE_STATS 32
#define BPF_ITER_CREATE 33
#define BPF_LINK_DETACH 34
#define BPF_PROG_BIND_MAP 35
#endif

// enum bpf_map_type.
#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_UNSPEC 0
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PROG_ARRAY 3
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_PERCPU_HASH 5
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_STACK_TRACE 7
#define BPF_MAP_TYPE_CGROUP_ARRAY 8
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_LRU_PERCPU_HASH 10
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_ARRAY_OF_MAPS 12
#define BPF_MAP_TYPE_HASH_OF_MAPS 13
#define BPF_MAP_TYPE_QUEUE 22
#define BPF_MAP_TYPE_STACK 23
#define BPF_MAP_TYPE_RINGBUF 27
#endif

// bpf_map_update_elem flags and map create flags.
#ifndef BPF_ANY
#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_EXIST 2
#define BPF_F_LOCK 4
#endif
#ifndef BPF_F_NO_PREALLOC
#define BPF_F_NO_PREALLOC (1U << 0)
#define BPF_F_NO_COMMON_LRU (1U << 1)
#define BPF_F_NUMA_NODE (1U << 2)
#define BPF_F_RDONLY (1U << 3)
#define BPF_F_WRONLY (1U << 4)
#define BPF_F_STACK_BUILD_ID (1U << 5)
#define BPF_F_ZERO_SEED (1U << 6)
#define BPF_F_RDONLY_PROG (1U << 7)
#define BPF_F_WRONLY_PROG (1U << 8)
#define BPF_F_CLONE (1U << 9)
#define BPF_F_MMAPABLE (1U << 10)
#define BPF_F_PRESERVE_ELEMS (1U << 11)
#define BPF_F_INNER_MAP (1U << 12)
#define BPF_F_LINK (1U << 13)
#define BPF_F_PATH_FD (1U << 14)
#endif
#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11U
#endif
#define BPF_OBJ_FLAG_MASK (BPF_F_RDONLY | BPF_F_WRONLY)
#define BPF_OBJ_NAME_LEN 16U
#define BPF_TAG_SIZE 8U
#define BPF_ATTR_SIZE 144U
#define BPF_ATTR_MAX_SYSCALL_SIZE 4096U

// Instruction classes and fields (linux/bpf_common.h).
#ifndef BPF_LD
#define BPF_LD 0x00
#define BPF_LDX 0x01
#define BPF_ST 0x02
#define BPF_STX 0x03
#define BPF_ALU 0x04
#define BPF_JMP 0x05
#define BPF_RET 0x06
#define BPF_MISC 0x07
#define BPF_JMP32 0x06
#define BPF_ALU64 0x07
#define BPF_W 0x00
#define BPF_H 0x08
#define BPF_B 0x10
#define BPF_DW 0x18
#define BPF_IMM 0x00
#define BPF_ABS 0x20
#define BPF_IND 0x40
#define BPF_MEM 0x60
#define BPF_LEN 0x80
#define BPF_ADD 0x00
#define BPF_SUB 0x10
#define BPF_MUL 0x20
#define BPF_DIV 0x30
#define BPF_OR 0x40
#define BPF_AND 0x50
#define BPF_LSH 0x60
#define BPF_RSH 0x70
#define BPF_NEG 0x80
#define BPF_MOD 0x90
#define BPF_XOR 0xa0
#define BPF_MOV 0xb0
#define BPF_ARSH 0xc0
#define BPF_END 0xd0
#define BPF_JA 0x00
#define BPF_JEQ 0x10
#define BPF_JGT 0x20
#define BPF_JGE 0x30
#define BPF_JSET 0x40
#define BPF_JNE 0x50
#define BPF_JSGT 0x60
#define BPF_JSGE 0x70
#define BPF_CALL 0x80
#define BPF_EXIT 0x90
#define BPF_JLT 0xa0
#define BPF_JLE 0xb0
#define BPF_JSLT 0xc0
#define BPF_JSLE 0xd0
#define BPF_SRC(code) ((code) & 0x08)
#define BPF_K 0x00
#define BPF_X 0x08
#define BPF_TO_LE 0x00
#define BPF_TO_BE 0x08
#endif
#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif
#define BPF_PROG_MAX_INSNS 65536U
#define BPF_PROG_MAX_MAPS 64U
#define BPF_PROG_MAX_CALL_DEPTH 8U
#define BPF_PROG_DEFAULT_STEP_LIMIT 1000000U

// Pseudo src_reg values for LD_IMM64.
#define BPF_PSEUDO_MAP_FD 1
#define BPF_PSEUDO_MAP_VALUE 2
#define BPF_PSEUDO_FUNC 4
#define BPF_PSEUDO_CALL 1
// Internal relocated src_reg for an LD_IMM64 referencing map_ids[imm].
#define BPF_INSN_MAP_REF 15
// Internal relocated src_reg for BPF_PSEUDO_MAP_VALUE (imm = map idx, 2nd imm = offset).
#define BPF_INSN_MAP_VALUE_PTR 14
#ifndef BPF_XADD
#define BPF_XADD 0xc0
#endif

// Helper IDs used by our verifier/interpreter (Linux __BPF_FUNC_MAPPER).
#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_map_update_elem 2
#define BPF_FUNC_map_delete_elem 3
#define BPF_FUNC_ktime_get_ns 5
#define BPF_FUNC_get_prandom_u32 7
#define BPF_FUNC_get_smp_processor_id 8
#define BPF_FUNC_tail_call 12
#define BPF_FUNC_get_current_pid_tgid 14
#define BPF_FUNC_get_current_uid_gid 15
#define BPF_FUNC_get_current_comm 16
#define BPF_FUNC_map_push_elem 87
#define BPF_FUNC_map_pop_elem 88
#define BPF_FUNC_map_peek_elem 89
#define BPF_FUNC_ringbuf_output 130
#define BPF_FUNC_ringbuf_reserve 131
#define BPF_FUNC_ringbuf_submit 132
#define BPF_FUNC_ringbuf_discard 133
#define BPF_FUNC_ringbuf_query 134

// prog types (subset names).
#ifndef BPF_PROG_TYPE_SOCKET_FILTER
#define BPF_PROG_TYPE_UNSPEC 0
#define BPF_PROG_TYPE_SOCKET_FILTER 1
#define BPF_PROG_TYPE_KPROBE 2
#define BPF_PROG_TYPE_SCHED_CLS 3
#define BPF_PROG_TYPE_SCHED_ACT 4
#define BPF_PROG_TYPE_TRACEPOINT 5
#define BPF_PROG_TYPE_XDP 6
#define BPF_PROG_TYPE_PERF_EVENT 7
#define BPF_PROG_TYPE_CGROUP_SKB 8
#define BPF_PROG_TYPE_CGROUP_SOCK 9
#endif

#define BPF_RINGBUF_BUSY_BIT (1U << 31)
#define BPF_RINGBUF_DISCARD_BIT (1U << 30)

// Exact Linux 6.6 ABI structs (layout verified against v6.6 linux/bpf.h).
typedef struct {
    uint8_t code, dst_src;
    int16_t off;
    int32_t imm;
} bpf_insn_t;
_Static_assert(sizeof(bpf_insn_t) == 8, "bpf_insn size");
#define BPF_INSN(code, dst, src, off, imm) \
    ((bpf_insn_t){(uint8_t)(code), (uint8_t)(((dst) & 0xf) | (((src) & 0xf) << 4)), (int16_t)(off), (int32_t)(imm)})
#define BPF_INSN_DST(i) ((unsigned)((i).dst_src & 0xf))
#define BPF_INSN_SRC(i) ((unsigned)((i).dst_src >> 4))

typedef union {
    struct {
        uint32_t map_type, key_size, value_size, max_entries, map_flags;
        uint32_t inner_map_fd, numa_node;
        char map_name[BPF_OBJ_NAME_LEN];
        uint32_t map_ifindex, btf_fd, btf_key_type_id, btf_value_type_id, btf_vmlinux_value_type_id;
        uint64_t map_extra;
    } map_create;
    struct {
        uint32_t map_fd;
        uint32_t _pad0;
        uint64_t key;
        union {
            uint64_t value;
            uint64_t next_key;
        };
        uint64_t flags;
    } elem;
    struct {
        uint64_t in_batch, out_batch, keys, values;
        uint32_t count, map_fd;
        uint64_t elem_flags, flags;
    } batch;
    struct {
        uint32_t prog_type, insn_cnt;
        uint64_t insns, license;
        uint32_t log_level, log_size;
        uint64_t log_buf;
        uint32_t kern_version, prog_flags;
        char prog_name[BPF_OBJ_NAME_LEN];
        uint32_t prog_ifindex, expected_attach_type, prog_btf_fd, func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt, line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt, attach_btf_id;
        union {
            uint32_t attach_prog_fd;
            uint32_t attach_btf_obj_fd;
        };
        uint32_t core_relo_cnt;
        uint64_t fd_array, core_relos;
        uint32_t core_relo_rec_size, log_true_size;
    } prog_load;
    struct {
        uint64_t pathname;
        uint32_t bpf_fd, file_flags;
        int32_t path_fd;
    } obj;
    struct {
        uint32_t prog_fd, retval, data_size_in, data_size_out;
        uint64_t data_in, data_out;
        uint32_t repeat, duration, ctx_size_in, ctx_size_out;
        uint64_t ctx_in, ctx_out;
        uint32_t flags, cpu, batch_size;
    } test;
    struct {
        union {
            uint32_t start_id;
            uint32_t prog_id;
            uint32_t map_id;
        };
        uint32_t next_id, open_flags;
    } id;
    struct {
        uint32_t bpf_fd, info_len;
        uint64_t info;
    } info;
    uint8_t raw[BPF_ATTR_SIZE];
} bpf_attr_t;
_Static_assert(sizeof(bpf_attr_t) == BPF_ATTR_SIZE, "union bpf_attr size");
_Static_assert(offsetof(bpf_attr_t, map_create.map_extra) == 64, "map_extra offset");
_Static_assert(offsetof(bpf_attr_t, elem.flags) == 24, "elem flags offset");
_Static_assert(offsetof(bpf_attr_t, batch.flags) == 48, "batch flags offset");
_Static_assert(offsetof(bpf_attr_t, prog_load.log_true_size) == 140, "log_true_size offset");
_Static_assert(offsetof(bpf_attr_t, obj.path_fd) == 16, "obj path_fd offset");
_Static_assert(offsetof(bpf_attr_t, test.batch_size) == 72, "test batch_size offset");

typedef struct {
    uint32_t type, id, key_size, value_size, max_entries, map_flags;
    char name[BPF_OBJ_NAME_LEN];
    uint32_t ifindex, btf_vmlinux_value_type_id;
    uint64_t netns_dev, netns_ino;
    uint32_t btf_id, btf_key_type_id, btf_value_type_id, _pad0;
    uint64_t map_extra;
} bpf_map_info_t;
_Static_assert(sizeof(bpf_map_info_t) == 88, "bpf_map_info size");

typedef struct {
    uint32_t type, id;
    uint8_t tag[BPF_TAG_SIZE];
    uint32_t jited_prog_len, xlated_prog_len;
    uint64_t jited_prog_insns, xlated_prog_insns, load_time;
    uint32_t created_by_uid, nr_map_ids;
    uint64_t map_ids;
    char name[BPF_OBJ_NAME_LEN];
    uint32_t ifindex, flags_word;
    uint64_t netns_dev, netns_ino;
    uint32_t nr_jited_ksyms, nr_jited_func_lens;
    uint64_t jited_ksyms, jited_func_lens;
    uint32_t btf_id, func_info_rec_size;
    uint64_t func_info;
    uint32_t nr_func_info, nr_line_info;
    uint64_t line_info, jited_line_info;
    uint32_t nr_jited_line_info, line_info_rec_size, jited_line_info_rec_size, nr_prog_tags;
    uint64_t prog_tags, run_time_ns, run_cnt, recursion_misses;
    uint32_t verified_insns, attach_btf_obj_id, attach_btf_id, _pad_end;
} bpf_prog_info_t;
_Static_assert(sizeof(bpf_prog_info_t) == 232, "bpf_prog_info size");

// In-VMO map header and slot layout. Offsets from VMO base only.
#define BPF_MAP_MAGIC 0x4250464dU
#define BPF_PROG_MAGIC 0x42504650U
#define BPF_OBJ_KIND_MAP 1U
#define BPF_OBJ_KIND_PROG 2U
#define BPF_MAP_LAYOUT_VERSION 1U
#define BPF_MAP_HDR_AREA 256U
#define BPF_MAX_MAP_BYTES (16ULL * 1024ULL * 1024ULL)
#define BPF_MAX_KEY_SIZE 512U
#define BPF_MAX_VALUE_SIZE 65536U
#define BPF_MAX_ENTRIES 65536U
#define BPF_MAP_NR_CPUS_MAX 64U

typedef struct {
    uint32_t magic, version, obj_kind;
    uint32_t map_type, key_size, value_size, value_stride, max_entries;
    uint32_t map_flags, nr_cpus, n_buckets, slot_cap;
    uint32_t ring_cap, per_cpu_bytes, is_percpu, is_lru;
    volatile uint32_t lock, frozen;
    uint32_t open_refs, pin_refs;
    uint32_t id;
    volatile uint32_t count;
    int32_t lru_head, lru_tail;
    uint32_t qs_head, qs_tail;
    int32_t free_head, free_tail;
    uint64_t rb_prod, rb_cons;
    uint64_t buckets_off, slots_off, data_off, total_bytes;
    uint64_t slot_data_stride, key_stride;
    char map_name[16];
} bpf_map_hdr;
_Static_assert(sizeof(bpf_map_hdr) <= BPF_MAP_HDR_AREA, "map header fits header area");

typedef struct {
    uint32_t used, hash;
    int32_t next_hash, lru_prev, lru_next;
    int32_t _pad[3];
} bpf_map_slot;
_Static_assert(sizeof(bpf_map_slot) == 32, "map slot size");

typedef struct {
    uint64_t buckets_off, slots_off, data_off, total_bytes;
    uint64_t slot_data_stride, key_stride, val_area_stride, ring_cap;
} bpf_map_layout_t;

typedef struct {
    uint8_t *base;
} bpf_map_view;

// Schema/layout validation and initialization.
int bpf_map_compute_layout(const void *create_attr, uint32_t nr_cpus, bpf_map_layout_t *out);
int bpf_map_check_create_bytes(const void *create_attr, uint32_t nr_cpus, uint64_t *bytes_out);
int bpf_map_hdr_init(uint8_t *mem, uint64_t mem_size, const void *create_attr, uint32_t id, uint32_t nr_cpus);
int bpf_map_hdr_check(const void *mem, uint64_t mem_size, bpf_map_view *view_out);
uint32_t bpf_map_syscall_value_bytes(const bpf_map_view *v);
uint32_t bpf_map_prog_value_bytes(const bpf_map_view *v);

// Core map operations on kernel buffers (user copy belongs to caller).
int bpf_map_lookup(bpf_map_view *v, const void *key, void *val_out, uint64_t flags);
int bpf_map_update(bpf_map_view *v, const void *key, const void *val, uint64_t flags);
int bpf_map_delete(bpf_map_view *v, const void *key, uint64_t flags);
int bpf_map_lookup_and_delete(bpf_map_view *v, const void *key, void *val_out, uint64_t flags);
int bpf_map_get_next_key(bpf_map_view *v, const void *key, void *next_key);
int bpf_map_freeze(bpf_map_view *v);
int bpf_map_push_elem(bpf_map_view *v, const void *val, uint64_t flags);
int bpf_map_pop_elem(bpf_map_view *v, void *val_out);
int bpf_map_peek_elem(bpf_map_view *v, void *val_out);
// Program-side single-cpu element access (value_size bytes per value).
void *bpf_map_lookup_ptr(bpf_map_view *v, const void *key);
uint8_t *bpf_map_first_value_base(bpf_map_view *v);
int bpf_map_update_prog(bpf_map_view *v, const void *key, const void *val, uint64_t flags);
int bpf_map_delete_prog(bpf_map_view *v, const void *key);

// Batch helpers over kernel buffers. done_out receives processed count.
int bpf_map_batch_update(bpf_map_view *v, const uint8_t *keys, const uint8_t *values,
                         uint32_t max_count, uint64_t elem_flags, uint32_t *done_out);
int bpf_map_batch_delete(bpf_map_view *v, const uint8_t *keys, uint32_t max_count, uint32_t *done_out);
int bpf_map_batch_lookup(bpf_map_view *v, const uint8_t *in_batch_key, uint8_t *out_last_key,
                         uint8_t *keys_out, uint8_t *values_out, uint32_t max_count,
                         uint32_t *done_out, int delete_after_lookup);

// Ring buffer data operations.
int bpf_ringbuf_output(bpf_map_view *v, const void *data, uint32_t len);
void *bpf_ringbuf_reserve(bpf_map_view *v, uint32_t len);
int bpf_ringbuf_submit_ptr(bpf_map_view *v, void *ptr, int discard);
uint32_t bpf_ringbuf_avail(const bpf_map_view *v);
// Reads and consumes the next non-discard record. Returns payload size or 0 if none.
uint32_t bpf_ringbuf_consume_next(bpf_map_view *v, void *out, uint32_t out_cap);

// CHECK_ATTR equivalent: attr144 is 144 zero-padded bytes. Returns 0 or -EINVAL.
int bpf_check_attr_unused(const uint8_t *attr144, unsigned cmd);
// Validates map/prog object names (NUL-terminated within 16 bytes, alnum/_/./).
int bpf_validate_obj_name(const char name[BPF_OBJ_NAME_LEN]);

// bpffs pin/directory namespace (single-owner, protected by broker mutex).
#define BPF_PIN_MAX_NODES 8192U
#define BPF_PIN_NAME_MAX 256U
#define BPF_PIN_MODE_DIR_BASE (0040000U)
#define BPF_PIN_MODE_FILE_BASE (0100000U)
#define BPF_PIN_S_ISVTX 01000U

typedef struct {
    uint32_t used, is_dir;
    int32_t parent, first_child, next_sibling;
    uint32_t mode, nlink, obj_kind;
    uint64_t ino, obj_id;
    char name[BPF_PIN_NAME_MAX];
} bpf_pin_node;

typedef struct {
    bpf_pin_node nodes[BPF_PIN_MAX_NODES];
    uint64_t next_ino;
    uint32_t count;
} bpf_pin_ns;

typedef struct {
    char name[BPF_PIN_NAME_MAX];
    uint64_t ino, obj_id;
    uint32_t mode, is_dir, obj_kind;
} bpf_pin_dirent;

int bpf_pin_path_normalize(const char *in, char *out, size_t outsz);
int bpf_pin_ns_init(bpf_pin_ns *ns, unsigned root_mode);
int bpf_pin_stat(const bpf_pin_ns *ns, const char *path, bpf_pin_node *out, int *node_index_out);
int bpf_pin_mkdir(bpf_pin_ns *ns, const char *path, unsigned mode);
int bpf_pin_create(bpf_pin_ns *ns, const char *path, uint32_t obj_kind, uint64_t obj_id,
                   unsigned mode, bpf_pin_node *out);
int bpf_pin_unlink(bpf_pin_ns *ns, const char *path, int is_rmdir, bpf_pin_node *removed_out);
int bpf_pin_list(const bpf_pin_ns *ns, const char *path, uint32_t ordinal_start,
                 bpf_pin_dirent *entries, uint32_t max_entries, uint32_t *out_count,
                 uint32_t *total_children_out);

// Program VMO header. Instructions follow at BPF_PROG_INSNS_OFF.
#define BPF_PROG_VERSION 1U
typedef struct {
    uint32_t magic, version, obj_kind, id;
    uint32_t prog_type, insn_cnt, prog_flags, expected_attach_type;
    uint32_t open_refs, pin_refs, map_cnt, license_gpl;
    uint32_t verified, verified_insns, _pad0, _pad1;
    uint64_t load_time_ns, run_cnt, run_time_ns;
    uint8_t tag[BPF_TAG_SIZE];
    char name[BPF_OBJ_NAME_LEN];
    uint32_t map_ids[BPF_PROG_MAX_MAPS];
    uint32_t uid, _pad_end;
} bpf_prog_hdr;
#define BPF_PROG_INSNS_OFF ((uint32_t)((sizeof(bpf_prog_hdr) + 7U) & ~7ULL))
_Static_assert(BPF_PROG_INSNS_OFF % 8U == 0, "prog insn alignment");

typedef int (*bpf_map_fd_resolve_fn)(void *ctx, uint32_t map_fd, uint32_t *map_id_out,
                                     uint32_t *map_type_out, uint32_t *key_size_out,
                                     uint32_t *value_size_out);
void bpf_prog_tag_bytes(const bpf_insn_t *insns, uint32_t insn_cnt, uint8_t tag[8]);
int bpf_prog_verify(const bpf_insn_t *src, uint32_t insn_cnt, uint32_t prog_type,
                    uint32_t prog_flags, void *map_ctx, bpf_map_fd_resolve_fn map_fd_cb,
                    bpf_insn_t *dst_out, uint32_t *map_ids_out, uint32_t *map_cnt_out,
                    char *log_buf, size_t log_cap, size_t *log_len_out);

typedef struct {
    void *user_ctx;
    int (*get_map_view)(void *user_ctx, uint32_t map_id, bpf_map_view *view_out);
    uint64_t (*ktime_ns)(void *user_ctx);
    uint32_t (*prandom_u32)(void *user_ctx);
    uint64_t (*pid_tgid)(void *user_ctx);
    uint64_t (*uid_gid)(void *user_ctx);
    uint32_t cpu_index;
    uint32_t max_steps;
} bpf_exec_env;

int bpf_prog_execute_insns(const bpf_insn_t *insns, uint32_t insn_cnt,
                           const uint32_t *map_ids, uint32_t map_cnt,
                           const bpf_exec_env *env, const void *pkt_mem, uint32_t pkt_size,
                           const void *ctx_mem, uint32_t ctx_size, uint64_t *retval_out);
int bpf_prog_execute(const void *prog_vmo_base, uint64_t prog_vmo_size,
                     const bpf_exec_env *env, const void *pkt_mem, uint32_t pkt_size,
                     const void *ctx_mem, uint32_t ctx_size, uint64_t *retval_out);
int bpf_prog_test_run_mem(const void *prog_vmo_base, uint64_t prog_vmo_size,
                          const bpf_exec_env *env, const void *data_in, uint32_t data_size_in,
                          void *data_out, uint32_t *data_size_out_io,
                          const void *ctx_in, uint32_t ctx_size_in,
                          void *ctx_out, uint32_t *ctx_size_out_io,
                          uint32_t repeat, uint32_t *retval_out, uint32_t *duration_ns_out);
