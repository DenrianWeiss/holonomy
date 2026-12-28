// SPDX-License-Identifier: GPL-2.0-only
// Read-only audit against the exact binary policy consumed by the guest.
// cc -std=gnu11 -O1 -D_GNU_SOURCE -Ilibsepol/include -Ilibsepol/src selinuxfs/tools/uevent-policy.c libsepol/src/*.c -o /tmp/uevent-policy
// /tmp/uevent-policy out/dma-policy [u:r:normal_hap:s0 ...]
#include <sepol/debug.h>
#include <sepol/policydb/services.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static policydb_t db;
static sidtab_t sids;
static sepol_security_class_t cls;
static sepol_access_vector_t receive;
static unsigned valid, listeners, creators;

static int inspect(const char *context, int explicit) {
    sepol_security_id_t src, target;
    if (sepol_context_to_sid(context, strlen(context), &src)) {
        if (explicit)
            fprintf(stderr, "%s invalid context\n", context);
        return explicit;
    }
    struct sepol_av_decision av;
    if (sepol_transition_sid(src, src, cls, &target) ||
        sepol_compute_av(src, target, cls, UINT32_MAX, &av))
        return 1;
    ++valid;
    listeners += (av.allowed & receive) == receive;
    sepol_access_vector_t create;
    if (sepol_string_to_av_perm(cls, "create", &create))
        return 1;
    creators += !!(av.allowed & create);
    if (explicit || av.allowed) {
        sepol_security_context_t label;
        size_t size;
        if (sepol_sid_to_context(target, &label, &size))
            return 1;
        printf("%s -> %s %s\n", context, label,
               av.allowed ? sepol_av_perm_to_string(cls, av.allowed) : "denied");
        free(label);
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    sepol_debug(0);
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fopen(argv[1], "rb");
    if (!pf.fp || policydb_init(&db) || policydb_read(&db, &pf, 0) ||
        policydb_load_isids(&db, &sids))
        return 2;
    fclose(pf.fp);
    sepol_set_policydb(&db);
    sepol_set_sidtab(&sids);
    if (sepol_string_to_security_class("netlink_kobject_uevent_socket", &cls))
        return 2;
    const char *ops[] = {"create", "bind", "read"};
    for (unsigned i = 0; i < sizeof ops / sizeof *ops; ++i) {
        sepol_access_vector_t bit;
        if (sepol_string_to_av_perm(cls, ops[i], &bit))
            return 2;
        receive |= bit;
    }
    int rc = 0;
    if (argc == 2) {
        for (unsigned i = 0; i < db.p_types.nprim; ++i) {
            if (!db.type_val_to_struct[i] || db.type_val_to_struct[i]->flavor != TYPE_TYPE ||
                !db.p_type_val_to_name[i])
                continue;
            char *context;
            if (asprintf(&context, "u:r:%s:s0", db.p_type_val_to_name[i]) < 0)
                return 2;
            rc |= inspect(context, 0);
            free(context);
        }
    } else {
        for (int i = 2; i < argc; ++i)
            rc |= inspect(argv[i], 1);
    }
    printf("version=%u class=%u valid=%u create=%u create+bind+read=%u\n",
           db.policyvers, cls, valid, creators, listeners);
    sepol_sidtab_destroy(&sids);
    policydb_destroy(&db);
    return rc;
}
