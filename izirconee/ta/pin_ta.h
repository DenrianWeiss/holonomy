// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "tee.h"

// The vendor CA asks for VALUE_OUTPUT at OpenSession, then sends command
// 3 without parameters. GetExecutorList lives in the HDI, which subsequently
// queries each (auth type, executor role) via command 1, TEMP_INOUT.
extern const TEEC_UUID fl_pin_uuid;
enum { FL_PIN_GET_EXECUTOR = 1, FL_PIN_INIT = 3, FL_PIN_GET_ALL_TA_EVENTS = 4 };
// ReportTaEvent reserves 1500 bytes and checks whole 100-byte records.
enum { FL_PIN_EVENT_BYTES = 100, FL_PIN_EVENT_CAPACITY = 15 * FL_PIN_EVENT_BYTES };
struct fl_pin_info {
    uint32_t auth_type, role, esl, max_template_acl;
    unsigned char public_key[32];
};
_Static_assert(sizeof(struct fl_pin_info) == 48 &&
               offsetof(struct fl_pin_info, public_key) == 16, "PIN CA GetExecutorInfo");

// Internal simulator entry. Only the checked teecd handoff path in client.c
// can enter it. Public TEEK_OpenSession never grants IDENTIFY access.
TEEC_Result fl_pin_sim_open(TEEC_Context *, TEEC_Session *, TEEC_Operation *, uint32_t *);
