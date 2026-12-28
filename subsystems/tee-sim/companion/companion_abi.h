// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

// Natural-alignment (repr(C)) structures for the commercial Companion TEE TA.
// Sizes and field offsets match the researched AArch64 LP64 ABI. Padding is
// explicit where the caller-visible layout has reserved bytes so dispatch can
// validate it before using the structure.

#define FL_CO_DATA32_CAP 32u
#define FL_CO_DATA64_CAP 64u
#define FL_CO_DATA128_CAP 128u
#define FL_CO_DATA256_CAP 256u
#define FL_CO_DATA1024_CAP 1024u
#define FL_CO_DATA20000_CAP 20000u
#define FL_CO_ARRAY_CAP 64u
#define FL_CO_MAX_COMPANIONS 10u
#define FL_CO_MAX_BINDINGS 10u

struct fl_co_data32 { uint8_t data[FL_CO_DATA32_CAP]; uint32_t len; };
struct fl_co_data64 { uint8_t data[FL_CO_DATA64_CAP]; uint32_t len; };
struct fl_co_data128 { uint8_t data[FL_CO_DATA128_CAP]; uint32_t len; };
struct fl_co_data256 { uint8_t data[FL_CO_DATA256_CAP]; uint32_t len; };
struct fl_co_data1024 { uint8_t data[FL_CO_DATA1024_CAP]; uint32_t len; };
struct fl_co_data20000 { uint8_t data[FL_CO_DATA20000_CAP]; uint32_t len; };
struct fl_co_u16_array64 { uint16_t data[FL_CO_ARRAY_CAP]; uint32_t len; };
struct fl_co_i32_array64 { int32_t data[FL_CO_ARRAY_CAP]; uint32_t len; };

_Static_assert(sizeof(struct fl_co_data32) == 36 &&
               sizeof(struct fl_co_data64) == 68 &&
               sizeof(struct fl_co_data128) == 132 &&
               sizeof(struct fl_co_data256) == 260 &&
               sizeof(struct fl_co_data1024) == 1028 &&
               sizeof(struct fl_co_data20000) == 20004 &&
               sizeof(struct fl_co_u16_array64) == 132 &&
               sizeof(struct fl_co_i32_array64) == 260, "Companion arrays");

struct fl_co_user_key {
    int32_t userId;
    int32_t subProfileId;
};
_Static_assert(sizeof(struct fl_co_user_key) == 8, "UserKey");

struct fl_co_device_key {
    int32_t deviceIdType;
    struct fl_co_data64 id;
    int32_t userId;
    int32_t subProfileId;
};
_Static_assert(sizeof(struct fl_co_device_key) == 80, "DeviceKey");

struct fl_co_binding_status {
    int32_t bindingId;
    struct fl_co_user_key companionUserKey;
    struct fl_co_device_key hostDeviceKey;
    uint8_t isTokenValid;
    uint8_t pad[3];
};
_Static_assert(sizeof(struct fl_co_binding_status) == 96 &&
               offsetof(struct fl_co_binding_status, isTokenValid) == 92,
               "PersistedHostBindingStatus");

// CompanionStatusBin: 2440 bytes, offsets verified from the 1002/1008 ABI.
struct fl_co_companion_status {
    uint64_t templateId;                     // 0
    int32_t hostUserId;                      // 8
    struct fl_co_device_key companionDeviceKey; // 12
    int32_t deviceType;                      // 92
    uint8_t isValid;                         // 96
    uint8_t pad0[3];                         // 97
    struct fl_co_i32_array64 enabledBusinessIds;   // 100
    struct fl_co_i32_array64 supportedBusinessIds; // 360
    uint8_t pad1[4];                         // 620
    uint64_t addedTime;                      // 624
    struct fl_co_data1024 deviceModelInfo;   // 632
    struct fl_co_data256 deviceUserName;     // 1660
    struct fl_co_data256 deviceName;         // 1920
    struct fl_co_data256 deviceSubProfileName; // 2180
};
_Static_assert(sizeof(struct fl_co_companion_status) == 2440 &&
               offsetof(struct fl_co_companion_status, templateId) == 0 &&
               offsetof(struct fl_co_companion_status, hostUserId) == 8 &&
               offsetof(struct fl_co_companion_status, companionDeviceKey) == 12 &&
               offsetof(struct fl_co_companion_status, deviceType) == 92 &&
               offsetof(struct fl_co_companion_status, isValid) == 96 &&
               offsetof(struct fl_co_companion_status, enabledBusinessIds) == 100 &&
               offsetof(struct fl_co_companion_status, supportedBusinessIds) == 360 &&
               offsetof(struct fl_co_companion_status, addedTime) == 624 &&
               offsetof(struct fl_co_companion_status, deviceModelInfo) == 632 &&
               offsetof(struct fl_co_companion_status, deviceUserName) == 1660 &&
               offsetof(struct fl_co_companion_status, deviceName) == 1920 &&
               offsetof(struct fl_co_companion_status, deviceSubProfileName) == 2180,
               "CompanionStatusBin");

// Transport envelope p2/p3.
struct fl_co_common_input {
    uint8_t traceEnabled;
    uint8_t pad;
    uint16_t invokeId;
};
_Static_assert(sizeof(struct fl_co_common_input) == 4, "CommonInputFfi");

struct fl_co_common_output {
    int32_t result;
    uint8_t hasFatalError;
    uint8_t pad0[3];
    uint8_t events[6888];
    uint8_t logs[804];
    uint8_t pad1[4];
};
_Static_assert(sizeof(struct fl_co_common_output) == 7704 &&
               offsetof(struct fl_co_common_output, hasFatalError) == 4 &&
               offsetof(struct fl_co_common_output, events) == 8 &&
               offsetof(struct fl_co_common_output, logs) == 6896,
               "CommonOutputFfi");

// Command 1 / 5000 custom init placeholders.
struct fl_co_placeholder_in { uint8_t value; };
struct fl_co_placeholder_out { uint8_t value; };

// Command 3 SyncUserKeys.
struct fl_co_sync_user_keys_in {
    struct fl_co_user_key active;
    struct fl_co_user_key keys[FL_CO_ARRAY_CAP];
    uint32_t count;
};
_Static_assert(sizeof(struct fl_co_sync_user_keys_in) == 0x20c &&
               offsetof(struct fl_co_sync_user_keys_in, count) == 0x208,
               "SyncUserKeys");

struct fl_co_persisted_status_in { struct fl_co_user_key userKey; };
_Static_assert(sizeof(struct fl_co_persisted_status_in) == 8, "1002/2000 input");

struct fl_co_host_status_out {
    struct fl_co_companion_status items[FL_CO_MAX_COMPANIONS];
    uint32_t count;
    uint32_t pad;
};
_Static_assert(sizeof(struct fl_co_host_status_out) == 0x5f58 &&
               offsetof(struct fl_co_host_status_out, count) == 0x5f50,
               "1002 output");

struct fl_co_binding_status_out {
    struct fl_co_binding_status items[FL_CO_MAX_BINDINGS];
    uint32_t count;
};
_Static_assert(sizeof(struct fl_co_binding_status_out) == 0x3c4 &&
               offsetof(struct fl_co_binding_status_out, count) == 0x3c0,
               "2000 output");

// 1006 HostGetInitKeyNegotiation.
struct fl_co_1006_in {
    int32_t requestId;
    uint16_t secureProtocolId;
    uint16_t pad;
};
struct fl_co_1006_out {
    struct fl_co_data1024 secMessage;
    struct fl_co_u16_array64 algorithmList;
};
_Static_assert(sizeof(struct fl_co_1006_in) == 8 &&
               sizeof(struct fl_co_1006_out) == 0x488, "1006 ABI");

// 1007 HostBeginAddCompanion.
struct fl_co_1007_in {
    int32_t requestId;
    int32_t pad0;
    uint64_t scheduleId;
    struct fl_co_device_key host;
    struct fl_co_device_key companion;
    struct fl_co_data1024 fwkMessage;
    uint16_t secureProtocolId;
    uint16_t pad1;
    struct fl_co_data20000 secMessage;
    uint8_t tail[4];
};
struct fl_co_1007_out {
    struct fl_co_data20000 secMessage;
    uint16_t selectedAlgorithm;
    uint16_t pad;
};
_Static_assert(sizeof(struct fl_co_1007_in) == 0x52e0 &&
               sizeof(struct fl_co_1007_out) == 0x4e28, "1007 ABI");

// 1008 HostEndAddCompanion.
struct fl_co_1008_in {
    int32_t requestId;
    int32_t pad0;
    struct fl_co_companion_status status;
    uint16_t secureProtocolId;
    uint16_t pad1;
    struct fl_co_u16_array64 protocols;
    struct fl_co_u16_array64 capabilities;
    struct fl_co_i32_array64 supportedBusinessIds;
    struct fl_co_data1024 secMessage;
    uint8_t tail[4];
};
struct fl_co_1008_out {
    struct fl_co_data1024 fwkMessage;
    struct fl_co_data1024 secMessage;
    uint64_t templateId;
    int32_t atl;
    int32_t esl;
    uint8_t tail[8];
};
_Static_assert(sizeof(struct fl_co_1008_in) == 0xfa8 &&
               sizeof(struct fl_co_1008_out) == 0x820, "1008 ABI");

// 1009 / 1014 / 2005 / 2008 cancellation.
struct fl_co_cancel_in { int32_t requestId; };

// 2002 CompanionInitKeyNegotiation.
struct fl_co_2002_in {
    int32_t requestId;
    uint16_t secureProtocolId;
    uint16_t pad0;
    struct fl_co_u16_array64 protocols;
    struct fl_co_u16_array64 capabilities;
    struct fl_co_device_key companion;
    struct fl_co_device_key host;
    struct fl_co_data1024 secMessage;
};
struct fl_co_2002_out {
    struct fl_co_data20000 secMessage;
    struct fl_co_u16_array64 algorithmList;
    uint16_t selectedAlgorithm;
    uint16_t pad;
};
_Static_assert(sizeof(struct fl_co_2002_in) == 0x5b4 &&
               sizeof(struct fl_co_2002_out) == 0x4eac, "2002 ABI");

// 2003 CompanionBeginAddHostBinding.
struct fl_co_2003_in {
    int32_t requestId;
    uint16_t secureProtocolId;
    uint16_t pad;
    struct fl_co_data20000 secMessage;
};
struct fl_co_2003_out {
    struct fl_co_data1024 secMessage;
    int32_t replacedBindingId;
    struct fl_co_binding_status binding;
};
_Static_assert(sizeof(struct fl_co_2003_in) == 0x4e2c &&
               sizeof(struct fl_co_2003_out) == 0x468, "2003 ABI");

// 2004 CompanionEndAddHostBinding.
struct fl_co_2004_in {
    int32_t requestId;
    int32_t result;
    struct fl_co_data1024 secMessage;
};
struct fl_co_atl_esl {
    int32_t atl;
    int32_t esl;
};
_Static_assert(sizeof(struct fl_co_2004_in) == 0x40c &&
               sizeof(struct fl_co_atl_esl) == 8, "2004 ABI");

// 1003 BeginCompanionCheck.
struct fl_co_1003_in {
    int32_t requestId;
    int32_t userId;
};
struct fl_co_1003_out {
    uint64_t challenge;
    struct fl_co_data32 salt;
    uint8_t pad[4];
};
_Static_assert(sizeof(struct fl_co_1003_in) == 8 &&
               sizeof(struct fl_co_1003_out) == 48, "1003 ABI");

// 1004 EndCompanionCheck.
struct fl_co_1004_in {
    int32_t requestId;
    int32_t pad0;
    uint64_t templateId;
    struct fl_co_u16_array64 protocols;
    struct fl_co_u16_array64 capabilities;
    uint16_t secureProtocolId;
    uint16_t pad1;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_1004_in) == 1312 &&
               offsetof(struct fl_co_1004_in, secMessage) == 284, "1004 ABI");

// 2001 CompanionProcessCheck.
struct fl_co_2001_in {
    int32_t bindingId;
    struct fl_co_u16_array64 protocols;
    struct fl_co_u16_array64 capabilities;
    uint16_t secureProtocolId;
    uint16_t pad0;
    struct fl_co_data32 salt;
    uint8_t pad1[4];
    uint64_t challenge;
    struct fl_co_data1024 secMessage;
    uint8_t tail[4];
};
_Static_assert(sizeof(struct fl_co_2001_in) == 1352 &&
               offsetof(struct fl_co_2001_in, salt) == 272 &&
               offsetof(struct fl_co_2001_in, challenge) == 312 &&
               offsetof(struct fl_co_2001_in, secMessage) == 320, "2001 ABI");
struct fl_co_message_out { struct fl_co_data1024 secMessage; };
_Static_assert(sizeof(struct fl_co_message_out) == 1028, "message output");
struct fl_co_check_out { uint8_t placeholder; };

// 1011 HostPreIssueToken.
struct fl_co_1011_in {
    int32_t requestId;
    int32_t pad0;
    uint64_t templateId;
    struct fl_co_data1024 fwkMessage;
    uint8_t tail[4];
};
_Static_assert(sizeof(struct fl_co_1011_in) == 1048 &&
               offsetof(struct fl_co_1011_in, fwkMessage) == 16, "1011 ABI");

// 1012 HostBeginIssueToken / 1013 HostEndIssueToken.
struct fl_co_1012_in {
    int32_t requestId;
    uint16_t secureProtocolId;
    uint16_t pad;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_1012_in) == 1036, "1012/1013 ABI");
struct fl_co_1013_out { int32_t atl; };
_Static_assert(sizeof(struct fl_co_1013_out) == 4, "1013 output");

// 1015 HostBeginTokenAuth.
struct fl_co_1015_in {
    int32_t requestId;
    int32_t pad0;
    uint64_t scheduleId;
    uint64_t templateId;
    uint16_t secureProtocolId;
    uint16_t pad1;
    struct fl_co_data1024 fwkMessage;
};
_Static_assert(sizeof(struct fl_co_1015_in) == 1056 &&
               offsetof(struct fl_co_1015_in, fwkMessage) == 28, "1015 ABI");

// 1016 HostEndTokenAuth.
struct fl_co_1016_in {
    int32_t requestId;
    int32_t pad0;
    uint64_t templateId;
    uint16_t secureProtocolId;
    uint16_t pad1;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_1016_in) == 1048 &&
               offsetof(struct fl_co_1016_in, secMessage) == 20, "1016 ABI");

// 2006 CompanionPreIssueToken.
struct fl_co_2006_in {
    int32_t requestId;
    int32_t bindingId;
    uint16_t secureProtocolId;
    uint16_t pad;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_2006_in) == 1040, "2006 ABI");

// 2007 CompanionProcessIssueToken.
struct fl_co_2007_out {
    int32_t atl;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_2007_out) == 1032, "2007 ABI");

// 2009 CompanionProcessTokenAuth.
struct fl_co_2009_in {
    int32_t bindingId;
    uint16_t secureProtocolId;
    uint16_t pad;
    struct fl_co_data1024 secMessage;
};
_Static_assert(sizeof(struct fl_co_2009_in) == 1036, "2009 ABI");

// 5011 Custom templates has an unverified entry layout; only its outer size
// is known. Dispatch validates the transport and returns NOT_SUPPORTED.
struct fl_co_5011_in { uint32_t placeholder; };
struct fl_co_5011_out {
    uint8_t entries[15540];
    uint32_t count;
};
_Static_assert(sizeof(struct fl_co_5011_in) == 4 &&
               sizeof(struct fl_co_5011_out) == 0x3cb8 &&
               offsetof(struct fl_co_5011_out, count) == 0x3cb4, "5011 outer ABI");
