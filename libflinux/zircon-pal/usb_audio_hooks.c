// SPDX-License-Identifier: GPL-2.0-only
// Use the same hook definitions as basicplatform/drivers/hck/vendor_hooks.c
// without requiring the board-specific SCSI and modem companion hooks.
#ifdef CONFIG_USB_AUDIO_DSP
#define CREATE_TRACE_POINTS
#include <trace/hooks/hck_hook/hck_vendor_hooks.h>
#include <trace/hooks/hck_hook/hck_usb_audio.h>
EXPORT_TRACEPOINT_SYMBOL_GPL(hck_vh_usb_audio_connect);
EXPORT_TRACEPOINT_SYMBOL_GPL(hck_vh_usb_audio_set_chip);
EXPORT_TRACEPOINT_SYMBOL_GPL(hck_vh_usb_audio_check_auto_suspend);
EXPORT_TRACEPOINT_SYMBOL_GPL(hck_vh_usb_audio_disconnect);
EXPORT_TRACEPOINT_SYMBOL_GPL(hck_vh_usb_audio_ctrl_wake_up);
#endif
