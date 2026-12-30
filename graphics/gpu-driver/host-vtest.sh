#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
umask 077
case ${1-} in
    /*) ;;
    *) echo "usage: $0 /absolute/private-directory/virgl.sock" >&2; exit 2;;
esac
if [ -e "$1" ] || [ -L "$1" ] || [ "$(stat -f '%u:%Lp' "$(dirname "$1")")" != "$(id -u):700" ] || [ "$(printf %s "$1"|wc -c)" -gt 103 ]; then
    echo 'use a new short socket path inside a private mode 0700 directory' >&2
    exit 2
fi
cd "$(dirname "$0")/../out/virgl-host-work"
unset VTEST_USE_GLX VTEST_RENDERNODE VTEST_USE_COMPATIBILITY_PROFILE
if [ "${VIRGL_ANGLE_BACKEND-default}" = metal ]; then export VIRGL_ANGLE_METAL=1; else unset VIRGL_ANGLE_METAL; fi
export VIRGL_LOG_LEVEL=${VIRGL_LOG_LEVEL:-info}
server=build/vtest/virgl_test_server
case ${FL_VTEST_ZLIB:-0} in
    1) server=build-zlib/vtest/virgl_test_server ;;
    6) server=build-sparse/vtest/virgl_test_server ;;
    5) server=build-duplex/vtest/virgl_test_server ;;
    4) server=build-delta/vtest/virgl_test_server ;;
    3) server=build-lz4/vtest/virgl_test_server ;;
    2) server=build-zlib2/vtest/virgl_test_server ;;
esac
if [ "${FL_HOST_DISPLAY:-0}" = 1 ]; then server=build-iosurface/vtest/virgl_test_server; fi
[ -x "$server" ] || { echo "Missing $server. Build the selected vtest version first" >&2; exit 1; }
exec "$server" --no-loop-or-fork --use-gles --use-egl-surfaceless --socket-path "$1"
