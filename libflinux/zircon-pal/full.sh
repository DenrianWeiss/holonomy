#!/bin/sh
set -eu
FULL_BUILD=1 sh /port/kbuild.sh
exec sh /port/core-build.sh
