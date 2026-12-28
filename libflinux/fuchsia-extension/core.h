#pragma once
#include <liblinux/vfs.h>
int fl_core_boot(int start, int post, fl_file_dispatch dispatch, void **kernel);
