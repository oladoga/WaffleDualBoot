// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <sys/types.h>

// Only for the newly mounted F2FS on the caller's verified, anonymous loop.
int restore_ram_metadata(dev_t expected_loop);
