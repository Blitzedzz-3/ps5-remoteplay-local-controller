#pragma once

#include <stdint.h>
#include <sys/types.h>

int rpl_run_dump(int serve_sock);
int rpl_dump_raw_range(pid_t pid, intptr_t base, uint64_t size,
                       const char *tag, int sock);
