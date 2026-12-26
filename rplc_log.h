#pragma once

#include <stddef.h>
#include <stdint.h>

// everything this payload persists lives under here so a run is easy to clean up
#define RPL_BASE_DIR  "/data/rplc"
#define RPL_DUMP_DIR  RPL_BASE_DIR "/dumps"
#define RPL_MODE_FILE RPL_BASE_DIR "/mode.txt"
#define RPL_PATCH_DB  RPL_BASE_DIR "/patches.txt"
#define RPL_LOG_FILE  RPL_BASE_DIR "/rplc.log"
#define RPL_PORT      9997

int  rpl_log_init(void);
void rpl_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void rpl_toast(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

// tl;dr: logs + files go back over a single tcp socket to the host helper.
// file protocol is the same one the old remoteplay payload used:
// "FILE <name> <size>\n" <bytes> "ENDFILE\n"
int  rpl_serve_listen(int port, int timeout_ms);
int  rpl_serve_send(int sock, const void *data, size_t len);
void rpl_serve_file(int sock, const char *path, const char *name);
