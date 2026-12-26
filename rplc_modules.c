#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "rplc_log.h"
#include "rplc_proc.h"
#include "rplc_dump.h"
#include "rplc_modules.h"

#define SCAN_CHUNK   0x100000UL
#define SCAN_OVERLAP 64
#define MAX_MODULES  4096

static const char *PROC_TARGETS[] = {"SceShellCore", "SceShellUI", "SceRemotePlay", NULL};

// these are the log/string anchors that were seen in the live klog. whichever
// loaded module contains them is where login manager / eviction lives.
static const char *NEEDLES[] = {
    "#LOGIN MGR#",
    "IsRemotePlayDevice",
    "DISCONNECT_CONTROLLER_ALL_DEVICE",
    "GetRemotePlayUserInfoList",
    "onHoldDevice",
    "Update Prohibit status",
    "holdAudioOutDevice",
    "SCE_LOGIN_MGR_EVENT",
    "sceMbusDisconnectDevice",
    "sceRemoteplayDisconnect",
    NULL
};

// only the leading fields we need out of the kernel's dynlib object
typedef struct mod_head {
    uint64_t next;
    uint64_t path;
    uint64_t unknown0[2];
    uint32_t refcount;
    uint64_t handle;
    uint64_t mapbase;
    uint64_t mapsize;
} mod_head_t;

typedef struct mod_info {
    uint64_t handle;
    uint64_t base;
    uint64_t size;
    char path[512];
} mod_info_t;

static void sanitize_tag(const char *in, char *out, size_t outsz) {
    size_t j = 0;

    for(size_t i = 0; in[i] && j + 1 < outsz; i++) {
        unsigned char c = (unsigned char)in[i];
        if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            out[j++] = (char)c;
        } else {
            out[j++] = '_';
        }
    }
    out[j] = 0;
}

static const char *base_name(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static uint8_t *find_bytes(uint8_t *hay, size_t haylen, const char *needle, size_t nlen) {
    if(nlen == 0 || haylen < nlen) return NULL;
    for(size_t i = 0; i + nlen <= haylen; i++) {
        if(hay[i] == (uint8_t)needle[0] && !memcmp(hay + i, needle, nlen)) {
            return hay + i;
        }
    }
    return NULL;
}

//-----------------------------------------------------------------------------
// Purpose: scan one mapped module for the LoginMgr strings.
//
// reads 1MB + 64 bytes at a time so a string straddling a chunk boundary still
// matches. only report hits whose start is in the primary chunk so the overlap
// doesn't log duplicates on the next pass.
//-----------------------------------------------------------------------------
static int scan_module(pid_t pid, const mod_info_t *m) {
    const size_t bufsz = SCAN_CHUNK + SCAN_OVERLAP;
    uint8_t *buf = malloc(bufsz);
    uint64_t pos = 0;
    int hits = 0;

    if(!buf) return -1;
    while(pos < m->size) {
        size_t chunk = (m->size - pos < SCAN_CHUNK) ? (size_t)(m->size - pos) : SCAN_CHUNK;
        size_t readlen = chunk;

        if(m->size - pos > SCAN_CHUNK) readlen = SCAN_CHUNK + SCAN_OVERLAP;

        if(rpl_mem_read(pid, (intptr_t)(m->base + pos), buf, readlen)) {
            memset(buf, 0, readlen);
        } else {
            for(size_t n = 0; NEEDLES[n]; n++) {
                size_t nl = strlen(NEEDLES[n]);
                size_t off = 0;

                while(off < chunk) {
                    uint8_t *p = find_bytes(buf + off, readlen - off, NEEDLES[n], nl);
                    size_t at;

                    if(!p) break;
                    at = (size_t)(p - buf);
                    if(at >= chunk) break;
                    rpl_log("HIT %s at base+0x%llx (va 0x%llx)",
                            NEEDLES[n],
                            (unsigned long long)(pos + at),
                            (unsigned long long)(m->base + pos + at));
                    hits++;
                    off = at + 1;
                }
            }
        }
        pos += chunk;
    }
    free(buf);
    return hits;
}

typedef struct probe_ctx {
    pid_t pid;
    const char *comm;
    int sock;
    int modules;
    int dumped;
} probe_ctx_t;

static int on_module(void *ud, const mod_info_t *m) {
    probe_ctx_t *ctx = ud;
    char name[128];
    char tag[400];
    int hits;

    if(!m->base || !m->size || m->size > 0x20000000ULL) {
        rpl_log("%s: mod handle=0x%llx base=0x%llx size=0x%llx (skipping bad bounds) %s",
                ctx->comm, (unsigned long long)m->handle,
                (unsigned long long)m->base, (unsigned long long)m->size, m->path);
        return 0;
    }

    rpl_log("%s: mod handle=0x%llx base=0x%llx size=0x%llx %s",
            ctx->comm, (unsigned long long)m->handle,
            (unsigned long long)m->base, (unsigned long long)m->size, m->path);
    ctx->modules++;

    hits = scan_module(ctx->pid, m);
    // always grab the main module, and anything that has a LoginMgr string
    if(hits > 0 || m->handle == 0) {
        sanitize_tag(base_name(m->path[0] ? m->path : "mod"), name, sizeof(name));
        snprintf(tag, sizeof(tag), "%s__%s__%llx", ctx->comm, name,
                 (unsigned long long)m->handle);
        rpl_log("%s: dumping %s (hits=%d main=%d)", ctx->comm, tag, hits, m->handle == 0);
        if(!rpl_dump_raw_range(ctx->pid, (intptr_t)m->base, m->size, tag, ctx->sock)) {
            ctx->dumped++;
        }
    }
    return 0;
}

//-----------------------------------------------------------------------------
// Purpose: walk the kernel's per-process dynlib list.
//
// proc+0x3e8 -> head; *(head) -> first object; object->next chains the rest.
// same walk the sdk's kernel_dynlib_obj does, just for every module instead of
// one handle.
//-----------------------------------------------------------------------------
static int enum_modules(pid_t pid, int (*cb)(void *, const mod_info_t *), void *ud) {
    intptr_t kproc = kernel_get_proc(pid);
    uint64_t head = 0, node = 0;

    if(!kproc) return -1;
    if(kernel_copyout(kproc + 0x3e8, &head, sizeof(head))) return -1;
    if(!head) return -1;
    if(kernel_copyout((intptr_t)head, &node, sizeof(node))) return -1;

    for(int i = 0; i < MAX_MODULES && node && node != head; i++) {
        mod_head_t h;
        mod_info_t mi;

        memset(&h, 0, sizeof(h));
        memset(&mi, 0, sizeof(mi));
        if(kernel_copyout((intptr_t)node, &h, sizeof(h))) break;
        mi.handle = h.handle;
        mi.base = h.mapbase;
        mi.size = h.mapsize;
        if(h.path && !kernel_copyout((intptr_t)h.path, mi.path, sizeof(mi.path) - 1)) {
            mi.path[sizeof(mi.path) - 1] = 0;
        }
        if(cb(ud, &mi)) break;
        node = h.next;
    }
    return 0;
}

int rpl_run_modules(int serve_sock) {
    uint32_t fw = kernel_get_fw_version();
    FILE *m;

    rpl_log("=== rplc modules (fw 0x%08x) ===", fw);
    m = fopen(RPL_DUMP_DIR "/manifest.txt", "w");
    if(m) fclose(m);

    for(size_t t = 0; PROC_TARGETS[t]; t++) {
        const char *comm = PROC_TARGETS[t];
        pid_t pid = rpl_find_pid(comm);
        probe_ctx_t ctx;

        if(pid < 0) {
            rpl_log("%s: not running", comm);
            continue;
        }
        memset(&ctx, 0, sizeof(ctx));
        ctx.pid = pid;
        ctx.comm = comm;
        ctx.sock = serve_sock;
        rpl_log("--- %s pid=%d modules ---", comm, pid);
        if(enum_modules(pid, on_module, &ctx)) {
            rpl_log("%s: module enum failed", comm);
        }
        rpl_log("%s: %d modules, %d dumped", comm, ctx.modules, ctx.dumped);
    }
    rpl_log("=== modules done ===");
    rpl_serve_file(serve_sock, RPL_DUMP_DIR "/manifest.txt", "manifest.txt");
    return 0;
}
