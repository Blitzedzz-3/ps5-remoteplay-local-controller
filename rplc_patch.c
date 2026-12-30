#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "rplc_log.h"
#include "rplc_proc.h"
#include "rplc_patch.h"

#define NID_MBUS_INIT     "wRPXMGtkOq0"  // sceMbusInit
#define NID_MBUS_BIND     "Cpo6sQmnZgU"  // sceMbusBindDeviceWithUserId
#define NID_MBUS_INFO     "RsKVKhSWt28"  // sceMbusGetDeviceInfo_
#define NID_MBUS_DISC     "WNxCIjZdcTo"  // sceMbusDisconnectDevice

#define BYPASS_PROC "SceShellUI"

//-----------------------------------------------------------------------------
// Purpose: description of one instruction patch in SceShellUI main.
//
// offsets are module-relative (fixed for the whole 14.23 build), not absolute,
// so they survive aslr across reboots. original bytes are checked first; if
// the build doesn't match we refuse to touch anything.
//-----------------------------------------------------------------------------
typedef struct patch_spec {
    const char *id;
    uint32_t offset;
    size_t size;
    uint8_t orig[16];
    uint8_t repl[16];
} patch_spec_t;

//-----------------------------------------------------------------------------
// leonardo.cpp exclusionExclusiveDevice: this is the one that evicts the
// Remote Play virtual pad when a local DualSense is assigned to the same user.
//
// at 0x175de76 it was about to call the DisconnectDevice wrapper (and then a
// second type-4/subtype-1 query + disconnect). jump straight to the loop
// "skip this device" label 0x175e1a2 instead, so no disconnect is attempted at
// all. function still returns 1 like it normally does.
//-----------------------------------------------------------------------------
static const patch_spec_t LEONARDO_PATCH[] = {
    {
        "leonardo_skip_rp_evict",
        0x369e76, 7,
        {0x48, 0x8b, 0xbd, 0xf0, 0xfc, 0xff, 0xff},
        {0xe9, 0x27, 0x03, 0x00, 0x00, 0x90, 0x90},
    },
};

//-----------------------------------------------------------------------------
// controller.cpp exclusionExclusiveDevice: base-class path used by other
// controller types / Move. only needed if a non-DualSense controller still
// evicts the Remote Play pad. keeps the function's normal "return 1".
//-----------------------------------------------------------------------------
static const patch_spec_t CONTROLLER_PATCH[] = {
    {
        "controller_skip_branch_a",
        0x3592b6, 2,
        {0x74, 0x19},
        {0x90, 0x90},
    },
    {
        "controller_skip_branch_b",
        0x3592cb, 6,
        {0x0f, 0x85, 0x32, 0x03, 0x00, 0x00},
        {0xe9, 0x33, 0x03, 0x00, 0x00, 0x90},
    },
};

static void to_hex(const uint8_t *in, size_t n, char *out, size_t outsz) {
    size_t j = 0;

    for(size_t i = 0; i < n && j + 3 < outsz; i++) {
        j += (size_t)snprintf(out + j, outsz - j, "%02x", in[i]);
    }
    out[j] = 0;
}

static int from_hex(const char *hex, uint8_t *out, size_t outsz) {
    size_t len = strlen(hex);

    if(len == 0 || (len & 1) || len / 2 > outsz) return -1;
    for(size_t i = 0; i < len / 2; i++) {
        unsigned int b;

        if(sscanf(hex + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    return (int)(len / 2);
}

//-----------------------------------------------------------------------------
// Purpose: apply a set of module-relative patches to SceShellUI main.
//
// first pass checks every site is either the expected original or already
// replaced; any surprise aborts the whole run. originals get written to the
// patch db BEFORE any code is touched so restore always has a way back.
//-----------------------------------------------------------------------------
static int apply_specs(pid_t pid, intptr_t base, const patch_spec_t *specs,
                       size_t count, int serve_sock) {
    uint8_t cur[16];
    int need = 0;
    int db;

    (void)serve_sock;
    char hexo[40], hexr[40];
    char line[160];

    for(size_t i = 0; i < count; i++) {
        const patch_spec_t *p = &specs[i];

        if(rpl_mem_read(pid, base + (intptr_t)p->offset, cur, p->size)) {
            rpl_log("%s: read failed at +0x%x", p->id, p->offset);
            return -1;
        }
        if(!memcmp(cur, p->repl, p->size)) {
            rpl_log("%s: already applied at +0x%x", p->id, p->offset);
            continue;
        }
        if(memcmp(cur, p->orig, p->size)) {
            char hex[40];
            to_hex(cur, p->size, hex, sizeof(hex));
            rpl_log("%s: signature mismatch at +0x%x (have %s)", p->id, p->offset, hex);
            return -1;
        }
        need++;
    }
    if(!need) return 0;

    db = open(RPL_PATCH_DB, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if(db < 0) {
        rpl_log("open %s failed: %s (not patching)", RPL_PATCH_DB, strerror(errno));
        return -1;
    }
    for(size_t i = 0; i < count; i++) {
        const patch_spec_t *p = &specs[i];
        ssize_t n;

        if(rpl_mem_read(pid, base + (intptr_t)p->offset, cur, p->size)) {
            close(db);
            return -1;
        }
        if(!memcmp(cur, p->repl, p->size)) continue;

        to_hex(p->orig, p->size, hexo, sizeof(hexo));
        to_hex(p->repl, p->size, hexr, sizeof(hexr));
        n = snprintf(line, sizeof(line), "%d %lx %s %s\n",
                     (int)pid, (unsigned long)(base + (intptr_t)p->offset),
                     hexo, hexr);
        if(n <= 0 || write(db, line, (size_t)n) != n) {
            rpl_log("failed to record original bytes for %s (not patching)", p->id);
            close(db);
            return -1;
        }
    }
    close(db);

    for(size_t i = 0; i < count; i++) {
        const patch_spec_t *p = &specs[i];

        if(rpl_mem_read(pid, base + (intptr_t)p->offset, cur, p->size)) return -1;
        if(!memcmp(cur, p->repl, p->size)) continue;

        if(rpl_mem_write(pid, base + (intptr_t)p->offset, p->repl, p->size)) {
            rpl_log("%s: write failed at +0x%x", p->id, p->offset);
            return -1;
        }
        rpl_log("%s: patched SceShellUI+0x%x", p->id, p->offset);
    }
    return 0;
}

static int do_bypass(int serve_sock, int include_controller) {
    uint32_t fw = kernel_get_fw_version();
    pid_t pid = rpl_find_pid(BYPASS_PROC);
    intptr_t base, mbase = 0;
    size_t msize = 0;
    int rc = 0;

    rpl_log("=== rplc bypass (fw 0x%08x, controller=%d) ===", fw, include_controller);
    if(pid < 0) {
        rpl_log("%s is not running", BYPASS_PROC);
        return -1;
    }
    base = kernel_dynlib_mapbase_addr(pid, 0);
    if(!base) {
        rpl_log("could not resolve %s map base", BYPASS_PROC);
        return -1;
    }
    if(!rpl_module_bounds(pid, 0, &mbase, &msize)) {
        if(mbase != base) base = mbase;
        rpl_log("%s: pid=%d base=0x%lx size=0x%zx", BYPASS_PROC, pid, (long)base, msize);
        for(size_t i = 0; i < sizeof(LEONARDO_PATCH) / sizeof(LEONARDO_PATCH[0]); i++) {
            if((uint64_t)LEONARDO_PATCH[i].offset + LEONARDO_PATCH[i].size > msize) {
                rpl_log("patch offset out of module bounds");
                return -1;
            }
        }
    } else {
        rpl_log("%s: pid=%d base=0x%lx (bounds unavailable)", BYPASS_PROC, pid, (long)base);
    }

    rc = apply_specs(pid, base, LEONARDO_PATCH,
                     sizeof(LEONARDO_PATCH) / sizeof(LEONARDO_PATCH[0]), serve_sock);
    if(!rc && include_controller) {
        rc = apply_specs(pid, base, CONTROLLER_PATCH,
                         sizeof(CONTROLLER_PATCH) / sizeof(CONTROLLER_PATCH[0]), serve_sock);
    }
    rpl_log("=== bypass %s ===", rc ? "failed" : "done");
    rpl_serve_file(serve_sock, RPL_PATCH_DB, "patches.txt");
    return rc;
}

int rpl_run_bypass(int serve_sock) {
    return do_bypass(serve_sock, 0);
}

int rpl_run_bypass_all(int serve_sock) {
    return do_bypass(serve_sock, 1);
}

//-----------------------------------------------------------------------------
// Purpose: undo patches within the same boot.
//
// db line format: "<pid> <addr_hex> <orig_hex> <repl_hex>". stale entries from
// earlier boots are skipped unless the current bytes still equal repl.
//-----------------------------------------------------------------------------
int rpl_run_restore(int serve_sock) {
    FILE *f;
    char line[256];
    int restored = 0, failed = 0, skipped = 0;

    rpl_log("=== rplc restore ===");
    f = fopen(RPL_PATCH_DB, "r");
    if(!f) {
        rpl_log("no %s: nothing to restore", RPL_PATCH_DB);
        return 0;
    }
    while(fgets(line, sizeof(line), f)) {
        int pid = 0;
        unsigned long addr = 0;
        char orighex[64], replhex[64];
        uint8_t orig[32], repl[32], cur[32];
        int olen, rlen;

        if(sscanf(line, "%d %lx %63s %63s", &pid, &addr, orighex, replhex) != 4) {
            rpl_log("skipping unparseable patch db line");
            skipped++;
            continue;
        }
        olen = from_hex(orighex, orig, sizeof(orig));
        rlen = from_hex(replhex, repl, sizeof(repl));
        if(olen <= 0 || olen != rlen) {
            rpl_log("skipping bad hex in patch db");
            skipped++;
            continue;
        }
        if(pid <= 1 || kill((pid_t)pid, 0)) {
            rpl_log("pid %d is gone, skipping 0x%lx", pid, addr);
            skipped++;
            continue;
        }
        if(rpl_mem_read((pid_t)pid, (intptr_t)addr, cur, (size_t)olen) ||
           memcmp(cur, repl, (size_t)olen)) {
            rpl_log("pid %d: 0x%lx no longer holds our patch, skipping (stale db)",
                    pid, addr);
            skipped++;
            continue;
        }
        if(rpl_mem_write((pid_t)pid, (intptr_t)addr, orig, (size_t)olen)) {
            rpl_log("pid %d: restore at 0x%lx failed", pid, addr);
            failed++;
        } else {
            rpl_log("pid %d: restored 0x%lx (%d bytes)", pid, addr, olen);
            restored++;
        }
    }
    fclose(f);
    rpl_log("=== restore done: %d restored, %d skipped, %d failed ===",
            restored, skipped, failed);
    rpl_serve_file(serve_sock, RPL_PATCH_DB, "patches.txt");
    if(!failed) unlink(RPL_PATCH_DB);
    return failed ? -1 : 0;
}

//-----------------------------------------------------------------------------
// Purpose: read-only probe. resolves every nid we care about in every target
// process so we can see what's actually available on 14.23 before patching.
//-----------------------------------------------------------------------------
typedef struct probe {
    const char *lib;
    const char *nid;
    const char *name;
} probe_t;

static const probe_t PROBES[] = {
    {"libSceMbus.sprx", NID_MBUS_INIT, "sceMbusInit"},
    {"libSceMbus.sprx", NID_MBUS_BIND, "sceMbusBindDeviceWithUserId"},
    {"libSceMbus.sprx", NID_MBUS_INFO, "sceMbusGetDeviceInfo_"},
    {"libSceMbus.sprx", NID_MBUS_DISC, "sceMbusDisconnectDevice"},
    {"libSceRemoteplay.sprx", "SNVZmhY7H0g", "sceRemoteplayDisableInputDevice"},
    {"libSceRemoteplay.sprx", "jsi42lLQocg", "sceRemoteplayEnableInputDevice"},
    {"libSceRemoteplay.sprx", "6Lg4BNleJWc", "sceRemoteplayDisconnect"},
    {"libSceRemoteplay.sprx", "d-BBSEq1nfc", "sceRemoteplayNotifyMbusDeviceRegistComplete"},
    {"libSceRemoteplay.sprx", "pv4ZWTRweyI", "sceRemoteplayRegistCallback"},
    {"libSceRemoteplay.sprx", "pHzEzRZw3AE", "sceRemoteplayGetPrimaryUserId"},
    {"libSceRemoteplay.sprx", "ufesWMVX6iU", "sceRemoteplayGetMbusDeviceInfo"},
    {"libScePad.sprx", "76EQfHq6VVM", "scePadSetIsCoPilot"},
    {"libScePad.sprx", "rZiqk1bQwr4", "scePadIsCoPilot"},
    {"libScePad.sprx", "Oi7FzRWFr0Y", "scePadSwitchConnection"},
    {"libSceHidControl.sprx", "8GZle24IAgw", "sceHidControlSetRemoteMergeProcess"},
    {"libSceHidControl.sprx", "Z82YcJH0-Z0", "sceHidControlSetCollaboInputSettingOverrideProcess"},
    {"libSceHidControl.sprx", "V3x+8S9k1vc", "sceHidControlDisconnectDevice"},
};

static const char *STATUS_TARGETS[] = {"SceShellCore", "SceShellUI", "SceRemotePlay", NULL};

int rpl_run_status(int serve_sock) {
    uint32_t fw = kernel_get_fw_version();

    (void)serve_sock;
    rpl_log("=== rplc status (fw 0x%08x) ===", fw);
    for(size_t t = 0; STATUS_TARGETS[t]; t++) {
        const char *comm = STATUS_TARGETS[t];
        pid_t pid = rpl_find_pid(comm);
        const char *cur_lib = NULL;
        uint32_t handle = 0;
        char path[512];

        if(pid < 0) {
            rpl_log("%s: not running", comm);
            continue;
        }
        rpl_log("--- %s pid=%d ---", comm, pid);
        if(!rpl_module_path(pid, 0, path, sizeof(path))) {
            rpl_log("%s: main path %s base=0x%lx", comm, path,
                    (long)kernel_dynlib_mapbase_addr(pid, 0));
        } else {
            rpl_log("%s: main base=0x%lx (path unresolved)", comm,
                    (long)kernel_dynlib_mapbase_addr(pid, 0));
        }

        for(size_t i = 0; i < sizeof(PROBES) / sizeof(PROBES[0]); i++) {
            const probe_t *p = &PROBES[i];
            intptr_t addr;

            if(p->lib != cur_lib && (!cur_lib || strcmp(p->lib, cur_lib))) {
                cur_lib = p->lib;
                if(rpl_module_handle(pid, p->lib, &handle) || !handle) {
                    rpl_log("%s: %s not loaded", comm, p->lib);
                    handle = 0;
                    continue;
                }
                rpl_log("%s: %s handle=0x%x base=0x%lx", comm, p->lib, handle,
                        (long)kernel_dynlib_mapbase_addr(pid, handle));
            }
            if(!handle) continue;
            addr = rpl_resolve_nid(pid, handle, p->nid);
            if(addr) {
                rpl_log("%s: %-48s %s -> 0x%lx", comm, p->name, p->nid, (long)addr);
            } else {
                rpl_log("%s: %-48s %s -> UNRESOLVED", comm, p->name, p->nid);
            }
        }
    }
    rpl_log("=== status done ===");
    return 0;
}
