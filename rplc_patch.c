#include <errno.h>
#include <signal.h>
#include <fcntl.h>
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

// stub: xor eax, eax ; ret -> "success, nothing disconnected"
static const uint8_t DISC_STUB[3] = {0x31, 0xc0, 0xc3};

// these are the processes that could be doing the same-user eviction.
// if the login manager turns out to live somewhere else, status will tell us.
static const char *TARGETS[] = {"SceShellCore", "SceRemotePlay", "SceShellUI", NULL};

static void hexdump(const char *prefix, const uint8_t *p, size_t n, char *out, size_t outsz) {
    size_t j = 0;

    for(size_t i = 0; i < n && j + 3 < outsz; i++) {
        j += (size_t)snprintf(out + j, outsz - j, "%02x", p[i]);
    }
    out[j] = 0;
    (void)prefix;
}

//-----------------------------------------------------------------------------
// Purpose: no-op sceMbusDisconnectDevice in one process.
//
// the login manager calls this to kick the existing pad off a user when a
// local controller grabs that same user. remote play's pad gets kicked ->
// session says "Server shutting down". if disconnect just lies and returns 0
// then both pads stay bound and maybe the stream survives.
//-----------------------------------------------------------------------------
static int patch_disconnect_one(pid_t pid, const char *comm, int *patched, int *failed) {
    uint32_t handle = 0;
    intptr_t addr, base = 0;
    size_t mapsize = 0;
    uint8_t cur[16];
    char hex[64];
    char line[128];
    int db;
    ssize_t n;

    if(rpl_module_handle(pid, "libSceMbus.sprx", &handle) || !handle) {
        rpl_log("%s: libSceMbus.sprx not loaded (pid %d)", comm, pid);
        return 0;
    }
    addr = rpl_resolve_nid(pid, handle, NID_MBUS_DISC);
    if(!addr) {
        rpl_log("%s: could not resolve sceMbusDisconnectDevice (handle 0x%x)", comm, handle);
        (*failed)++;
        return -1;
    }
    // make sure the resolved address is actually inside libSceMbus before we
    // write anything. a bogus nid lookup or a weird trampoline shouldn't turn
    // into a random code patch.
    if(rpl_module_bounds(pid, handle, &base, &mapsize)) {
        rpl_log("%s: could not get libSceMbus bounds", comm);
        (*failed)++;
        return -1;
    }
    if(addr < base || (uint64_t)(addr - base) + sizeof(DISC_STUB) > mapsize) {
        rpl_log("%s: resolved 0x%lx is outside libSceMbus [0x%lx, 0x%lx)",
                comm, (long)addr, (long)base, (long)(base + (intptr_t)mapsize));
        (*failed)++;
        return -1;
    }
    if(rpl_mem_read(pid, addr, cur, sizeof(cur))) {
        rpl_log("%s: could not read sceMbusDisconnectDevice at 0x%lx", comm, (long)addr);
        (*failed)++;
        return -1;
    }
    hexdump("", cur, 12, hex, sizeof(hex));

    if(!memcmp(cur, DISC_STUB, sizeof(DISC_STUB))) {
        rpl_log("%s: sceMbusDisconnectDevice at 0x%lx is already stubbed", comm, (long)addr);
        return 0;
    }
    rpl_log("%s: patching sceMbusDisconnectDevice at 0x%lx (was %s)", comm, (long)addr, hex);

    // remember the original 3 bytes so restore can put them back this boot.
    // if we can't record them, don't patch at all.
    db = open(RPL_PATCH_DB, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if(db < 0) {
        rpl_log("%s: open %s failed: %s (not patching)", comm, RPL_PATCH_DB, strerror(errno));
        (*failed)++;
        return -1;
    }
    n = snprintf(line, sizeof(line), "%d %lx %02x%02x%02x\n",
                 (int)pid, (unsigned long)addr, cur[0], cur[1], cur[2]);
    if(n <= 0 || write(db, line, (size_t)n) != n) {
        rpl_log("%s: failed to record original bytes (not patching)", comm);
        close(db);
        (*failed)++;
        return -1;
    }
    close(db);

    if(rpl_mem_write(pid, addr, DISC_STUB, sizeof(DISC_STUB))) {
        rpl_log("%s: write failed", comm);
        (*failed)++;
        return -1;
    }
    rpl_log("%s: stubbed sceMbusDisconnectDevice -> %02x %02x %02x",
            comm, DISC_STUB[0], DISC_STUB[1], DISC_STUB[2]);
    (*patched)++;
    return 0;
}

int rpl_run_patch_disconnect(int serve_sock) {
    uint32_t fw = kernel_get_fw_version();
    int patched = 0, failed = 0;

    rpl_log("=== rplc nodisconnect (fw 0x%08x) ===", fw);
    for(size_t i = 0; TARGETS[i]; i++) {
        pid_t pid = rpl_find_pid(TARGETS[i]);
        if(pid < 0) {
            rpl_log("%s: not running", TARGETS[i]);
            continue;
        }
        patch_disconnect_one(pid, TARGETS[i], &patched, &failed);
    }
    rpl_log("=== nodisconnect done: %d patched, %d failed ===", patched, failed);
    rpl_serve_file(serve_sock, RPL_PATCH_DB, "patches.txt");
    return failed ? -1 : 0;
}

//-----------------------------------------------------------------------------
// Purpose: undo the no-op patch within the same boot (or after a payload rerun).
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
        unsigned int b[3];
        uint8_t orig[3], cur[sizeof(orig)];

        if(sscanf(line, "%d %lx %2x%2x%2x", &pid, &addr, &b[0], &b[1], &b[2]) != 5) continue;
        orig[0] = (uint8_t)b[0];
        orig[1] = (uint8_t)b[1];
        orig[2] = (uint8_t)b[2];
        if(pid <= 1 || kill((pid_t)pid, 0)) {
            rpl_log("pid %d is gone, skipping 0x%lx", pid, addr);
            skipped++;
            continue;
        }
        // the db survives reboots but our patch does not, and pids/addresses
        // get reused. only touch the address if our stub is still there.
        if(rpl_mem_read((pid_t)pid, (intptr_t)addr, cur, sizeof(cur)) ||
           memcmp(cur, DISC_STUB, sizeof(DISC_STUB))) {
            rpl_log("pid %d: 0x%lx no longer holds our stub, skipping (stale db)",
                    pid, addr);
            skipped++;
            continue;
        }
        if(rpl_mem_write((pid_t)pid, (intptr_t)addr, orig, sizeof(orig))) {
            rpl_log("pid %d: restore at 0x%lx failed", pid, addr);
            failed++;
        } else {
            rpl_log("pid %d: restored 0x%lx -> %02x %02x %02x", pid, addr,
                    orig[0], orig[1], orig[2]);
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
    // mbus - controller ownership / eviction
    {"libSceMbus.sprx", NID_MBUS_INIT, "sceMbusInit"},
    {"libSceMbus.sprx", NID_MBUS_BIND, "sceMbusBindDeviceWithUserId"},
    {"libSceMbus.sprx", NID_MBUS_INFO, "sceMbusGetDeviceInfo_"},
    {"libSceMbus.sprx", NID_MBUS_DISC, "sceMbusDisconnectDevice"},
    // remote play service
    {"libSceRemoteplay.sprx", "SNVZmhY7H0g", "sceRemoteplayDisableInputDevice"},
    {"libSceRemoteplay.sprx", "jsi42lLQocg", "sceRemoteplayEnableInputDevice"},
    {"libSceRemoteplay.sprx", "6Lg4BNleJWc", "sceRemoteplayDisconnect"},
    {"libSceRemoteplay.sprx", "d-BBSEq1nfc", "sceRemoteplayNotifyMbusDeviceRegistComplete"},
    {"libSceRemoteplay.sprx", "pv4ZWTRweyI", "sceRemoteplayRegistCallback"},
    {"libSceRemoteplay.sprx", "pHzEzRZw3AE", "sceRemoteplayGetPrimaryUserId"},
    {"libSceRemoteplay.sprx", "ufesWMVX6iU", "sceRemoteplayGetMbusDeviceInfo"},
    // pad / hid - input priority + co-pilot / merge ideas
    {"libScePad.sprx", "76EQfHq6VVM", "scePadSetIsCoPilot"},
    {"libScePad.sprx", "rZiqk1bQwr4", "scePadIsCoPilot"},
    {"libScePad.sprx", "Oi7FzRWFr0Y", "scePadSwitchConnection"},
    {"libSceHidControl.sprx", "8GZle24IAgw", "sceHidControlSetRemoteMergeProcess"},
    {"libSceHidControl.sprx", "Z82YcJH0-Z0", "sceHidControlSetCollaboInputSettingOverrideProcess"},
    {"libSceHidControl.sprx", "V3x+8S9k1vc", "sceHidControlDisconnectDevice"},
};

int rpl_run_status(int serve_sock) {
    uint32_t fw = kernel_get_fw_version();

    (void)serve_sock;
    rpl_log("=== rplc status (fw 0x%08x) ===", fw);
    for(size_t t = 0; TARGETS[t]; t++) {
        const char *comm = TARGETS[t];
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
