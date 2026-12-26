#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#include "io.h"
#include "self.h"
#include "rplc_log.h"
#include "rplc_proc.h"

pid_t rpl_find_pid(const char *comm) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t size;
    uint8_t *buf;
    pid_t result = -1;

    if(sysctl(mib, 4, NULL, &size, NULL, 0)) return -1;
    if(!(buf = malloc(size))) return -1;
    if(sysctl(mib, 4, buf, &size, NULL, 0)) {
        free(buf);
        return -1;
    }

    for(uint8_t *ptr = buf; ptr < buf + size;) {
        struct kinfo_proc *ki = (struct kinfo_proc *)ptr;

        ptr += ki->ki_structsize;
        if(!strcmp(ki->ki_comm, comm)) {
            result = ki->ki_pid;
            break;
        }
    }

    free(buf);
    return result;
}

//-----------------------------------------------------------------------------
// Purpose: give this payload the creds the sony services expect.
//
// just setting authid isn't enough on its own, the kernel checks uid/caps/attr
// as well. this is the same full ucred setup ps5upload uses. we use the
// debugger authid here, NOT the shellcore one; forging shellcore's authid from
// a different pid got people black screens.
//-----------------------------------------------------------------------------
int rpl_elevate(void) {
    static const uint8_t full_caps[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    };
    // byte 3 bit 0x80 is the ptrace/debug attr bit. rest stays zero.
    static const uint8_t attrs[32] = {0x00, 0x00, 0x00, 0x80};
    pid_t me = getpid();
    intptr_t root_vnode;
    int rc = 0;

    rc |= kernel_set_ucred_uid(me, 0) != 0;
    rc |= kernel_set_ucred_ruid(me, 0) != 0;
    rc |= kernel_set_ucred_svuid(me, 0) != 0;
    rc |= kernel_set_ucred_rgid(me, 0) != 0;
    rc |= kernel_set_ucred_svgid(me, 0) != 0;
    rc |= kernel_set_ucred_caps(me, full_caps) != 0;
    rc |= kernel_set_ucred_attrs(me, attrs) != 0;
    rc |= kernel_set_ucred_authid(me, 0x4800000000000006ULL) != 0;

    root_vnode = kernel_get_root_vnode();
    if(root_vnode) {
        rc |= kernel_set_proc_rootdir(me, root_vnode) != 0;
        rc |= kernel_set_proc_jaildir(me, root_vnode) != 0;
    } else {
        rpl_log("elevate: kernel_get_root_vnode returned 0");
        rc = -1;
    }
    return rc ? -1 : 0;
}

int rpl_mem_read(pid_t pid, intptr_t addr, void *buf, size_t len) {
    if(!mdbg_copyout(pid, addr, buf, len)) return 0;
    if(!kernel_proc_copyout(pid, addr, buf, len)) return 0;
    return -1;
}

//-----------------------------------------------------------------------------
// Purpose: write a few bytes into another process and prove they landed.
//
// mdbg can often write straight through. if the page is still RO the write
// fails, so flip that page RWX for the duration, use the kernel helper, then
// put the original protection back.
//
// NOTE: go one page at a time. sdk v0.50's kernel_proc_copyin clamps the
// physical-copy length to the total len instead of the remaining len, so a
// write that crosses a page boundary can spill a couple bytes into the next
// page. splitting by page keeps every copy inside one page.
//-----------------------------------------------------------------------------
int rpl_mem_write(pid_t pid, intptr_t addr, const void *buf, size_t len) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;

    while(done < len) {
        intptr_t a = addr + (intptr_t)done;
        intptr_t page = a & ~(intptr_t)(RPL_PAGE_SIZE - 1);
        size_t chunk = RPL_PAGE_SIZE - (size_t)(a - page);
        uint8_t check[64];
        int prot, rc, restore_rc;

        if(chunk > len - done) chunk = len - done;
        if(chunk > sizeof(check)) return -1;

        if(!mdbg_copyin(pid, src + done, a, chunk) &&
           !rpl_mem_read(pid, a, check, chunk) &&
           !memcmp(check, src + done, chunk)) {
            done += chunk;
            continue;
        }

        prot = kernel_get_vmem_protection(pid, page, RPL_PAGE_SIZE);
        if(prot < 0) return -1;
        if(kernel_set_vmem_protection(pid, page, RPL_PAGE_SIZE,
                                      prot | PROT_READ | PROT_WRITE | PROT_EXEC)) {
            return -1;
        }
        rc = kernel_proc_copyin(pid, src + done, a, chunk);
        restore_rc = kernel_set_vmem_protection(pid, page, RPL_PAGE_SIZE, prot);
        if(rc) return -1;
        // if the protection didn't come back we leave a page RWX; report it
        // instead of pretending everything is fine
        if(restore_rc) return -1;
        if(rpl_mem_read(pid, a, check, chunk) || memcmp(check, src + done, chunk)) {
            return -1;
        }
        done += chunk;
    }
    return 0;
}

int rpl_module_handle(pid_t pid, const char *basename, uint32_t *handle) {
    *handle = 0;
    return kernel_dynlib_handle(pid, basename, handle);
}

intptr_t rpl_resolve_nid(pid_t pid, uint32_t handle, const char *nid) {
    intptr_t p = kernel_dynlib_resolve(pid, handle, nid);

    // failed lookups come back as 0 or some tiny garbage; calling that crashes us
    if(p <= 0x10000 || (uint64_t)p >= 0x0000800000000000ULL) return 0;
    return p;
}

int rpl_module_path(pid_t pid, uint32_t handle, char *path, size_t size) {
    if(size < 2) return -1;
    path[0] = 0;
    return kernel_dynlib_path(pid, handle, path, (unsigned long)size);
}

// base..base+size for a loaded module, so callers can sanity check addresses
int rpl_module_bounds(pid_t pid, uint32_t handle, intptr_t *base, size_t *size) {
    rpl_dynlib_obj_t obj;

    memset(&obj, 0, sizeof(obj));
    if(kernel_dynlib_obj(pid, handle, &obj)) return -1;
    if(!obj.mapbase || !obj.mapsize || obj.mapsize > 0x20000000UL) return -1;
    *base = (intptr_t)obj.mapbase;
    *size = (size_t)obj.mapsize;
    return 0;
}

//-----------------------------------------------------------------------------
// Purpose: pull a system eboot/sprx off disk, decrypting it if it's a SELF.
//
// reading /system/vsh and friends needs the syscore authid. we swap it in just
// for the read and put the debugger authid back afterwards.
//-----------------------------------------------------------------------------
int rpl_export_file(const char *src, const char *dst) {
    pid_t me = getpid();
    uint64_t saved_auth = kernel_get_ucred_authid(me);
    struct stat st;
    int in = -1, out = -1, self = 0, err = -1;
    int created = 0;
    int saved_errno = 0;

    kernel_set_ucred_authid(me, 0x4800000000000007ULL);

    in = open(src, O_RDONLY, 0);
    if(in < 0) {
        saved_errno = errno;
        goto done;
    }
    if(fstat(in, &st)) {
        saved_errno = errno;
        goto done;
    }
    out = open(dst, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if(out < 0) {
        saved_errno = errno;
        goto done;
    }
    created = 1;

    self = self_is_valid(src);
    if(self > 0) {
        err = self_extract_elf(in, out);
    } else if(!self && st.st_size > 0) {
        err = io_pcopy(in, out, 0, 0, (size_t)st.st_size);
    }
    saved_errno = errno;
    // self_extract_elf can throw EBADMSG after writing the decrypted data (digest
    // mismatch on dev units etc). keep the file, it's still usable.
    if(err && saved_errno == EBADMSG) err = 0;

done:
    if(out >= 0) close(out);
    if(in >= 0) close(in);
    kernel_set_ucred_authid(me, saved_auth);
    if(err) {
        // only bin the output we actually created; a failed open must not eat
        // a previous good dump. and set errno after unlink so it survives.
        if(created) unlink(dst);
        errno = saved_errno;
        return -1;
    }
    return 0;
}
