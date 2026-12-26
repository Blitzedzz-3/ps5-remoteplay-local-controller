#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "rplc_log.h"
#include "rplc_proc.h"
#include "rplc_dump.h"

#define MAX_SEG_READ 0x4000000ULL
#define READ_CHUNK   0x100000UL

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

    // .sprx in the tag is just noise in the dump filenames
    j = strlen(out);
    if(j > 5 && !strcmp(out + j - 5, ".sprx")) out[j - 5] = 0;
}


static int read_to_fd(pid_t pid, intptr_t addr, uint64_t size,
                      int out, uint64_t file_off, const char *what) {
    uint8_t *buf = malloc(READ_CHUNK);
    uint64_t done = 0;

    if(!buf) return -1;
    while(done < size) {
        size_t want = (size_t)((size - done < READ_CHUNK) ? (size - done) : READ_CHUNK);

        if(rpl_mem_read(pid, addr + (intptr_t)done, buf, want)) {
            rpl_log("%s: read failed at +0x%llx (0x%llx/0x%llx)",
                    what, (unsigned long long)done,
                    (unsigned long long)done, (unsigned long long)size);
            break;
        }
        if(lseek(out, (off_t)(file_off + done), SEEK_SET) < 0 ||
           write(out, buf, want) != (ssize_t)want) {
            rpl_log("%s: write failed at +0x%llx", what, (unsigned long long)done);
            free(buf);
            return -1;
        }
        done += want;
    }
    free(buf);
    return done ? 0 : -1;
}

//-----------------------------------------------------------------------------
// Purpose: fallback dump of a mapped module when the on-disk file won't export.
//
// reads the ELF header straight out of target memory, walks the PT_LOADs and
// rebuilds a normal ELF with the live (relocated) bytes written at the file
// offsets from the phdrs. so objdump/ghidra can just open it.
//-----------------------------------------------------------------------------
static void manifest_append(const char *tag, intptr_t base, uint64_t size, const char *file) {
    FILE *m = fopen(RPL_DUMP_DIR "/manifest.txt", "a");

    if(!m) return;
    fprintf(m, "%s 0x%lx 0x%llx %s\n", tag, (long)base,
            (unsigned long long)size, file);
    fclose(m);
}

//-----------------------------------------------------------------------------
// Purpose: raw dump of a whole mapped module.
//
// ps5 userland images don't keep their ELF header in the mapping (base points
// straight at .text, with 0xcc padding), so there's no phdr table to walk.
// the dynlib object gives us mapbase/mapsize, dump that whole range and note
// the base in the manifest. disassemble it with "raw binary, base 0x...".
//-----------------------------------------------------------------------------
#define RAW_CHUNK 0x100000UL
#define RAW_LOG_STEP (16ULL * 1024 * 1024)

int rpl_dump_raw_range(pid_t pid, intptr_t base, uint64_t size,
                       const char *tag, int sock) {
    char name[256];
    char path[512];
    uint8_t *buf;
    uint64_t done = 0, bad = 0, next_log = 0;
    int out;

    buf = malloc(RAW_CHUNK);
    if(!buf) return -1;
    snprintf(name, sizeof(name), "%s_mem.bin", tag);
    snprintf(path, sizeof(path), "%s/%s", RPL_DUMP_DIR, name);
    out = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if(out < 0) {
        rpl_log("%s: open %s failed: %s", tag, path, strerror(errno));
        free(buf);
        return -1;
    }

    while(done < size) {
        size_t want = (size - done < RAW_CHUNK) ? (size_t)(size - done) : RAW_CHUNK;

        if(rpl_mem_read(pid, base + (intptr_t)done, buf, want)) {
            if(!bad) {
                rpl_log("%s: read failed at +0x%llx, zero-filling gaps", tag,
                        (unsigned long long)done);
            }
            bad += want;
            memset(buf, 0, want);
        }
        if(write(out, buf, want) != (ssize_t)want) {
            rpl_log("%s: write failed at +0x%llx", tag, (unsigned long long)done);
            close(out);
            free(buf);
            return -1;
        }
        done += want;
        if(done >= next_log) {
            rpl_log("%s: %llu/0x%llx bytes...", tag,
                    (unsigned long long)done, (unsigned long long)size);
            next_log = done + RAW_LOG_STEP;
        }
    }
    close(out);
    free(buf);
    rpl_log("%s: wrote %s base=0x%lx size=0x%llx zeroed=0x%llx", tag, path,
            (long)base, (unsigned long long)size, (unsigned long long)bad);
    manifest_append(tag, base, size, name);
    rpl_serve_file(sock, path, name);
    return 0;
}

static int dump_mapped(pid_t pid, uint32_t handle, const char *tag, int sock) {
    Elf64_Ehdr eh;
    Elf64_Phdr *ph = NULL;
    intptr_t base;
    char path[512];
    char name[256];
    int out = -1, ok = 0;
    uint64_t min_vaddr = ~0ULL, max_end = sizeof(eh), segs = 0;

    base = kernel_dynlib_mapbase_addr(pid, handle);
    if(!base) {
        rpl_log("%s: no mapbase for handle 0x%x", tag, handle);
        return -1;
    }
    if(rpl_mem_read(pid, base, &eh, sizeof(eh)) ||
       memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
       eh.e_ident[EI_CLASS] != ELFCLASS64 ||
       eh.e_phnum == 0 || eh.e_phnum > 64 ||
       eh.e_phentsize < sizeof(Elf64_Phdr) ||
       eh.e_phoff > 0x10000000ULL) {
        intptr_t mbase = 0;
        size_t msize = 0;

        if(!rpl_module_bounds(pid, handle, &mbase, &msize)) {
            rpl_log("%s: no ELF header at 0x%lx; raw dumping mapped range from 0x%lx (0x%zx bytes)",
                    tag, (long)base, (long)mbase, msize);
            return rpl_dump_raw_range(pid, mbase, (uint64_t)msize, tag, sock);
        }
        rpl_log("%s: no ELF header at 0x%lx and no dynlib bounds", tag, (long)base);
        return -1;
    }

    ph = calloc(eh.e_phnum, sizeof(Elf64_Phdr));
    if(!ph) return -1;
    if(rpl_mem_read(pid, base + (intptr_t)eh.e_phoff, ph,
                    (size_t)eh.e_phnum * sizeof(Elf64_Phdr))) {
        rpl_log("%s: could not read program headers", tag);
        free(ph);
        return -1;
    }

    for(int i = 0; i < eh.e_phnum; i++) {
        if(ph[i].p_type != PT_LOAD) continue;
        if(ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
        if(ph[i].p_offset + ph[i].p_filesz > max_end) {
            max_end = ph[i].p_offset + ph[i].p_filesz;
        }
    }
    if(min_vaddr == ~0ULL) {
        rpl_log("%s: no PT_LOAD segments", tag);
        free(ph);
        return -1;
    }

    snprintf(name, sizeof(name), "%s_mem.elf", tag);
    snprintf(path, sizeof(path), "%s/%s", RPL_DUMP_DIR, name);
    out = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if(out < 0) {
        rpl_log("%s: open %s failed: %s", tag, path, strerror(errno));
        free(ph);
        return -1;
    }
    if(write(out, &eh, sizeof(eh)) != (ssize_t)sizeof(eh) ||
       pwrite(out, ph, (size_t)eh.e_phnum * sizeof(Elf64_Phdr),
              (off_t)eh.e_phoff) != (ssize_t)((size_t)eh.e_phnum * sizeof(Elf64_Phdr))) {
        rpl_log("%s: failed writing ELF headers", tag);
        goto out;
    }

    for(int i = 0; i < eh.e_phnum; i++) {
        uint64_t size;
        intptr_t addr;
        char what[128];

        if(ph[i].p_type != PT_LOAD || ph[i].p_filesz == 0) continue;
        size = ph[i].p_filesz;
        if(size > MAX_SEG_READ) {
            rpl_log("%s: seg %d is 0x%llx bytes, capping at 0x%llx", tag, i,
                    (unsigned long long)size, (unsigned long long)MAX_SEG_READ);
            size = MAX_SEG_READ;
        }
        // mapbase is the lowest mapped bit of the image, so everything is
        // relative to the lowest PT_LOAD vaddr. handles PIE and non-PIE eboots.
        addr = base + (intptr_t)(ph[i].p_vaddr - min_vaddr);
        snprintf(what, sizeof(what), "%s seg%d", tag, i);
        rpl_log("%s: dumping vaddr 0x%llx -> 0x%lx size 0x%llx", tag,
                (unsigned long long)ph[i].p_vaddr, (long)addr,
                (unsigned long long)size);
        if(read_to_fd(pid, addr, size, out, ph[i].p_offset, what)) continue;
        segs++;
    }

    if(segs) {
        if(ftruncate(out, (off_t)max_end)) {
            rpl_log("%s: ftruncate failed: %s", tag, strerror(errno));
        }
        close(out);
        out = -1;
        rpl_log("%s: wrote %s (%llu segments, 0x%llx bytes max)", tag, path,
                (unsigned long long)segs, (unsigned long long)max_end);
        rpl_serve_file(sock, path, name);
        ok = 0;
    } else {
        rpl_log("%s: no segments were readable", tag);
        ok = -1;
    }
out:
    if(out >= 0) close(out);
    free(ph);
    return ok;
}

static int dump_module(pid_t pid, uint32_t handle, const char *tag, int sock) {
    char src[512];
    char dst[512];
    char name[256];
    intptr_t base;

    base = kernel_dynlib_mapbase_addr(pid, handle);
    rpl_log("%s: handle=0x%x base=0x%lx", tag, handle, (long)base);

    src[0] = 0;
    if(!rpl_module_path(pid, handle, src, sizeof(src))) {
        rpl_log("%s: path=%s", tag, src);
    } else {
        rpl_log("%s: could not read module path for handle 0x%x", tag, handle);
    }

    // prefer the file on disk, it's clean apple pie. memory is the fallback.
    if(src[0] == '/') {
        snprintf(name, sizeof(name), "%s.elf", tag);
        snprintf(dst, sizeof(dst), "%s/%s", RPL_DUMP_DIR, name);
        if(!rpl_export_file(src, dst)) {
            rpl_log("%s: exported %s", tag, dst);
            rpl_serve_file(sock, dst, name);
            return 0;
        }
        rpl_log("%s: export of %s failed: %s (will dump memory)", tag, src, strerror(errno));
    }

    (void)base;
    return dump_mapped(pid, handle, tag, sock);
}

typedef struct dump_target {
    const char *comm;
    const char *libs[8];
} dump_target_t;

static const dump_target_t TARGETS[] = {
    {
        "SceShellCore",
        {"libSceMbus.sprx", "libSceUserService.sprx", "libScePad.sprx",
         "libSceHidControl.sprx", "libSceRemoteplay.sprx", NULL},
    },
    {
        "SceRemotePlay",
        {"libSceRemoteplay.sprx", "libScePad.sprx", "libSceMbus.sprx",
         "libSceHidControl.sprx", "libSceUserService.sprx", NULL},
    },
};

int rpl_run_dump(int sock) {
    uint32_t fw = kernel_get_fw_version();
    FILE *m;

    rpl_log("=== rplc dump (fw 0x%08x) ===", fw);
    // fresh manifest for this run
    m = fopen(RPL_DUMP_DIR "/manifest.txt", "w");
    if(m) fclose(m);
    for(size_t t = 0; t < sizeof(TARGETS) / sizeof(TARGETS[0]); t++) {
        const dump_target_t *tgt = &TARGETS[t];
        pid_t pid = rpl_find_pid(tgt->comm);
        char tag[300];

        if(pid < 0) {
            rpl_log("%s: not running, skipping", tgt->comm);
            continue;
        }
        rpl_log("--- %s pid=%d ---", tgt->comm, pid);

        sanitize_tag(tgt->comm, tag, sizeof(tag));
        dump_module(pid, 0, tag, sock);

        for(size_t i = 0; tgt->libs[i]; i++) {
            uint32_t handle = 0;
            if(rpl_module_handle(pid, tgt->libs[i], &handle)) {
                rpl_log("%s: %s not loaded", tgt->comm, tgt->libs[i]);
                continue;
            }
            snprintf(tag, sizeof(tag), "%s__%s", tgt->comm, tgt->libs[i]);
            sanitize_tag(tag, tag, sizeof(tag));
            dump_module(pid, handle, tag, sock);
        }
    }
    rpl_log("=== dump done ===");
    rpl_serve_file(sock, RPL_DUMP_DIR "/manifest.txt", "manifest.txt");
    return 0;
}
