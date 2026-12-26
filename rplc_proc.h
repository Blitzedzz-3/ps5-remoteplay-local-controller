#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RPL_PAGE_SIZE 4096

// exists in the sdk crt1.o but v0.50's header forgot to declare it
int kernel_dynlib_path(pid_t pid, uint32_t handle, char *path, unsigned long size);

// same deal. the sdk copies the whole struct out, so this has to be the full
// layout, not just the fields we read.
typedef struct rpl_dynlib_obj {
    unsigned long next;
    unsigned long path;
    unsigned long unknown0[2];
    unsigned int refcount;
    unsigned long handle;
    unsigned long mapbase;
    unsigned long mapsize;
    unsigned long textsize;
    unsigned long database;
    unsigned long datasize;
    unsigned long unknown1;
    unsigned long unknown1size;
    unsigned long entry;
    unsigned long unknown2;
    unsigned long vaddrbase;
    unsigned int tlsindex;
    unsigned long tlsinit;
    unsigned long tlsinitsize;
    unsigned long tlssize;
    unsigned long tlsoffset;
    unsigned long tlsalign;
    unsigned long pltgot;
    unsigned long unknown3[6];
    unsigned long init;
    unsigned long fini;
    unsigned long eh_frame_hdr;
    unsigned long eh_frame_hdr_size;
    unsigned long eh_frame;
    unsigned long eh_frame_size;
    int status;
    int flags;
    unsigned long unknown4[5];
    unsigned long dynsec;
    unsigned long unknown5[6];
    // sdk writes its own full struct here; pad so a slightly newer/larger one
    // can't run past our stack buffer
    unsigned long rpl_reserved[64];
} rpl_dynlib_obj_t;
int kernel_dynlib_obj(pid_t pid, uint32_t handle, rpl_dynlib_obj_t *obj);

pid_t rpl_find_pid(const char *comm);
int   rpl_elevate(void);

int   rpl_mem_read(pid_t pid, intptr_t addr, void *buf, size_t len);
int   rpl_mem_write(pid_t pid, intptr_t addr, const void *buf, size_t len);

int   rpl_module_handle(pid_t pid, const char *basename, uint32_t *handle);
intptr_t rpl_resolve_nid(pid_t pid, uint32_t handle, const char *nid);
int   rpl_module_path(pid_t pid, uint32_t handle, char *path, size_t size);
int   rpl_module_bounds(pid_t pid, uint32_t handle, intptr_t *base, size_t *size);

// decrypts a sony self (eboot/sprx) into a plain elf, or copies raw files
int   rpl_export_file(const char *src, const char *dst);
