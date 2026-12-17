// SPDX-License-Identifier: MIT
#include <unistd.h>
#include <stdint.h>

#include "env.h"

#ifndef MAP_FAILED
#define MAP_FAILED ((void *) -1)
#endif

#define EXPORT __attribute__((visibility("default")))
#ifdef BUILD_DYNAMIC
#define EXPORTDYN __attribute__((visibility("default")))
#else
#define EXPORTDYN
#endif

#ifndef MAP_32BIT
#define MAP_32BIT   0x40
#endif

typedef void x64emu_t;
int custommem_mapallmem_active(void);
extern int box64_is32bits;
void setProtection(uintptr_t addr, size_t size, uint32_t prot);
void freeProtection(uintptr_t addr, size_t size);
void* InternalMmap(void* addr, unsigned long length, int prot, int flags, int fd, ssize_t offset);
int InternalMunmap(void* addr, unsigned long length);
void* box_mmap(void *addr, unsigned long length, int prot, int flags, int fd, ssize_t offset);

void* my_mmap64(x64emu_t* emu, void *addr, unsigned long length, int prot, int flags, int fd, ssize_t offset);

extern int running32bits;
extern box64env_t box64env;

// Fase 9.3 (Android/Bionic): these plain mmap/munmap definitions exist so
// Box64's own host code gets the custommem semantics. With default
// visibility they also interpose on libc.so's PLT references: Bionic's
// jemalloc calls mmap() for extent allocation and lands in the guest
// mmap64 below, whose setProtection path allocates again (Rust BTreeMap)
// and deadlocks on jemalloc's arenas lock. Hidden visibility keeps
// intra-component binding for Box64 itself while libc.so keeps using
// Bionic's real mmap (protected visibility is NOT enough here: it only
// stops interposition of the defining component's own references, other
// components still bind to the executable's symbol). Guest code goes
// through my_mmap64 (wrappedlibc), which stays default-visibility.
#ifdef __ANDROID__
#define EXPORT_MMAP __attribute__((visibility("hidden")))
#else
#define EXPORT_MMAP EXPORT
#endif

EXPORT_MMAP void* mmap64(void *addr, unsigned long length, int prot, int flags, int fd, ssize_t offset)
{
    void* ret;
    if(!addr && ((running32bits && BOX64ENV(mmap32)) || (flags&MAP_32BIT) || box64_is32bits))
        ret = box_mmap(addr, length, prot, flags | MAP_32BIT, fd, offset);
    else
        ret = InternalMmap(addr, length, prot, flags, fd, offset);
    if(ret!=MAP_FAILED && custommem_mapallmem_active())
        setProtection((uintptr_t)ret, length, prot);
    return ret;
}
EXPORT_MMAP void* mmap(void *addr, unsigned long length, int prot, int flags, int fd, ssize_t offset) __attribute__((alias("mmap64")));

EXPORT_MMAP int munmap(void* addr, unsigned long length)
{
    int ret = InternalMunmap(addr, length);
    if(!ret && custommem_mapallmem_active()) {
        freeProtection((uintptr_t)addr, length);
    }
    return ret;
}
