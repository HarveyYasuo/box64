// SPDX-License-Identifier: MIT
#ifndef __BOX64EMU_RUST_H_
#define __BOX64EMU_RUST_H_
#include <stdint.h>

// Fase 6.1 (Rust): espejo manual del prefijo de x64emu_t hasta `res`.
// Declarado en C (no generado por cbindgen) porque el tamaño de
// fpu_ld[8] depende de HAVE_LD80BITS: en x86_64 con LD80BITS son
// 8*24=192 B; en el resto (p. ej. ARM64) 8*18=144 B empaquetados.
// Los _Static_assert de x64emu.c verifican cada offset contra x64emu_t.
typedef struct Box64X64Emu {
    uint64_t regs[16];
    uint64_t eflags;
    uint64_t ip;
    uint8_t ymm256[512];
    uint8_t x87[64];
    uint8_t mmx[64];
    uint16_t sw;
    uint32_t top;
    int32_t fpu_stack;
    uint16_t cw;
    uint16_t dummy_cw;
    uint32_t mxcsr;
#if defined(__x86_64__)
    uint8_t fpu_ld[192];
#else
    uint8_t fpu_ld[144];
#endif
    uint64_t fpu_ll[16];
    uint64_t fpu_tags;
    uint64_t old_ip;
    int32_t dummy1;
    int32_t df;
    uint64_t op1;
    uint64_t op2;
    uint64_t res;
    // Fase 6.2: extendido hasta `error` (para ERR_DIVBY0 de las divisiones)
    uint32_t* x64emu_parity_tab;
    uint16_t segs[6];
    uint16_t dummy_seg[2];
    uint64_t segs_offs[6];
    void* context;
    uint64_t zero;
    void* sbiidx[16];
    int32_t quit;
    int32_t error;
} Box64X64Emu;

#endif // __BOX64EMU_RUST_H_
