// SPDX-License-Identifier: MIT
//! Fase 6.1 — espejo `#[repr(C)]` (prefijo) de `x64emu_t` + `UpdateFlags`.
//!
//! `x64emu_t` completo es enorme y contiene tipos dependientes de
//! plataforma (`siginfo_t`, scratch de 128 bits…): aquí replicamos el
//! *prefijo* hasta `res`, que cubre registros, flags, IP, XMM/YMM, x87 y
//! el estado de flags diferidas que este módulo usa. Hay
//! `_Static_assert` en C (`x64emu.c`) que verifican `sizeof` y `offsetof`
//! de cada campo: si el layout diverge en alguna configuración, la
//! compilación falla en vez de corromper memoria.
//!
//! Nota de configuración: el tamaño de `fpu_ld_t` depende de
//! `HAVE_LD80BITS` (24 B con LD80BITS —build x86_64 según COMPILE.md—,
//! 18 B empaquetado en el resto, p. ej. ARM64 nativo con LD80BITS=OFF).
//! Se selecciona por `target_arch`; los asserts de C protegen el resto.

use core::ffi::c_int;

// ---------------------------------------------------------------------------
// deferred_flags_t (orden idéntico a regs.h)
// ---------------------------------------------------------------------------

pub(crate) const D_NONE: i32 = 0;
pub(crate) const D_ADD8: i32 = 1;
pub(crate) const D_ADD8B: i32 = 2;
pub(crate) const D_ADD16: i32 = 3;
pub(crate) const D_ADD16B: i32 = 4;
pub(crate) const D_ADD32: i32 = 5;
pub(crate) const D_ADD32B: i32 = 6;
pub(crate) const D_ADD64: i32 = 7;
pub(crate) const D_AND8: i32 = 8;
pub(crate) const D_AND16: i32 = 9;
pub(crate) const D_AND32: i32 = 10;
pub(crate) const D_AND64: i32 = 11;
pub(crate) const D_DEC8: i32 = 12;
pub(crate) const D_DEC16: i32 = 13;
pub(crate) const D_DEC32: i32 = 14;
pub(crate) const D_DEC64: i32 = 15;
pub(crate) const D_INC8: i32 = 16;
pub(crate) const D_INC16: i32 = 17;
pub(crate) const D_INC32: i32 = 18;
pub(crate) const D_INC64: i32 = 19;
pub(crate) const D_IMUL8: i32 = 20;
pub(crate) const D_IMUL16: i32 = 21;
pub(crate) const D_IMUL32: i32 = 22;
pub(crate) const D_IMUL64: i32 = 23;
pub(crate) const D_OR8: i32 = 24;
pub(crate) const D_OR16: i32 = 25;
pub(crate) const D_OR32: i32 = 26;
pub(crate) const D_OR64: i32 = 27;
pub(crate) const D_MUL8: i32 = 28;
pub(crate) const D_MUL16: i32 = 29;
pub(crate) const D_MUL32: i32 = 30;
pub(crate) const D_MUL64: i32 = 31;
pub(crate) const D_NEG8: i32 = 32;
pub(crate) const D_NEG16: i32 = 33;
pub(crate) const D_NEG32: i32 = 34;
pub(crate) const D_NEG64: i32 = 35;
pub(crate) const D_SHL8: i32 = 36;
pub(crate) const D_SHL16: i32 = 37;
pub(crate) const D_SHL32: i32 = 38;
pub(crate) const D_SHL64: i32 = 39;
pub(crate) const D_SHR8: i32 = 40;
pub(crate) const D_SHR16: i32 = 41;
pub(crate) const D_SHR32: i32 = 42;
pub(crate) const D_SHR64: i32 = 43;
pub(crate) const D_SAR8: i32 = 44;
pub(crate) const D_SAR16: i32 = 45;
pub(crate) const D_SAR32: i32 = 46;
pub(crate) const D_SAR64: i32 = 47;
pub(crate) const D_SUB8: i32 = 48;
pub(crate) const D_SUB16: i32 = 49;
pub(crate) const D_SUB32: i32 = 50;
pub(crate) const D_SUB64: i32 = 51;
pub(crate) const D_XOR8: i32 = 52;
pub(crate) const D_XOR16: i32 = 53;
pub(crate) const D_XOR32: i32 = 54;
pub(crate) const D_XOR64: i32 = 55;
pub(crate) const D_CMP8: i32 = 56;
pub(crate) const D_CMP16: i32 = 57;
pub(crate) const D_CMP32: i32 = 58;
pub(crate) const D_CMP64: i32 = 59;
pub(crate) const D_TST8: i32 = 60;
pub(crate) const D_TST16: i32 = 61;
pub(crate) const D_TST32: i32 = 62;
pub(crate) const D_TST64: i32 = 63;
pub(crate) const D_ADC8: i32 = 64;
pub(crate) const D_ADC8B: i32 = 65;
pub(crate) const D_ADC16: i32 = 66;
pub(crate) const D_ADC16B: i32 = 67;
pub(crate) const D_ADC32: i32 = 68;
pub(crate) const D_ADC32B: i32 = 69;
pub(crate) const D_ADC64: i32 = 70;
pub(crate) const D_SBB8: i32 = 71;
pub(crate) const D_SBB16: i32 = 72;
pub(crate) const D_SBB32: i32 = 73;
pub(crate) const D_SBB64: i32 = 74;
pub(crate) const D_ROL8: i32 = 75;
pub(crate) const D_ROL16: i32 = 76;
pub(crate) const D_ROL32: i32 = 77;
pub(crate) const D_ROL64: i32 = 78;
pub(crate) const D_ROR8: i32 = 79;
pub(crate) const D_ROR16: i32 = 80;
pub(crate) const D_ROR32: i32 = 81;
pub(crate) const D_ROR64: i32 = 82;
pub(crate) const D_SHRD16: i32 = 83;
pub(crate) const D_SHRD32: i32 = 84;
pub(crate) const D_SHRD64: i32 = 85;
pub(crate) const D_SHLD16: i32 = 86;
pub(crate) const D_SHLD32: i32 = 87;
pub(crate) const D_SHLD64: i32 = 88;
#[allow(dead_code)]
pub(crate) const D_UNKNOWN: i32 = 89;

// Bits de eflags (x64flags_t.x64)
pub(crate) const F_CF: u64 = 1 << 0;
pub(crate) const F_PF: u64 = 1 << 2;
pub(crate) const F_AF: u64 = 1 << 4;
pub(crate) const F_ZF: u64 = 1 << 6;
pub(crate) const F_SF: u64 = 1 << 7;
pub(crate) const F_OF: u64 = 1 << 11;

/// Tamaño de una entrada `fpu_ld_t` según la configuración (ver doc arriba).
#[cfg(target_arch = "x86_64")]
pub(crate) const FPU_LD_SIZE: usize = 24;
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const FPU_LD_SIZE: usize = 18;

/// Área `fpu_ld[8]` con tamaño literal por arquitectura (nombres de alias
/// distintos por arch para que cbindgen no emita typedefs en conflicto).
#[cfg(target_arch = "x86_64")]
pub type FpuLdArea192 = [u8; 192];
#[cfg(not(target_arch = "x86_64"))]
pub type FpuLdArea144 = [u8; 144];

/// Prefijo de `x64emu_t` hasta `res` inclusive (verificado por
/// `_Static_assert` en C contra los offsets reales).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Box64X64Emu {
    pub regs: [u64; 16],
    pub eflags: u64,
    pub ip: u64,
    /// Unión avx256[16] (16 × 32 B). Opaca para este módulo.
    pub ymm256: [u8; 512],
    /// x87[8] y mmx[8] (`mmx87_regs_t` = 8 B c/u).
    pub x87: [u8; 64],
    pub mmx: [u8; 64],
    pub sw: u16,
    pub top: u32,
    pub fpu_stack: i32,
    pub cw: u16,
    pub dummy_cw: u16,
    pub mxcsr: u32,
    #[cfg(target_arch = "x86_64")]
    pub fpu_ld: FpuLdArea192,
    #[cfg(not(target_arch = "x86_64"))]
    pub fpu_ld: FpuLdArea144,
    pub fpu_ll: [u64; 16],
    pub fpu_tags: u64,
    pub old_ip: u64,
    pub dummy1: i32,
    pub df: i32,
    pub op1: u64,
    pub op2: u64,
    pub res: u64,
    // --- extendido en Fase 6.2 hasta `error` (para ERR_DIVBY0) ---
    pub x64emu_parity_tab: *mut u32,
    pub segs: [u16; 6],
    pub dummy_seg: [u16; 2],
    pub segs_offs: [u64; 6],
    pub context: *mut core::ffi::c_void,
    pub zero: u64,
    pub sbiidx: [*mut core::ffi::c_void; 16],
    pub quit: i32,
    pub error: i32,
}

/// `ERR_DIVBY0` (x64emu_private.h): se fija en `emu.error`, sin señal inmediata.
pub const ERR_DIVBY0: i32 = 2;

impl Default for Box64X64Emu {
    fn default() -> Self {
        Box64X64Emu {
            regs: [0; 16],
            eflags: 0,
            ip: 0,
            ymm256: [0; 512],
            x87: [0; 64],
            mmx: [0; 64],
            sw: 0,
            top: 0,
            fpu_stack: 0,
            cw: 0,
            dummy_cw: 0,
            mxcsr: 0,
            fpu_ld: [0; FPU_LD_SIZE * 8],
            fpu_ll: [0; 16],
            fpu_tags: 0,
            old_ip: 0,
            dummy1: 0,
            df: 0,
            op1: 0,
            op2: 0,
            res: 0,
            x64emu_parity_tab: std::ptr::null_mut(),
            segs: [0; 6],
            dummy_seg: [0; 2],
            segs_offs: [0; 6],
            context: std::ptr::null_mut(),
            zero: 0,
            sbiidx: [std::ptr::null_mut(); 16],
            quit: 0,
            error: 0,
        }
    }
}

/// Offsets del prefijo exportados a C para los `_Static_assert` de layout
/// (cbindgen los emite como `#define` si el struct sale opaco).
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_EFLAGS_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, eflags);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_IP_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, ip);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_YMM256_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, ymm256);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_X87_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, x87);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_MMX_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, mmx);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_SW_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, sw);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_DF_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, df);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_OP1_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, op1);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_OP2_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, op2);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_RES_OFFSET: usize = core::mem::offset_of!(Box64X64Emu, res);
#[allow(dead_code)]
pub(crate) const BOX64_X64EMU_PREFIX_SIZE: usize = core::mem::size_of::<Box64X64Emu>();

pub(crate) fn set_flag(e: &mut Box64X64Emu, bit: u64, cond: bool) {
    if cond {
        e.eflags |= bit;
    } else {
        e.eflags &= !bit;
    }
}

pub(crate) fn flag(e: &Box64X64Emu, bit: u64) -> bool {
    e.eflags & bit != 0
}

/// PF = paridad par del byte bajo (equivalente a la tabla de C).
pub(crate) fn parity(byte: u8) -> bool {
    (byte as u32).count_ones() % 2 == 0
}

/// `XOR2(x)` de C: bit de paridad (impar) de `x`.
pub(crate) fn xor2(x: u64) -> bool {
    ((x ^ (x >> 1)) & 1) != 0
}

/// `UpdateFlags` completo (x64emu.c). `cputype` es `BOX64ENV(cputype)`
/// leído por el wrapper C. Al terminar pone `df = D_NONE` como `RESET_FLAGS`
/// (salvo el caso `d_none`, que retorna sin tocar nada).
pub fn update_flags(e: &mut Box64X64Emu, cputype: bool) {
    let op1 = e.op1;
    let op2 = e.op2;
    let res = e.res;
    let (o1_8, o2_8, r_8) = (op1 as u8, op2 as u8, res as u8);
    let (o1_16, o2_16, r_16) = (op1 as u16, op2 as u16, res as u16);
    let (o1_32, o2_32, r_32) = (op1 as u32, op2 as u32, res as u32);
    let (o1_64, o2_64, r_64) = (op1, op2, res);

    match e.df {
        D_NONE => return,
        D_ADD8 => {
            set_flag(e, F_CF, res & 0x100 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_8 & o2_8) | ((!r_8) & (o1_8 | o2_8));
            set_flag(e, F_OF, xor2((cc >> 6) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD8B => {
            set_flag(e, F_CF, ((o1_8 as u32 + o2_8 as u32) & 0x100) != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_8 & o2_8) | ((!r_8) & (o1_8 | o2_8));
            set_flag(e, F_OF, xor2((cc >> 6) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD16 => {
            set_flag(e, F_CF, res as u32 & 0x10000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_16 & o2_16) | ((!r_16) & (o1_16 | o2_16));
            set_flag(e, F_OF, xor2((cc >> 14) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD16B => {
            set_flag(e, F_CF, ((o1_16 as u32 + o2_16 as u32) & 0x10000) != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_16 & o2_16) | ((!r_16) & (o1_16 | o2_16));
            set_flag(e, F_OF, xor2((cc >> 14) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD32 => {
            set_flag(e, F_CF, res & 0x1_0000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_32 & o2_32) | ((!r_32) & (o1_32 | o2_32));
            set_flag(e, F_OF, xor2((cc >> 30) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD32B => {
            let lo = (o2_32 & 0xffff) + (o1_32 & 0xffff);
            let hi = (lo >> 16) + (o2_32 >> 16) + (o1_32 >> 16);
            set_flag(e, F_CF, hi & 0x10000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_32 & o2_32) | ((!r_32) & (o1_32 | o2_32));
            set_flag(e, F_OF, xor2((cc >> 30) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADD64 => {
            let lo = (o2_64 & 0xffff_ffff) + (o1_64 & 0xffff_ffff);
            let hi = (lo >> 32) + (o2_64 >> 32) + (o1_64 >> 32);
            set_flag(e, F_CF, hi & 0x1_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_64 & o2_64) | ((!r_64) & (o1_64 | o2_64));
            set_flag(e, F_OF, xor2(cc >> 62));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_AND8 | D_OR8 | D_XOR8 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_CF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_PF, parity(r_8));
        }
        D_AND16 | D_OR16 | D_XOR16 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_CF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_PF, parity(r_8));
        }
        D_AND32 | D_OR32 | D_XOR32 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_CF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_PF, parity(r_8));
        }
        D_AND64 | D_OR64 | D_XOR64 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_CF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_PF, parity(r_8));
        }
        D_DEC8 => {
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_8 & (!o1_8 | 1)) | ((!o1_8) & 1);
            set_flag(e, F_OF, xor2((bc >> 6) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_DEC16 => {
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_16 & (!o1_16 | 1)) | ((!o1_16) & 1);
            set_flag(e, F_OF, xor2((bc >> 14) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_DEC32 => {
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_32 & (!o1_32 | 1)) | ((!o1_32) & 1);
            set_flag(e, F_OF, xor2((bc >> 30) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_DEC64 => {
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_64 & (!o1_64 | 1)) | ((!o1_64) & 1);
            set_flag(e, F_OF, xor2(bc >> 62));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_INC8 => {
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = ((1 & o1_8) | (!r_8)) & (1 | o1_8);
            set_flag(e, F_OF, xor2((cc >> 6) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_INC16 => {
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (1 & o1_16) | ((!r_16) & (1 | o1_16));
            set_flag(e, F_OF, xor2((cc >> 14) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_INC32 => {
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (1 & o1_32) | ((!r_32) & (1 | o1_32));
            set_flag(e, F_OF, xor2((cc >> 30) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_INC64 => {
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (1 & o1_64) | ((!r_64) & (1 | o1_64));
            set_flag(e, F_OF, xor2(cc >> 62));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_IMUL8 => {
            let lo = r_16 & 0xff;
            let hi = (r_16 >> 8) & 0xff;
            if (lo & 0x80) == 0 && hi == 0x00 || (lo & 0x80) != 0 && hi == 0xff {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_8 >> 7) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_IMUL16 => {
            let lo = r_32 as u16;
            let hi = (r_32 >> 16) as u16;
            if (lo & 0x8000) == 0 && hi == 0x00 || (lo & 0x8000) != 0 && hi == 0xffff {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_16 >> 15) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_IMUL32 => {
            if (r_32 & 0x8000_0000) == 0 && o1_32 == 0
                || (r_32 & 0x8000_0000) != 0 && o1_32 == 0xffff_ffff
            {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_32 >> 31) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_IMUL64 => {
            if (r_64 & 0x8000_0000_0000_0000) == 0 && o1_64 == 0
                || (r_64 & 0x8000_0000_0000_0000) != 0 && o1_64 == u64::MAX
            {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_64 >> 63) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_MUL8 => {
            let hi = (r_16 >> 8) & 0xff;
            if hi == 0 {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_8 >> 7) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_MUL16 => {
            let hi = (r_32 >> 16) as u16;
            if hi == 0 {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_16 >> 15) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_MUL32 => {
            if o1_32 == 0 {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_32 >> 31) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_MUL64 => {
            if o1_64 == 0 {
                set_flag(e, F_CF, false);
                set_flag(e, F_OF, false);
            } else {
                set_flag(e, F_CF, true);
                set_flag(e, F_OF, true);
            }
            if !cputype {
                set_flag(e, F_SF, (r_64 >> 63) & 1 != 0);
                set_flag(e, F_ZF, false);
                set_flag(e, F_AF, false);
                set_flag(e, F_PF, parity(r_8));
            }
        }
        D_NEG8 => {
            set_flag(e, F_CF, o1_8 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = r_8 | o1_8;
            set_flag(e, F_OF, xor2((bc >> 6) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_NEG16 => {
            set_flag(e, F_CF, o1_16 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = r_16 | o1_16;
            set_flag(e, F_OF, xor2((bc >> 14) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_NEG32 => {
            set_flag(e, F_CF, o1_32 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = r_32 | o1_32;
            set_flag(e, F_OF, xor2((bc >> 30) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_NEG64 => {
            set_flag(e, F_CF, o1_64 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = r_64 | o1_64;
            set_flag(e, F_OF, xor2(bc >> 62));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_SHL8 => {
            let cnt = (o2_8 & 0x1f) as u32;
            if cnt > 0 {
                let cc = (o1_8 as u32) & (1u32.wrapping_shl(8u32.wrapping_sub(cnt)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_8 == 0);
                set_flag(e, F_SF, r_8 & 0x80 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((r_8 >> 7) as u32 ^ (flag(e, F_CF) as u32)) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, xor2((o1_8 >> 6) as u64));
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHL16 => {
            let cnt = (o2_16 & 0x1f) as u32;
            if cnt > 0 {
                let cc = (o1_16 as u32) & (1u32.wrapping_shl(16u32.wrapping_sub(cnt)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_16 == 0);
                set_flag(e, F_SF, r_16 & 0x8000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((r_16 >> 15) as u32 ^ (flag(e, F_CF) as u32)) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, xor2((o1_16 >> 14) as u64));
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHL32 => {
            let cnt = o2_32 & 0x1f;
            if cnt > 0 {
                let cc = o1_32 & (1u32.wrapping_shl(32u32.wrapping_sub(cnt)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_32 == 0);
                set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((r_32 >> 31) ^ (flag(e, F_CF) as u32)) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, xor2((o1_32 >> 30) as u64));
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHL64 => {
            if o2_64 > 0 {
                let cc = o1_64 & (1u64.wrapping_shl((64u64.wrapping_sub(o2_64)) as u32));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_64 == 0);
                set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((r_64 >> 63) ^ (flag(e, F_CF) as u64)) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, xor2(o1_64 >> 62));
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SAR8 => {
            if o2_8 != 0 {
                let cc = ((o1_8 as i8).wrapping_shr((o2_8 - 1) as u32)) & 1;
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_8 == 0);
                set_flag(e, F_PF, parity(r_8));
                set_flag(e, F_SF, r_8 & 0x80 != 0);
                set_flag(e, F_OF, false);
                set_flag(e, F_AF, cputype);
            }
        }
        D_SAR16 => {
            if o2_16 != 0 {
                let cc = ((o1_16 as i16).wrapping_shr((o2_16 - 1) as u32)) & 1;
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_16 == 0);
                set_flag(e, F_SF, r_16 & 0x8000 != 0);
                set_flag(e, F_PF, parity(r_8));
                set_flag(e, F_OF, false);
                set_flag(e, F_AF, cputype);
            }
        }
        D_SAR32 => {
            if o2_32 != 0 {
                let cc = o1_32 & (1u32.wrapping_shl(o2_32.wrapping_sub(1)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_32 == 0);
                set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                set_flag(e, F_OF, false);
                set_flag(e, F_AF, cputype);
            }
        }
        D_SAR64 => {
            if o2_64 != 0 {
                let cc = o1_64 & (1u64.wrapping_shl(o2_64.wrapping_sub(1) as u32));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_64 == 0);
                set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                set_flag(e, F_OF, false);
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHR8 => {
            let cnt = (o2_8 & 0x1f) as u32;
            if cnt > 0 {
                let cc = (o1_8 as u32) & (1u32.wrapping_shl(cnt - 1));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_8 == 0);
                set_flag(e, F_SF, r_8 & 0x80 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, ((r_8 >> 6) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, ((o1_8 >> 7) & 1) != 0);
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHR16 => {
            let cnt = (o2_16 & 0x1f) as u32;
            if cnt > 0 {
                let cc = (o1_16 as u32) & (1u32.wrapping_shl(cnt - 1));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_16 == 0);
                set_flag(e, F_SF, r_16 & 0x8000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, ((r_16 >> 14) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, ((o1_16 >> 15) & 1) != 0);
                    set_flag(e, F_AF, false);
                }
            }
            if cnt == 1 {
                set_flag(e, F_OF, o1_16 & 0x8000 != 0);
            }
        }
        D_SHR32 => {
            let cnt = o2_32 & 0x1f;
            if cnt > 0 {
                let cc = o1_32 & (1u32.wrapping_shl(cnt.wrapping_sub(1)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_32 == 0);
                set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, ((r_32 >> 30) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, ((o1_32 >> 31) & 1) != 0);
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHR64 => {
            let cnt = o2_64;
            if cnt > 0 {
                let cc = o1_64 & (1u64.wrapping_shl((cnt - 1) as u32));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_64 == 0);
                set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, ((r_64 >> 62) & 1) != 0);
                    set_flag(e, F_AF, true);
                } else {
                    set_flag(e, F_OF, ((o1_64 >> 63) & 1) != 0);
                    set_flag(e, F_AF, false);
                }
            }
        }
        D_SHRD16 => {
            let cnt = o2_16;
            if cnt > 0 {
                let mut cc = if cnt > 16 {
                    (((o2_64 >> 16) as u32) & 0xffff & (1u32.wrapping_shl((cnt - 17) as u32))) as u16 as u32
                } else {
                    (o1_16 as u32) & (1u32.wrapping_shl((cnt - 1) as u32))
                };
                if cnt > 16 && cputype {
                    cc = 0;
                }
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_16 == 0);
                set_flag(e, F_SF, r_16 & 0x8000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, xor2((r_16 >> 14) as u64));
                } else {
                    set_flag(e, F_OF, ((((o2_64 >> 16) as u32 & 0xffff) ^ (o1_16 >> 15) as u32) & 1) != 0);
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHRD32 => {
            let cnt = o2_32;
            if cnt > 0 {
                let cc = o1_32 & (1u32.wrapping_shl(cnt.wrapping_sub(1)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_32 == 0);
                set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, xor2((r_32 >> 30) as u64));
                } else {
                    set_flag(e, F_OF, (((r_32.wrapping_shr(32u32.wrapping_sub(cnt))) ^ (o1_32 >> 31)) & 1) != 0);
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHRD64 => {
            let cnt = o2_64;
            if cnt > 0 {
                let cc = o1_64 & (1u64.wrapping_shl((cnt.wrapping_sub(1)) as u32));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_64 == 0);
                set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, xor2(r_64 >> 62));
                } else {
                    set_flag(e, F_OF, (((r_64.wrapping_shr((64u64.wrapping_sub(cnt)) as u32)) ^ (o1_64 >> 63)) & 1) != 0);
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHLD16 => {
            let cnt = o2_16;
            if cnt > 0 {
                let mut cc = if cnt > 16 {
                    (((o2_64 >> 16) as u32) & 0xffff & (1u32.wrapping_shl((32u32).wrapping_sub(cnt as u32)))) as u16 as u32
                } else {
                    (o1_16 as u32) & (1u32.wrapping_shl(16u32.wrapping_sub(cnt as u32)))
                };
                if cnt > 16 && cputype {
                    cc = 0;
                }
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_16 == 0);
                set_flag(e, F_SF, r_16 & 0x8000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    if cnt > 15 {
                        set_flag(e, F_OF, flag(e, F_CF));
                    } else {
                        set_flag(e, F_OF, ((flag(e, F_CF) as u32 ^ (r_16 >> 15) as u32) & 1) != 0);
                    }
                } else {
                    set_flag(e, F_OF, xor2((o1_16 >> 14) as u64));
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHLD32 => {
            let cnt = o2_32;
            if cnt > 0 {
                let cc = o1_32 & (1u32.wrapping_shl(32u32.wrapping_sub(cnt)));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_32 == 0);
                set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((flag(e, F_CF) as u32) ^ (r_32 >> 31)) & 1) != 0);
                } else {
                    set_flag(e, F_OF, xor2((o1_32 >> 30) as u64));
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SHLD64 => {
            let cnt = o2_64;
            if cnt > 0 {
                let cc = o1_64 & (1u64.wrapping_shl((64u64.wrapping_sub(cnt)) as u32));
                set_flag(e, F_CF, cc != 0);
                set_flag(e, F_ZF, r_64 == 0);
                set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
                set_flag(e, F_PF, parity(r_8));
                if cputype {
                    set_flag(e, F_OF, (((flag(e, F_CF) as u64) ^ (r_64 >> 63)) & 1) != 0);
                } else {
                    set_flag(e, F_OF, xor2(o1_64 >> 62));
                }
                set_flag(e, F_AF, cputype);
            }
        }
        D_SUB8 | D_CMP8 | D_SBB8 => {
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_ZF, if e.df == D_CMP8 || e.df == D_SBB8 { (r_8 & 0xff) == 0 } else { r_8 == 0 });
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_8 & (!o1_8 | o2_8)) | ((!o1_8) & o2_8);
            set_flag(e, F_CF, bc & 0x80 != 0);
            set_flag(e, F_OF, xor2((bc >> 6) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_SUB16 | D_CMP16 | D_SBB16 => {
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_16 & (!o1_16 | o2_16)) | ((!o1_16) & o2_16);
            set_flag(e, F_CF, bc & 0x8000 != 0);
            set_flag(e, F_OF, xor2((bc >> 14) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_SUB32 | D_CMP32 | D_SBB32 => {
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_32 & (!o1_32 | o2_32)) | ((!o1_32) & o2_32);
            set_flag(e, F_CF, bc & 0x8000_0000 != 0);
            set_flag(e, F_OF, xor2((bc >> 30) as u64));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_SUB64 | D_CMP64 | D_SBB64 => {
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_PF, parity(r_8));
            let bc = (r_64 & (!o1_64 | o2_64)) | ((!o1_64) & o2_64);
            set_flag(e, F_CF, bc & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_OF, xor2(bc >> 62));
            set_flag(e, F_AF, bc & 0x8 != 0);
        }
        D_TST8 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_PF, parity(r_8));
            set_flag(e, F_CF, false);
        }
        D_TST16 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_PF, parity(r_8));
            set_flag(e, F_CF, false);
        }
        D_TST32 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_PF, parity(r_8));
            set_flag(e, F_CF, false);
        }
        D_TST64 => {
            set_flag(e, F_OF, false);
            set_flag(e, F_AF, false);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_PF, parity(r_8));
            set_flag(e, F_CF, false);
        }
        D_ADC8 => {
            set_flag(e, F_CF, res & 0x100 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_8 & o2_8) | ((!r_8) & (o1_8 | o2_8));
            set_flag(e, F_OF, xor2((cc >> 6) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC8B => {
            let lo = if r_8 == o1_8.wrapping_add(o2_8) {
                o1_8 as u32 + o2_8 as u32
            } else {
                1 + o1_8 as u32 + o2_8 as u32
            };
            set_flag(e, F_CF, lo & 0x100 != 0);
            set_flag(e, F_ZF, r_8 == 0);
            set_flag(e, F_SF, r_8 & 0x80 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_8 & o2_8) | ((!r_8) & (o1_8 | o2_8));
            set_flag(e, F_OF, xor2((cc >> 6) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC16 => {
            set_flag(e, F_CF, (res as u32 & 0x10000) != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_16 & o2_16) | ((!r_16) & (o1_16 | o2_16));
            set_flag(e, F_OF, xor2((cc >> 14) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC16B => {
            let lo = if r_16 == o1_16.wrapping_add(o2_16) {
                o1_16 as u32 + o2_16 as u32
            } else {
                1 + o1_16 as u32 + o2_16 as u32
            };
            set_flag(e, F_CF, lo & 0x10000 != 0);
            set_flag(e, F_ZF, r_16 == 0);
            set_flag(e, F_SF, r_16 & 0x8000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_16 & o2_16) | ((!r_16) & (o1_16 | o2_16));
            set_flag(e, F_OF, xor2((cc >> 14) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC32 => {
            set_flag(e, F_CF, res & 0x1_0000_0000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o1_32 & o2_32) | ((!r_32) & (o1_32 | o2_32));
            set_flag(e, F_OF, xor2((cc >> 30) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC32B => {
            let lo = if r_32 == o1_32.wrapping_add(o2_32) {
                (o1_32 & 0xffff) + (o2_32 & 0xffff)
            } else {
                1 + (o1_32 & 0xffff) + (o2_32 & 0xffff)
            };
            let hi = (lo >> 16) + (o2_32 >> 16) + (o1_32 >> 16);
            set_flag(e, F_CF, hi & 0x10000 != 0);
            set_flag(e, F_ZF, r_32 == 0);
            set_flag(e, F_SF, r_32 & 0x8000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o2_32 & o1_32) | ((!r_32) & (o2_32 | o1_32));
            set_flag(e, F_OF, xor2((cc >> 30) as u64));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ADC64 => {
            let lo = if r_64 == o1_64.wrapping_add(o2_64) {
                (o1_64 & 0xffff_ffff) + (o2_64 & 0xffff_ffff)
            } else {
                1 + (o1_64 & 0xffff_ffff) + (o2_64 & 0xffff_ffff)
            };
            let hi = (lo >> 32) + (o2_64 >> 32) + (o1_64 >> 32);
            set_flag(e, F_CF, hi & 0x1_0000_0000 != 0);
            set_flag(e, F_ZF, r_64 == 0);
            set_flag(e, F_SF, r_64 & 0x8000_0000_0000_0000 != 0);
            set_flag(e, F_PF, parity(r_8));
            let cc = (o2_64 & o1_64) | ((!r_64) & (o2_64 | o1_64));
            set_flag(e, F_OF, xor2(cc >> 62));
            set_flag(e, F_AF, cc & 0x8 != 0);
        }
        D_ROL8 => {
            if cputype {
                set_flag(e, F_OF, ((r_8 as u32 + (r_8 >> 7) as u32) & 1) != 0);
            } else {
                set_flag(e, F_OF, xor2((o1_8 >> 6) as u64));
            }
            set_flag(e, F_CF, r_8 & 0x1 != 0);
        }
        D_ROL16 => {
            if cputype {
                set_flag(e, F_OF, ((r_16 as u32 + (r_16 >> 15) as u32) & 1) != 0);
            } else {
                set_flag(e, F_OF, xor2((o1_16 >> 14) as u64));
            }
            set_flag(e, F_CF, r_16 & 0x1 != 0);
        }
        D_ROL32 => {
            if cputype {
                set_flag(e, F_OF, (((r_32).wrapping_add(r_32 >> 31)) & 1) != 0);
            } else {
                set_flag(e, F_OF, xor2((o1_32 >> 30) as u64));
            }
            set_flag(e, F_CF, r_32 & 0x1 != 0);
        }
        D_ROL64 => {
            if cputype {
                set_flag(e, F_OF, (((r_64).wrapping_add(r_64 >> 63)) & 1) != 0);
            } else {
                set_flag(e, F_OF, xor2(o1_64 >> 62));
            }
            set_flag(e, F_CF, r_64 & 0x1 != 0);
        }
        D_ROR8 => {
            if cputype {
                set_flag(e, F_OF, xor2((r_8 >> 6) as u64));
            } else {
                set_flag(e, F_OF, (((o1_8 >> 7) ^ o1_8) & 1) != 0);
            }
            set_flag(e, F_CF, r_8 & (1 << 7) != 0);
        }
        D_ROR16 => {
            if cputype {
                set_flag(e, F_OF, xor2((r_16 >> 14) as u64));
            } else {
                set_flag(e, F_OF, (((o1_16 >> 15) ^ o1_16) & 1) != 0);
            }
            set_flag(e, F_CF, r_16 & (1 << 15) != 0);
        }
        D_ROR32 => {
            if cputype {
                set_flag(e, F_OF, xor2((r_32 >> 30) as u64));
            } else {
                set_flag(e, F_OF, (((o1_32 >> 31) ^ o1_32) & 1) != 0);
            }
            set_flag(e, F_CF, r_32 & (1u32 << 31) != 0);
        }
        D_ROR64 => {
            if cputype {
                set_flag(e, F_OF, xor2(r_64 >> 62));
            } else {
                set_flag(e, F_OF, (((o1_64 >> 63) ^ o1_64) & 1) != 0);
            }
            set_flag(e, F_CF, r_64 & (1u64 << 63) != 0);
        }
        _ => {}
    }
    e.df = D_NONE;
}

/// `UpdateFlags(emu)` de C: aplica las flags diferidas sobre `emu`.
///
/// # Safety (C side)
/// `emu` debe ser un `x64emu_t*` válido (el prefijo hasta `res` coincide
/// con `Box64X64Emu`, verificado por `_Static_assert` en C) o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_update_flags(emu: *mut Box64X64Emu, cputype: c_int) {
    if emu.is_null() {
        return;
    }
    // SAFETY: válido según contrato; acceso exclusivo (hilo del emulador).
    unsafe { update_flags(&mut *emu, cputype != 0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emu(df: i32, op1: u64, op2: u64, res: u64, cputype: bool) -> Box64X64Emu {
        let mut e = Box64X64Emu::default();
        e.df = df;
        e.op1 = op1;
        e.op2 = op2;
        e.res = res;
        update_flags(&mut e, cputype);
        assert_eq!(e.df, D_NONE, "df debe quedar consumido");
        e
    }

    fn has(e: &Box64X64Emu, f: u64) -> bool {
        e.eflags & f != 0
    }

    #[test]
    fn add8_desbordamiento_y_signo() {
        // 0x7f + 1 = 0x80: OF=1, SF=1, AF=1 (0xf+1), PF=0 (0x80: 1 bit), CF=0, ZF=0
        let e = emu(D_ADD8, 0x7f, 1, 0x80, false);
        assert!(has(&e, F_OF) && has(&e, F_SF) && has(&e, F_AF));
        assert!(!has(&e, F_CF) && !has(&e, F_ZF) && !has(&e, F_PF));
        // 0xff + 1 = 0x00 (res guardado en u16 = 0x100): CF=1, ZF=1, PF=1 (0 bits), OF=0
        let e = emu(D_ADD8, 0xff, 1, 0x100, false);
        assert!(has(&e, F_CF) && has(&e, F_ZF) && has(&e, F_PF));
        assert!(!has(&e, F_OF) && !has(&e, F_SF));
    }

    #[test]
    fn add64_carry_y_cero() {
        let e = emu(D_ADD64, u64::MAX, 1, 0, false);
        assert!(has(&e, F_CF) && has(&e, F_ZF) && has(&e, F_PF));
        assert!(!has(&e, F_OF));
        let e = emu(D_ADD64, 0x7fff_ffff_ffff_ffff, 1, 0x8000_0000_0000_0000, false);
        assert!(has(&e, F_OF) && has(&e, F_SF) && !has(&e, F_CF));
    }

    #[test]
    fn sub8_prestamo() {
        // 0 - 1 = 0xff: CF=1 (borrow), OF=0, SF=1, AF=1 (0xf < 1), PF=1 (8 bits par)
        let e = emu(D_SUB8, 0, 1, 0xff, false);
        assert!(has(&e, F_CF) && has(&e, F_AF) && has(&e, F_SF) && has(&e, F_PF));
        assert!(!has(&e, F_OF) && !has(&e, F_ZF));
        // 0x80 - 1 = 0x7f: OF=1 (minint - 1 desborda), CF=0
        let e = emu(D_SUB8, 0x80, 1, 0x7f, false);
        assert!(has(&e, F_OF) && !has(&e, F_CF));
        // CMP es SUB en flags
        let e = emu(D_CMP8, 0, 1, 0xff, false);
        assert!(has(&e, F_CF));
    }

    #[test]
    fn inc_dec_preservan_cf() {
        let mut e = Box64X64Emu::default();
        e.eflags = F_CF; // CF previo debe sobrevivir a INC/DEC
        e.df = D_INC8;
        e.op1 = 0x7f;
        e.res = 0x80;
        update_flags(&mut e, false);
        assert!(has(&e, F_CF) && has(&e, F_OF) && has(&e, F_SF));
        let mut e = Box64X64Emu::default();
        e.eflags = F_CF;
        e.df = D_DEC8;
        e.op1 = 0x80;
        e.res = 0x7f;
        update_flags(&mut e, false);
        assert!(has(&e, F_CF) && has(&e, F_OF));
        assert!(!has(&e, F_SF));
    }

    #[test]
    fn adc_sbb_con_acarreo() {
        // ADC8b: res(0) != op1+op2 wrap(0)?? 0xff+1 wrap=0 == res -> sin acarreo extra: lo=0x100 CF=1
        let e = emu(D_ADC8B, 0xff, 1, 0x00, false);
        assert!(has(&e, F_CF) && has(&e, F_ZF));
        // ADC8b con acarreo entrante: res=1 (0xff+1+1 wrap=1), op1+op2=0 -> lo=1+0xff+1=0x101 CF=1 AF segun cc
        let e = emu(D_ADC8B, 0xff, 1, 0x01, false);
        assert!(has(&e, F_CF) && !has(&e, F_ZF));
        // ADC64b acarreo total
        let e = emu(D_ADC64, u64::MAX, 1, 1, false);
        assert!(has(&e, F_CF));
        // SBB64: 0 - 0 - CF = 0xffff..: CF=1
        let e = emu(D_SBB64, 0, 0, u64::MAX, false);
        assert!(has(&e, F_CF) && has(&e, F_SF));
    }

    #[test]
    fn neg_y_logicas() {
        // NEG 0x80 -> res 0x80: OF=1, CF=1, SF=1, PF=0
        let e = emu(D_NEG8, 0x80, 0, 0x80, false);
        assert!(has(&e, F_OF) && has(&e, F_CF) && has(&e, F_SF) && !has(&e, F_PF));
        // NEG 0 -> CF=0 ZF=1
        let e = emu(D_NEG8, 0, 0, 0, false);
        assert!(!has(&e, F_CF) && has(&e, F_ZF) && has(&e, F_PF));
        // AND/OR/XOR/TST limpian OF/CF/AF
        for df in [D_AND8, D_OR8, D_XOR8] {
            let e = emu(df, 0xff, 0x0f, 0x0f, false);
            assert!(!has(&e, F_OF | F_CF | F_AF), "df={df}");
            assert!(has(&e, F_PF)); // 0x0f: 4 bits par
        }
        let e = emu(D_TST32, 0, 0, 0x8000_0000, false);
        assert!(has(&e, F_SF) && !has(&e, F_CF | F_OF | F_AF));
    }

    #[test]
    fn shifts_rotaciones() {
        // SHL8: 0x80 << 1 -> res 0, CF=1 (bit que sale), ZF=1
        let e = emu(D_SHL8, 0x80, 1, 0, false);
        assert!(has(&e, F_CF) && has(&e, F_ZF));
        // SHL8 cnt=0: no toca flags
        let mut e0 = Box64X64Emu::default();
        e0.eflags = F_CF | F_OF;
        e0.df = D_SHL8;
        e0.op2 = 0;
        update_flags(&mut e0, false);
        assert_eq!(e0.eflags, F_CF | F_OF);
        // SHR64: 0x8000.. >> 63 -> res 1; CF sale del bit62 (1<<(63-1)) = 0
        // según la fórmula de C, OF(cputype=0) = bit63 original = 1.
        let e = emu(D_SHR64, 0x8000_0000_0000_0000, 63, 1, false);
        assert!(!has(&e, F_CF) && has(&e, F_OF));
        // SAR32: -16 >> 2 = -4 (0xffff_fff c), CF = bit1 de -16 = 0
        let e = emu(D_SAR32, (-16i32) as u32 as u64, 2, (-4i32) as u32 as u64, false);
        assert!(!has(&e, F_CF) && has(&e, F_SF) && has(&e, F_PF));
        // ROL8: rota 0x81 por 1 -> 0x03, CF=bit0 res=1, OF no-cputype = xor2(op1>>6): 0x81>>6=2, xor2(2)=1
        let e = emu(D_ROL8, 0x81, 1, 0x03, false);
        assert!(has(&e, F_CF) && has(&e, F_OF));
        // ROR8: 0x81 ror 1 -> 0xc0, CF=bit7=1
        let e = emu(D_ROR8, 0x81, 1, 0xc0, false);
        assert!(has(&e, F_CF));
        // SHR16 cnt=1: OF final = bit15 de op1 (quirk C post-bloque)
        let e = emu(D_SHR16, 0x8000, 1, 0x4000, false);
        assert!(has(&e, F_OF));
    }

    #[test]
    fn mul_imul_cputype() {
        // MUL8: hi!=0 -> CF/OF; con cputype=0 también SF/ZF=0/AF=0/PF
        let e = emu(D_MUL8, 0x10, 0x10, 0x100, false);
        assert!(has(&e, F_CF | F_OF) && !has(&e, F_ZF | F_AF));
        assert!(has(&e, F_PF)); // res.u8=0 par
        // IMUL8 que cabe en 8 bits: 2*3=6 hi=0 -> CF/OF=0
        let e = emu(D_IMUL8, 2, 3, 6, false);
        assert!(!has(&e, F_CF | F_OF));
        // con cputype=1, ZF/AF/SF/PF no se tocan (quedan como estaban: 0)
        let e = emu(D_IMUL8, 2, 3, 6, true);
        assert!(!has(&e, F_CF | F_OF | F_SF | F_PF));
    }

    #[test]
    fn ninguna_y_desconocida_solo_consumen() {
        let mut e = Box64X64Emu::default();
        e.eflags = F_ZF | F_CF;
        e.df = D_NONE;
        update_flags(&mut e, false);
        assert_eq!(e.eflags, F_ZF | F_CF);
        assert_eq!(e.df, D_NONE);
        let e = emu(D_UNKNOWN, 0xff, 0xff, 0xff, false);
        assert_eq!(e.eflags, 0);
    }

    #[test]
    fn layout_prefijo() {
        // Offsets dentro del prefijo (los verifica también C con asserts).
        assert_eq!(core::mem::offset_of!(Box64X64Emu, eflags), 128);
        assert_eq!(core::mem::offset_of!(Box64X64Emu, ip), 136);
        assert_eq!(core::mem::offset_of!(Box64X64Emu, ymm256), 144);
        assert_eq!(core::mem::offset_of!(Box64X64Emu, df) + 4, core::mem::offset_of!(Box64X64Emu, op1));
        assert_eq!(core::mem::offset_of!(Box64X64Emu, op2), core::mem::offset_of!(Box64X64Emu, op1) + 8);
        assert_eq!(core::mem::offset_of!(Box64X64Emu, res), core::mem::offset_of!(Box64X64Emu, op2) + 8);
    }
}
