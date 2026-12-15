// SPDX-License-Identifier: MIT
//! Fase 6.2 — primitivas ALU de `x64primop.c`.
//!
//! Puerto fiel de las funciones del fichero C (adc/cmp/sbb/rcl/rcr/rol/ror/
//! shld/shrd/test/daa/das/aaa/aas/aad/aam/div/idiv), ejecutadas directamente
//! sobre el `Box64X64Emu` de C. Las simples (add/sub/and/…) que viven como
//! setters inline de `op1/op2/res/df` en `x64primop.h` se quedan en C: solo
//! escriben campos diferidos que `update_flags` (Rust, Fase 6.1) consume.
//!
//! - `CHECK_FLAGS` se resuelve llamando a `emu::update_flags` interno
//!   (sin cruzar FFI); `RESET_FLAGS` pone `df = D_NONE` descartando lo
//!   pendiente, igual que en C.
//! - Divisiones: `#DE` no panica nunca. Se devuelve fijando
//!   `emu.error |= ERR_DIVBY0` (2), exactamente lo que hace la macro
//!   `INTR_RAISE_DIV0` de C; la emisión de SIGFPE sigue siendo de C
//!   (`CHECK_DIV0`/`EmitDiv0` en el bucle de ejecución).

use crate::emu::{update_flags, parity, set_flag, xor2, Box64X64Emu, ERR_DIVBY0, F_AF, F_CF, F_OF, F_PF, F_SF, F_ZF};
use core::ffi::c_int;

fn flag(e: &Box64X64Emu, bit: u64) -> bool {
    e.eflags & bit != 0
}

fn check(e: &mut Box64X64Emu, cputype: bool) {
    if e.df != 0 {
        update_flags(e, cputype);
    }
}

fn reset(e: &mut Box64X64Emu) {
    e.df = 0;
}

fn raise_div0(e: &mut Box64X64Emu) {
    e.error |= ERR_DIVBY0;
}

// Registros AX/DX y sus mitades (índices _RAX=0, _RDX=2 de regs.h).
#[allow(dead_code)]
fn ax(e: &Box64X64Emu) -> u16 {
    e.regs[0] as u16
}
#[allow(dead_code)]
fn dx(e: &Box64X64Emu) -> u16 {
    e.regs[2] as u16
}
fn set_ax(e: &mut Box64X64Emu, v: u16) {
    e.regs[0] = (e.regs[0] & !0xffff) | v as u64;
}
fn set_dx(e: &mut Box64X64Emu, v: u16) {
    e.regs[2] = (e.regs[2] & !0xffff) | v as u64;
}
fn set_al(e: &mut Box64X64Emu, v: u8) {
    e.regs[0] = (e.regs[0] & !0xff) | v as u64;
}
fn set_ah(e: &mut Box64X64Emu, v: u8) {
    e.regs[0] = (e.regs[0] & !0xff00) | (v as u64) << 8;
}

// ---------------------------------------------------------------------------
// BCD / ASCII adjust
// ---------------------------------------------------------------------------

pub fn aaa16(e: &mut Box64X64Emu, mut d: u16, cputype: bool) -> u16 {
    check(e, cputype);
    if (d & 0xf) > 9 || flag(e, F_AF) {
        d = d.wrapping_add(6).wrapping_add(0x100);
        set_flag(e, F_AF, true);
        set_flag(e, F_CF, true);
    } else {
        set_flag(e, F_CF, false);
        set_flag(e, F_AF, false);
    }
    let res = d & 0xff0f;
    set_flag(e, F_SF, false);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    res
}

pub fn aas16(e: &mut Box64X64Emu, mut d: u16, cputype: bool) -> u16 {
    check(e, cputype);
    if (d & 0xf) > 9 || flag(e, F_AF) {
        d = d.wrapping_sub(6).wrapping_sub(0x100);
        set_flag(e, F_AF, true);
        set_flag(e, F_CF, true);
    } else {
        set_flag(e, F_CF, false);
        set_flag(e, F_AF, false);
    }
    let res = d & 0xff0f;
    set_flag(e, F_SF, false);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    res
}

pub fn aad16(e: &mut Box64X64Emu, d: u16, base: u8, cputype: bool) -> u16 {
    reset(e);
    let hb = (d >> 8) as u8;
    let lb = d as u8;
    let s = base.wrapping_mul(hb);
    let res = (lb as u16).wrapping_add(s as u16);
    let l = (res & 0xff) as u16;
    if cputype {
        set_flag(e, F_CF, false);
        set_flag(e, F_AF, false);
        set_flag(e, F_OF, false);
    } else {
        let cc = (s & lb) | ((!l as u8) & (s | lb));
        set_flag(e, F_CF, res & 0x100 != 0);
        set_flag(e, F_AF, cc & 0x8 != 0);
        set_flag(e, F_OF, xor2((cc >> 6) as u64));
    }
    set_flag(e, F_SF, l & 0x80 != 0);
    set_flag(e, F_ZF, (l & 0xff) == 0);
    set_flag(e, F_PF, parity((l & 0xff) as u8));
    l
}

pub fn aam16(e: &mut Box64X64Emu, d: u8, base: u8, _cputype: bool) -> u16 {
    reset(e);
    if base == 0 {
        // En C esto dividiría por cero (crash del host). Aquí se eleva
        // #DE de forma limpia por el mismo canal que DIV/IDIV.
        raise_div0(e);
        return 0;
    }
    let h = (d / base) as u16;
    let l = ((d % base) as u16) | (h << 8);
    set_flag(e, F_CF, false);
    set_flag(e, F_AF, false);
    set_flag(e, F_OF, false);
    set_flag(e, F_SF, l & 0x80 != 0);
    set_flag(e, F_ZF, (l & 0xff) == 0);
    set_flag(e, F_PF, parity((l & 0xff) as u8));
    l
}

// ---------------------------------------------------------------------------
// ADC / SBB / CMP
// ---------------------------------------------------------------------------

pub fn adc8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let res = d as u32 + s as u32 + flag(e, F_CF) as u32;
    set_flag(e, F_CF, res & 0x100 != 0);
    set_flag(e, F_ZF, (res & 0xff) == 0);
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let cc = (s as u32 & d as u32) | ((!res) & (s as u32 | d as u32));
    set_flag(e, F_OF, xor2((cc >> 6) as u64));
    set_flag(e, F_AF, cc & 0x8 != 0);
    res as u8
}

pub fn adc16(e: &mut Box64X64Emu, d: u16, s: u16, cputype: bool) -> u16 {
    check(e, cputype);
    let res = d as u32 + s as u32 + flag(e, F_CF) as u32;
    set_flag(e, F_CF, res & 0x10000 != 0);
    set_flag(e, F_ZF, (res & 0xffff) == 0);
    set_flag(e, F_SF, res & 0x8000 != 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let cc = (s as u32 & d as u32) | ((!res) & (s as u32 | d as u32));
    set_flag(e, F_OF, xor2((cc >> 14) as u64));
    set_flag(e, F_AF, cc & 0x8 != 0);
    res as u16
}

pub fn adc32(e: &mut Box64X64Emu, d: u32, s: u32, cputype: bool) -> u32 {
    check(e, cputype);
    let res = d as u64 + s as u64 + flag(e, F_CF) as u64;
    set_flag(e, F_CF, res & 0x1_0000_0000 != 0);
    set_flag(e, F_ZF, (res & 0xffff_ffff) == 0);
    set_flag(e, F_SF, res & 0x8000_0000 != 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let cc = (s as u64 & d as u64) | ((!res) & (s as u64 | d as u64));
    set_flag(e, F_OF, xor2(cc >> 30));
    set_flag(e, F_AF, cc & 0x8 != 0);
    res as u32
}

pub fn adc64(e: &mut Box64X64Emu, d: u64, s: u64, cputype: bool) -> u64 {
    check(e, cputype);
    let cf = flag(e, F_CF) as u64;
    let lo = cf + (d & 0xffff_ffff) + (s & 0xffff_ffff);
    let res = cf.wrapping_add(d).wrapping_add(s);
    let hi = (lo >> 32) + (d >> 32) + (s >> 32);
    set_flag(e, F_CF, hi & 0x1_0000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let cc = (s & d) | ((!res) & (s | d));
    set_flag(e, F_OF, xor2(cc >> 62));
    set_flag(e, F_AF, cc & 0x8 != 0);
    res
}

pub fn cmp8(e: &mut Box64X64Emu, d: u8, s: u8, _cputype: bool) -> u8 {
    reset(e);
    let res = (d as u32).wrapping_sub(s as u32);
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_ZF, (res & 0xff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & ((!d as u32) | s as u32)) | ((!d as u32) & s as u32);
    set_flag(e, F_CF, bc & 0x80 != 0);
    set_flag(e, F_OF, xor2((bc >> 6) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    d
}

pub fn cmp16(e: &mut Box64X64Emu, d: u16, s: u16, _cputype: bool) -> u16 {
    reset(e);
    let res = (d as u32).wrapping_sub(s as u32);
    set_flag(e, F_SF, res & 0x8000 != 0);
    set_flag(e, F_ZF, (res & 0xffff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & ((!d as u32) | s as u32)) | ((!d as u32) & s as u32);
    set_flag(e, F_CF, bc & 0x8000 != 0);
    set_flag(e, F_OF, xor2((bc >> 14) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    d
}

pub fn cmp32(e: &mut Box64X64Emu, d: u32, s: u32, _cputype: bool) -> u32 {
    reset(e);
    let res = d.wrapping_sub(s);
    set_flag(e, F_SF, res & 0x8000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & (!d | s)) | ((!d) & s);
    set_flag(e, F_CF, bc & 0x8000_0000 != 0);
    set_flag(e, F_OF, xor2((bc >> 30) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    d
}

pub fn cmp64(e: &mut Box64X64Emu, d: u64, s: u64, _cputype: bool) -> u64 {
    reset(e);
    let res = d.wrapping_sub(s);
    set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & (!d | s)) | ((!d) & s);
    set_flag(e, F_CF, bc & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_OF, xor2(bc >> 62));
    set_flag(e, F_AF, bc & 0x8 != 0);
    d
}

pub fn sbb8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let res = (d as u32).wrapping_sub(s as u32).wrapping_sub(flag(e, F_CF) as u32);
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_ZF, (res & 0xff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & ((!d as u32) | s as u32)) | ((!d as u32) & s as u32);
    set_flag(e, F_CF, bc & 0x80 != 0);
    set_flag(e, F_OF, xor2((bc >> 6) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    res as u8
}

pub fn sbb16(e: &mut Box64X64Emu, d: u16, s: u16, cputype: bool) -> u16 {
    check(e, cputype);
    let res = (d as u32).wrapping_sub(s as u32).wrapping_sub(flag(e, F_CF) as u32);
    set_flag(e, F_SF, res & 0x8000 != 0);
    set_flag(e, F_ZF, (res & 0xffff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & ((!d as u32) | s as u32)) | ((!d as u32) & s as u32);
    set_flag(e, F_CF, bc & 0x8000 != 0);
    set_flag(e, F_OF, xor2((bc >> 14) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    res as u16
}

pub fn sbb32(e: &mut Box64X64Emu, d: u32, s: u32, cputype: bool) -> u32 {
    check(e, cputype);
    let res = d.wrapping_sub(s).wrapping_sub(flag(e, F_CF) as u32);
    set_flag(e, F_SF, res & 0x8000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & (!d | s)) | ((!d) & s);
    set_flag(e, F_CF, bc & 0x8000_0000 != 0);
    set_flag(e, F_OF, xor2((bc >> 30) as u64));
    set_flag(e, F_AF, bc & 0x8 != 0);
    res
}

pub fn sbb64(e: &mut Box64X64Emu, d: u64, s: u64, cputype: bool) -> u64 {
    check(e, cputype);
    let res = d.wrapping_sub(s).wrapping_sub(flag(e, F_CF) as u64);
    set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    let bc = (res & (!d | s)) | ((!d) & s);
    set_flag(e, F_CF, bc & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_OF, xor2(bc >> 62));
    set_flag(e, F_AF, bc & 0x8 != 0);
    res
}

// ---------------------------------------------------------------------------
// DAA / DAS
// ---------------------------------------------------------------------------

pub fn daa8(e: &mut Box64X64Emu, d: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let mut res = d as u32;
    let cf = flag(e, F_CF);
    set_flag(e, F_CF, false);
    if (d & 0xf) > 9 || flag(e, F_AF) {
        res = res.wrapping_add(6);
        set_flag(e, F_AF, true);
        set_flag(e, F_CF, cf || (d as u32 & 0x100) != 0);
    } else {
        set_flag(e, F_AF, false);
    }
    if d > 0x99 || cf {
        res = res.wrapping_add(0x60);
        set_flag(e, F_CF, true);
    } else {
        set_flag(e, F_CF, false);
    }
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_ZF, (res & 0xff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    res as u8
}

pub fn das8(e: &mut Box64X64Emu, d: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let mut res = d as u32;
    let mut newcf = false;
    if (d & 0xf) > 9 || flag(e, F_AF) {
        res = res.wrapping_sub(6);
        newcf = flag(e, F_CF) || d < 6;
        set_flag(e, F_AF, true);
    } else {
        set_flag(e, F_AF, false);
    }
    if d > 0x99 || flag(e, F_CF) {
        res = res.wrapping_sub(0x60);
        newcf = true;
    }
    set_flag(e, F_CF, newcf);
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_ZF, (res & 0xff) == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
    res as u8
}

// ---------------------------------------------------------------------------
// TEST
// ---------------------------------------------------------------------------

pub fn test8(e: &mut Box64X64Emu, d: u8, s: u8, _cputype: bool) {
    reset(e);
    let res = d & s;
    set_flag(e, F_OF, false);
    set_flag(e, F_AF, false);
    set_flag(e, F_CF, false);
    set_flag(e, F_SF, res & 0x80 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity(res));
}

pub fn test16(e: &mut Box64X64Emu, d: u16, s: u16, _cputype: bool) {
    reset(e);
    let res = d & s;
    set_flag(e, F_OF, false);
    set_flag(e, F_AF, false);
    set_flag(e, F_CF, false);
    set_flag(e, F_SF, res & 0x8000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
}

pub fn test32(e: &mut Box64X64Emu, d: u32, s: u32, _cputype: bool) {
    reset(e);
    let res = d & s;
    set_flag(e, F_OF, false);
    set_flag(e, F_AF, false);
    set_flag(e, F_CF, false);
    set_flag(e, F_SF, res & 0x8000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
}

pub fn test64(e: &mut Box64X64Emu, d: u64, s: u64, _cputype: bool) {
    reset(e);
    let res = d & s;
    set_flag(e, F_OF, false);
    set_flag(e, F_AF, false);
    set_flag(e, F_CF, false);
    set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
    set_flag(e, F_ZF, res == 0);
    set_flag(e, F_PF, parity((res & 0xff) as u8));
}

// ---------------------------------------------------------------------------
// RCL / RCR (a través del acarreo)
// ---------------------------------------------------------------------------

pub fn rcl8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d as u32;
    let cnt = (s % 9) as u32;
    if cnt != 0 {
        let cf = ((d as u32) >> (8 - cnt)) & 1;
        res = ((d as u32) << cnt) & 0xff;
        let mask = (1u32 << (cnt - 1)) - 1;
        res |= ((d as u32) >> (9 - cnt)) & mask;
        if flag(e, F_CF) {
            res |= 1 << (cnt - 1);
        }
        set_flag(e, F_CF, cf != 0);
        if cputype {
            set_flag(e, F_OF, ((cf ^ (res >> 7)) & 1) != 0);
        } else {
            set_flag(e, F_OF, xor2(((d as u32) >> 6) as u64));
        }
    } else if s != 0 && cputype {
        set_flag(e, F_OF, ((flag(e, F_CF) as u32 ^ (res >> 7)) & 1) != 0);
    }
    res as u8
}

pub fn rcl16(e: &mut Box64X64Emu, d: u16, s: u8, cputype: bool) -> u16 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d as u32;
    let cnt = (s % 17) as u32;
    if cnt != 0 {
        let cf = ((d as u32) >> (16 - cnt)) & 1;
        res = ((d as u32) << cnt) & 0xffff;
        let mask = (1u32 << (cnt - 1)) - 1;
        res |= ((d as u32) >> (17 - cnt)) & mask;
        if flag(e, F_CF) {
            res |= 1 << (cnt - 1);
        }
        set_flag(e, F_CF, cf != 0);
        if cputype {
            set_flag(e, F_OF, ((cf ^ (res >> 15)) & 1) != 0);
        } else {
            set_flag(e, F_OF, xor2(((d as u32) >> 14) as u64));
        }
    } else if s != 0 && cputype {
        set_flag(e, F_OF, ((flag(e, F_CF) as u32 ^ (res >> 15)) & 1) != 0);
    }
    res as u16
}

pub fn rcl32(e: &mut Box64X64Emu, d: u32, s: u8, cputype: bool) -> u32 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d;
    let cnt = s as u32;
    if cnt != 0 {
        let cf = (d >> (32 - cnt)) & 1;
        res = d.wrapping_shl(cnt);
        let mask = (1u32.wrapping_shl(cnt - 1)).wrapping_sub(1);
        res |= (d.wrapping_shr(33u32.wrapping_sub(cnt))) & mask;
        if flag(e, F_CF) {
            res |= 1u32.wrapping_shl(cnt - 1);
        }
        set_flag(e, F_CF, cf != 0);
        if cputype {
            set_flag(e, F_OF, ((cf ^ (res >> 31)) & 1) != 0);
        } else {
            set_flag(e, F_OF, xor2((d >> 30) as u64));
        }
    }
    res
}

pub fn rcl64(e: &mut Box64X64Emu, d: u64, s: u8, cputype: bool) -> u64 {
    check(e, cputype);
    let s = s & 0x3f;
    let mut res = d;
    let cnt = s as u32;
    if cnt != 0 {
        let cf = (d >> (64 - cnt)) & 1;
        res = d.wrapping_shl(cnt);
        let mask = (1u64.wrapping_shl(cnt - 1)).wrapping_sub(1);
        res |= (d.wrapping_shr((65u32).wrapping_sub(cnt))) & mask;
        if flag(e, F_CF) {
            res |= 1u64.wrapping_shl(cnt - 1);
        }
        set_flag(e, F_CF, cf != 0);
        if cputype {
            set_flag(e, F_OF, ((cf ^ (res >> 63)) & 1) != 0);
        } else {
            set_flag(e, F_OF, xor2(d >> 62));
        }
    }
    res
}

pub fn rcr8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d as u32;
    let cnt = (s % 9) as u32;
    if cnt != 0 {
        let ocf = flag(e, F_CF) as u32;
        if !cputype {
            set_flag(e, F_OF, ((ocf ^ ((d as u32) >> 7)) & 1) != 0);
        }
        let cf = if cnt == 1 {
            (d as u32) & 1
        } else {
            ((d as u32) >> (cnt - 1)) & 1
        };
        let mask = (1u32 << (8 - cnt)) - 1;
        res = ((d as u32) >> cnt) & mask;
        res |= (d as u32) << (9 - cnt);
        if flag(e, F_CF) {
            res |= 1 << (8 - cnt);
        }
        set_flag(e, F_CF, cf != 0);
    }
    if s != 0 && cputype {
        set_flag(e, F_OF, xor2(((res as u8) >> 6) as u64));
    }
    res as u8
}

pub fn rcr16(e: &mut Box64X64Emu, d: u16, s: u8, cputype: bool) -> u16 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d as u32;
    let cnt = (s % 17) as u32;
    if cnt != 0 {
        let ocf = flag(e, F_CF) as u32;
        if !cputype {
            set_flag(e, F_OF, ((ocf ^ ((d as u32) >> 15)) & 1) != 0);
        }
        let cf = if cnt == 1 {
            (d as u32) & 1
        } else {
            ((d as u32) >> (cnt - 1)) & 1
        };
        let mask = (1u32 << (16 - cnt)) - 1;
        res = ((d as u32) >> cnt) & mask;
        res |= (d as u32) << (17 - cnt);
        if flag(e, F_CF) {
            res |= 1 << (16 - cnt);
        }
        set_flag(e, F_CF, cf != 0);
    }
    if s != 0 && cputype {
        set_flag(e, F_OF, xor2(((res as u16) >> 14) as u64));
    }
    res as u16
}

pub fn rcr32(e: &mut Box64X64Emu, d: u32, s: u8, cputype: bool) -> u32 {
    check(e, cputype);
    let s = s & 0x1f;
    let mut res = d;
    let cnt = s as u32;
    if cnt != 0 {
        let ocf = flag(e, F_CF) as u32;
        if !cputype {
            set_flag(e, F_OF, ((ocf ^ (d >> 31)) & 1) != 0);
        }
        let cf = if cnt == 1 { d & 1 } else { (d >> (cnt - 1)) & 1 };
        let mask = (1u32.wrapping_shl(32u32.wrapping_sub(cnt))).wrapping_sub(1);
        res = (d >> cnt) & mask;
        if cnt != 1 {
            res |= d.wrapping_shl(33u32.wrapping_sub(cnt));
        }
        if flag(e, F_CF) {
            res |= 1u32.wrapping_shl(32u32.wrapping_sub(cnt));
        }
        set_flag(e, F_CF, cf != 0);
    }
    if s != 0 && cputype {
        set_flag(e, F_OF, xor2((res >> 30) as u64));
    }
    res
}

pub fn rcr64(e: &mut Box64X64Emu, d: u64, s: u8, cputype: bool) -> u64 {
    check(e, cputype);
    let s = s & 0x3f;
    let mut res = d;
    let cnt = s as u32;
    if cnt != 0 {
        let ocf = flag(e, F_CF) as u64;
        if !cputype {
            set_flag(e, F_OF, ((ocf ^ (d >> 63)) & 1) != 0);
        }
        let cf = if cnt == 1 { d & 1 } else { (d >> (cnt - 1)) & 1 };
        let mask = (1u64.wrapping_shl((64u32).wrapping_sub(cnt))).wrapping_sub(1);
        res = (d >> cnt) & mask;
        if cnt != 1 {
            res |= d.wrapping_shl((65u32).wrapping_sub(cnt));
        }
        if flag(e, F_CF) {
            res |= 1u64.wrapping_shl((64u32).wrapping_sub(cnt));
        }
        set_flag(e, F_CF, cf != 0);
    }
    if s != 0 && cputype {
        set_flag(e, F_OF, xor2(res >> 62));
    }
    res
}

// ---------------------------------------------------------------------------
// ROL / ROR
// ---------------------------------------------------------------------------

pub fn rol8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    if !cputype {
        set_flag(e, F_OF, xor2(((d as u32) >> 6) as u64));
    }
    let cnt = (s % 8) as u32;
    let mut d = d;
    if cnt != 0 {
        d = d.wrapping_shl(cnt).wrapping_add((d >> (8 - cnt)) & ((1u8.wrapping_shl(cnt)).wrapping_sub(1)));
    }
    if cputype {
        set_flag(e, F_OF, ((d as u32 + (d >> 7) as u32) & 1) != 0);
    }
    set_flag(e, F_CF, d & 0x1 != 0);
    d
}

pub fn rol16(e: &mut Box64X64Emu, d: u16, s: u8, cputype: bool) -> u16 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    if !cputype {
        set_flag(e, F_OF, xor2(((d as u32) >> 14) as u64));
    }
    let cnt = (s % 16) as u32;
    let mut d = d;
    if cnt != 0 {
        d = d.wrapping_shl(cnt).wrapping_add((d >> (16 - cnt)) & ((1u16.wrapping_shl(cnt)).wrapping_sub(1)));
    }
    if cputype {
        set_flag(e, F_OF, ((d as u32 + (d >> 15) as u32) & 1) != 0);
    }
    set_flag(e, F_CF, d & 0x1 != 0);
    d
}

pub fn rol32(e: &mut Box64X64Emu, d: u32, s: u8, cputype: bool) -> u32 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    if !cputype {
        set_flag(e, F_OF, xor2((d >> 30) as u64));
    }
    let cnt = (s % 32) as u32;
    let mut d = d;
    if cnt != 0 {
        d = d.rotate_left(cnt);
    }
    if cputype {
        set_flag(e, F_OF, (d.wrapping_add(d >> 31) & 1) != 0);
    }
    set_flag(e, F_CF, d & 0x1 != 0);
    d
}

pub fn rol64(e: &mut Box64X64Emu, d: u64, s: u8, cputype: bool) -> u64 {
    let s = s & 0x3f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    if !cputype {
        set_flag(e, F_OF, xor2(d >> 62));
    }
    let cnt = (s % 64) as u32;
    let mut d = d;
    if cnt != 0 {
        d = d.rotate_left(cnt);
    }
    if cputype {
        set_flag(e, F_OF, (d.wrapping_add(d >> 63) & 1) != 0);
    }
    set_flag(e, F_CF, d & 0x1 != 0);
    d
}

pub fn ror8(e: &mut Box64X64Emu, d: u8, s: u8, cputype: bool) -> u8 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    let mut d = d;
    if !cputype {
        set_flag(e, F_OF, (((d >> 7) ^ d) & 1) != 0);
    }
    let cnt = (s % 8) as u32;
    if cnt != 0 {
        d = d.wrapping_shl(8 - cnt).wrapping_add((d >> cnt) & ((1u8.wrapping_shl(8 - cnt)).wrapping_sub(1)));
    }
    if cputype {
        set_flag(e, F_OF, xor2(((d as u32) >> 6) as u64));
    }
    set_flag(e, F_CF, d & (1 << 7) != 0);
    d
}

pub fn ror16(e: &mut Box64X64Emu, d: u16, s: u8, cputype: bool) -> u16 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    let mut d = d;
    if !cputype {
        set_flag(e, F_OF, (((d >> 15) ^ d) & 1) != 0);
    }
    let cnt = (s % 16) as u32;
    if cnt != 0 {
        d = d.wrapping_shl(16 - cnt).wrapping_add((d >> cnt) & ((1u16.wrapping_shl(16 - cnt)).wrapping_sub(1)));
    }
    if cputype {
        set_flag(e, F_OF, xor2(((d as u32) >> 14) as u64));
    }
    set_flag(e, F_CF, d & (1 << 15) != 0);
    d
}

pub fn ror32(e: &mut Box64X64Emu, d: u32, s: u8, cputype: bool) -> u32 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    let mut d = d;
    if !cputype {
        set_flag(e, F_OF, (((d >> 31) ^ d) & 1) != 0);
    }
    let cnt = (s % 32) as u32;
    if cnt != 0 {
        d = d.rotate_right(cnt);
    }
    if cputype {
        set_flag(e, F_OF, xor2((d >> 30) as u64));
    }
    set_flag(e, F_CF, d & (1u32 << 31) != 0);
    d
}

pub fn ror64(e: &mut Box64X64Emu, d: u64, s: u8, cputype: bool) -> u64 {
    let s = s & 0x3f;
    if s == 0 {
        return d;
    }
    check(e, cputype);
    let mut d = d;
    if !cputype {
        set_flag(e, F_OF, (((d >> 63) ^ d) & 1) != 0);
    }
    let cnt = (s % 64) as u32;
    if cnt != 0 {
        d = d.rotate_right(cnt);
    }
    if cputype {
        set_flag(e, F_OF, xor2(d >> 62));
    }
    set_flag(e, F_CF, d & (1u64 << 63) != 0);
    d
}

// ---------------------------------------------------------------------------
// SHLD / SHRD
// ---------------------------------------------------------------------------

pub fn shld16(e: &mut Box64X64Emu, d: u16, fill: u16, s: u8, cputype: bool) -> u16 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 16) as u32;
    let res: u32;
    if s < 16 {
        res = ((d as u32) << cnt) | ((fill as u32) >> (16 - cnt));
        let cf = (d as u32) & (1u32.wrapping_shl(16u32.wrapping_sub(cnt)));
        set_flag(e, F_CF, cf != 0);
        set_flag(e, F_ZF, (res & 0xffff) == 0);
        set_flag(e, F_SF, res & 0x8000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    } else {
        res = ((fill as u32) << cnt) | ((d as u32) >> (16 - cnt));
        let cf = if s == 16 {
            (d as u32) & 1
        } else {
            (fill as u32) & (1u32.wrapping_shl(16u32.wrapping_sub(cnt)))
        };
        if cputype && s > 16 {
            set_flag(e, F_CF, false);
        } else {
            set_flag(e, F_CF, cf != 0);
        }
        set_flag(e, F_ZF, (res & 0xffff) == 0);
        set_flag(e, F_SF, res & 0x8000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        if s > 15 {
            set_flag(e, F_OF, flag(e, F_CF));
        } else {
            set_flag(e, F_OF, ((flag(e, F_CF) as u32 ^ (res >> 15)) & 1) != 0);
        }
    } else {
        set_flag(e, F_OF, xor2(((d as u32) >> 14) as u64));
    }
    set_flag(e, F_AF, cputype);
    res as u16
}

pub fn shld32(e: &mut Box64X64Emu, d: u32, fill: u32, s: u8, cputype: bool) -> u32 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 32) as u32;
    let mut res = d;
    if cnt > 0 {
        res = d.wrapping_shl(cnt) | (fill >> (32 - cnt));
        let cf = d & (1u32.wrapping_shl(32u32.wrapping_sub(cnt)));
        set_flag(e, F_CF, cf != 0);
        set_flag(e, F_ZF, res == 0);
        set_flag(e, F_SF, res & 0x8000_0000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        set_flag(e, F_OF, (((flag(e, F_CF) as u32) ^ (res >> 31)) & 1) != 0);
    } else {
        set_flag(e, F_OF, xor2((d >> 30) as u64));
    }
    set_flag(e, F_AF, cputype);
    res
}

pub fn shld64(e: &mut Box64X64Emu, d: u64, fill: u64, s: u8, cputype: bool) -> u64 {
    let s = s & 0x3f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 64) as u32;
    let mut res = d;
    if cnt > 0 {
        res = d.wrapping_shl(cnt) | (fill >> (64 - cnt));
        let cf = d & (1u64.wrapping_shl((64u32).wrapping_sub(cnt)));
        set_flag(e, F_CF, cf != 0);
        set_flag(e, F_ZF, res == 0);
        set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        set_flag(e, F_OF, (((flag(e, F_CF) as u64) ^ (res >> 63)) & 1) != 0);
    } else {
        set_flag(e, F_OF, xor2(d >> 62));
    }
    set_flag(e, F_AF, cputype);
    res
}

pub fn shrd16(e: &mut Box64X64Emu, d: u16, fill: u16, s: u8, cputype: bool) -> u16 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 16) as u32;
    let res: u32;
    if s < 16 {
        if cnt > 0 {
            let cf = (d as u32) & (1u32.wrapping_shl(cnt - 1));
            res = ((d as u32) >> cnt) | ((fill as u32) << (16 - cnt));
            set_flag(e, F_CF, cf != 0);
            set_flag(e, F_ZF, (res & 0xffff) == 0);
            set_flag(e, F_SF, res & 0x8000 != 0);
            set_flag(e, F_PF, parity((res & 0xff) as u8));
        } else {
            res = d as u32;
        }
    } else {
        let cf = if s == 16 {
            (d as u32) & (1 << 15)
        } else {
            (fill as u32) & (1u32.wrapping_shl(cnt.wrapping_sub(1)))
        };
        res = ((fill as u32) >> cnt) | ((d as u32) << (16 - cnt));
        if cputype && s > 16 {
            set_flag(e, F_CF, false);
        } else {
            set_flag(e, F_CF, cf != 0);
        }
        set_flag(e, F_ZF, (res & 0xffff) == 0);
        set_flag(e, F_SF, res & 0x8000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        set_flag(e, F_OF, xor2(((res as u16) >> 14) as u64));
    } else {
        set_flag(e, F_OF, (((fill as u32) ^ ((d as u32) >> 15)) & 1) != 0);
    }
    set_flag(e, F_AF, cputype);
    res as u16
}

pub fn shrd32(e: &mut Box64X64Emu, d: u32, fill: u32, s: u8, cputype: bool) -> u32 {
    let s = s & 0x1f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 32) as u32;
    let mut res = d;
    if cnt > 0 {
        let cf = d & (1u32.wrapping_shl(cnt - 1));
        res = (d >> cnt) | fill.wrapping_shl(32u32.wrapping_sub(cnt));
        set_flag(e, F_CF, cf != 0);
        set_flag(e, F_ZF, res == 0);
        set_flag(e, F_SF, res & 0x8000_0000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        set_flag(e, F_OF, xor2((res >> 30) as u64));
    } else {
        // C: (fill^(d>>31))&1 con fill completo; el bit0 es el de fill.
        set_flag(e, F_OF, ((fill ^ (d >> 31)) & 1) != 0);
    }
    set_flag(e, F_AF, cputype);
    res
}

pub fn shrd64(e: &mut Box64X64Emu, d: u64, fill: u64, s: u8, cputype: bool) -> u64 {
    let s = s & 0x3f;
    if s == 0 {
        return d;
    }
    reset(e);
    let cnt = (s % 64) as u32;
    let mut res = d;
    if cnt > 0 {
        let cf = d & (1u64.wrapping_shl(cnt - 1));
        res = (d >> cnt) | fill.wrapping_shl((64u32).wrapping_sub(cnt));
        set_flag(e, F_CF, cf != 0);
        set_flag(e, F_ZF, res == 0);
        set_flag(e, F_SF, res & 0x8000_0000_0000_0000 != 0);
        set_flag(e, F_PF, parity((res & 0xff) as u8));
    }
    if cputype {
        set_flag(e, F_OF, xor2(res >> 62));
    } else {
        set_flag(e, F_OF, ((fill ^ (d >> 63)) & 1) != 0);
    }
    set_flag(e, F_AF, cputype);
    res
}

// ---------------------------------------------------------------------------
// DIV / IDIV (con #DE limpio: error |= ERR_DIVBY0, sin panic, sin señal)
// ---------------------------------------------------------------------------

fn div_flag_prelude(e: &mut Box64X64Emu, cputype: bool) {
    reset(e);
    set_flag(e, F_CF, false);
    set_flag(e, F_SF, false);
    set_flag(e, F_OF, false);
    if cputype {
        set_flag(e, F_AF, true);
        set_flag(e, F_ZF, false);
        set_flag(e, F_PF, false);
    } else {
        set_flag(e, F_AF, false);
        set_flag(e, F_ZF, true);
        set_flag(e, F_PF, true);
    }
}

fn idiv_flag_prelude(e: &mut Box64X64Emu, cputype: bool) {
    if cputype {
        check(e, cputype);
        set_flag(e, F_AF, true);
        set_flag(e, F_PF, false);
        set_flag(e, F_ZF, false);
        set_flag(e, F_SF, false);
    }
}

pub fn div8(e: &mut Box64X64Emu, s: u8, cputype: bool) {
    div_flag_prelude(e, cputype);
    if s == 0 {
        raise_div0(e);
        return;
    }
    let dvd = e.regs[0] as u16 as u32;
    let divisor = s as u32;
    let quot = dvd / divisor;
    if quot > 0xff {
        raise_div0(e);
        return;
    }
    set_al(e, quot as u8);
    set_ah(e, (dvd % divisor) as u8);
}

pub fn div16(e: &mut Box64X64Emu, s: u16, cputype: bool) {
    div_flag_prelude(e, cputype);
    if s == 0 {
        raise_div0(e);
        return;
    }
    let dvd = (((e.regs[2] as u32) & 0xffff) << 16) | (e.regs[0] as u32 & 0xffff);
    let divisor = s as u32;
    let quot = dvd / divisor;
    if quot > 0xffff {
        raise_div0(e);
        return;
    }
    set_ax(e, quot as u16);
    set_dx(e, (dvd % divisor) as u16);
}

pub fn div32(e: &mut Box64X64Emu, s: u32, cputype: bool) {
    div_flag_prelude(e, cputype);
    if s == 0 {
        raise_div0(e);
        return;
    }
    let dvd = ((e.regs[2] & 0xffff_ffff) << 32) | (e.regs[0] & 0xffff_ffff);
    let divisor = s as u64;
    let quot = dvd / divisor;
    if quot > 0xffff_ffff {
        raise_div0(e);
        return;
    }
    e.regs[0] = quot;
    e.regs[2] = dvd % divisor;
}

pub fn div64(e: &mut Box64X64Emu, s: u64, cputype: bool) {
    div_flag_prelude(e, cputype);
    if s == 0 {
        raise_div0(e);
        return;
    }
    let dvd = ((e.regs[2] as u128) << 64) | e.regs[0] as u128;
    let divisor = s as u128;
    let quot = dvd / divisor;
    if quot >> 64 != 0 {
        raise_div0(e);
        return;
    }
    e.regs[0] = quot as u64;
    e.regs[2] = (dvd % divisor) as u64;
}

pub fn idiv8(e: &mut Box64X64Emu, s: u8, cputype: bool) {
    idiv_flag_prelude(e, cputype);
    if s == 0 {
        raise_div0(e);
        return;
    }
    let dvd = e.regs[0] as u16 as i16 as i32;
    let divisor = s as i8 as i32;
    let quot = dvd / divisor;
    if quot as i8 as i32 != quot {
        raise_div0(e);
        return;
    }
    set_al(e, quot as i8 as u8);
    set_ah(e, (dvd % divisor) as i8 as u8);
}

pub fn idiv16(e: &mut Box64X64Emu, s: u16, cputype: bool) {
    idiv_flag_prelude(e, cputype);
    let dvd = ((((e.regs[2] as u32) & 0xffff) << 16) | (e.regs[0] as u32 & 0xffff)) as i32;
    let divisor = s as i16 as i32;
    if s == 0 || (dvd == i32::MIN && divisor == -1) {
        raise_div0(e);
        return;
    }
    let quot = dvd / divisor;
    if quot as i16 as i32 != quot {
        raise_div0(e);
        return;
    }
    set_ax(e, quot as u16);
    set_dx(e, (dvd % divisor) as u16);
}

pub fn idiv32(e: &mut Box64X64Emu, s: u32, cputype: bool) {
    idiv_flag_prelude(e, cputype);
    let dvd = (((e.regs[2] & 0xffff_ffff) << 32) | (e.regs[0] & 0xffff_ffff)) as i64;
    let divisor = s as i32 as i64;
    if s == 0 || (dvd == i64::MIN && divisor == -1) {
        raise_div0(e);
        return;
    }
    let quot = dvd / divisor;
    if quot as i32 as i64 != quot {
        raise_div0(e);
        return;
    }
    e.regs[0] = quot as u32 as u64;
    e.regs[2] = (dvd % divisor) as u32 as u64;
}

pub fn idiv64(e: &mut Box64X64Emu, s: u64, cputype: bool) {
    idiv_flag_prelude(e, cputype);
    let dvd = (((e.regs[2]) as u128) << 64) | e.regs[0] as u128;
    // Interpretar el par RDX:RAX como i128 con signo.
    let dvd = dvd as i128;
    let divisor = s as i64 as i128;
    if s == 0 || (dvd == i128::MIN && divisor == -1) {
        raise_div0(e);
        return;
    }
    let quot = dvd / divisor;
    if quot as i64 as i128 != quot {
        raise_div0(e);
        return;
    }
    e.regs[0] = quot as u64;
    e.regs[2] = (dvd % divisor) as u64;
}

// ---------------------------------------------------------------------------
// FFI (una envoltura por primitiva; cputype siempre explícito)
// ---------------------------------------------------------------------------

macro_rules! prim_ffi {
    ($ffi:ident, $imp:ident, $ret:ty, $($an:ident : $at:ty),+) => {
        #[no_mangle]
        pub unsafe extern "C" fn $ffi(emu: *mut Box64X64Emu, $($an: $at),+, cputype: c_int) -> $ret {
            if emu.is_null() {
                return Default::default();
            }
            // SAFETY: emu válido por contrato (hilo del emulador).
            unsafe { $imp(&mut *emu, $($an),+, cputype != 0) }
        }
    };
}

prim_ffi!(box64_rust_aaa16, aaa16, u16, d: u16);
prim_ffi!(box64_rust_aas16, aas16, u16, d: u16);
prim_ffi!(box64_rust_aad16, aad16, u16, d: u16, base: u8);
prim_ffi!(box64_rust_aam16, aam16, u16, d: u8, base: u8);
prim_ffi!(box64_rust_adc8, adc8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_adc16, adc16, u16, d: u16, s: u16);
prim_ffi!(box64_rust_adc32, adc32, u32, d: u32, s: u32);
prim_ffi!(box64_rust_adc64, adc64, u64, d: u64, s: u64);
prim_ffi!(box64_rust_cmp8, cmp8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_cmp16, cmp16, u16, d: u16, s: u16);
prim_ffi!(box64_rust_cmp32, cmp32, u32, d: u32, s: u32);
prim_ffi!(box64_rust_cmp64, cmp64, u64, d: u64, s: u64);
prim_ffi!(box64_rust_sbb8, sbb8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_sbb16, sbb16, u16, d: u16, s: u16);
prim_ffi!(box64_rust_sbb32, sbb32, u32, d: u32, s: u32);
prim_ffi!(box64_rust_sbb64, sbb64, u64, d: u64, s: u64);
prim_ffi!(box64_rust_daa8, daa8, u8, d: u8);
prim_ffi!(box64_rust_das8, das8, u8, d: u8);
prim_ffi!(box64_rust_test8, test8, (), d: u8, s: u8);
prim_ffi!(box64_rust_test16, test16, (), d: u16, s: u16);
prim_ffi!(box64_rust_test32, test32, (), d: u32, s: u32);
prim_ffi!(box64_rust_test64, test64, (), d: u64, s: u64);
prim_ffi!(box64_rust_rcl8, rcl8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_rcl16, rcl16, u16, d: u16, s: u8);
prim_ffi!(box64_rust_rcl32, rcl32, u32, d: u32, s: u8);
prim_ffi!(box64_rust_rcl64, rcl64, u64, d: u64, s: u8);
prim_ffi!(box64_rust_rcr8, rcr8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_rcr16, rcr16, u16, d: u16, s: u8);
prim_ffi!(box64_rust_rcr32, rcr32, u32, d: u32, s: u8);
prim_ffi!(box64_rust_rcr64, rcr64, u64, d: u64, s: u8);
prim_ffi!(box64_rust_rol8, rol8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_rol16, rol16, u16, d: u16, s: u8);
prim_ffi!(box64_rust_rol32, rol32, u32, d: u32, s: u8);
prim_ffi!(box64_rust_rol64, rol64, u64, d: u64, s: u8);
prim_ffi!(box64_rust_ror8, ror8, u8, d: u8, s: u8);
prim_ffi!(box64_rust_ror16, ror16, u16, d: u16, s: u8);
prim_ffi!(box64_rust_ror32, ror32, u32, d: u32, s: u8);
prim_ffi!(box64_rust_ror64, ror64, u64, d: u64, s: u8);
prim_ffi!(box64_rust_shld16, shld16, u16, d: u16, fill: u16, s: u8);
prim_ffi!(box64_rust_shld32, shld32, u32, d: u32, fill: u32, s: u8);
prim_ffi!(box64_rust_shld64, shld64, u64, d: u64, fill: u64, s: u8);
prim_ffi!(box64_rust_shrd16, shrd16, u16, d: u16, fill: u16, s: u8);
prim_ffi!(box64_rust_shrd32, shrd32, u32, d: u32, fill: u32, s: u8);
prim_ffi!(box64_rust_shrd64, shrd64, u64, d: u64, fill: u64, s: u8);
prim_ffi!(box64_rust_div8, div8, (), s: u8);
prim_ffi!(box64_rust_div16, div16, (), s: u16);
prim_ffi!(box64_rust_div32, div32, (), s: u32);
prim_ffi!(box64_rust_div64, div64, (), s: u64);
prim_ffi!(box64_rust_idiv8, idiv8, (), s: u8);
prim_ffi!(box64_rust_idiv16, idiv16, (), s: u16);
prim_ffi!(box64_rust_idiv32, idiv32, (), s: u32);
prim_ffi!(box64_rust_idiv64, idiv64, (), s: u64);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emu::{D_ADD8, F_AF, F_CF, F_OF, F_PF, F_SF, F_ZF};

    fn has(e: &Box64X64Emu, f: u64) -> bool {
        e.eflags & f != 0
    }
    fn fresh(cf: bool) -> Box64X64Emu {
        let mut e = Box64X64Emu::default();
        if cf {
            e.eflags = F_CF;
        }
        e
    }

    #[test]
    fn adc_cadena_de_acarreos() {
        // 0xff + 0 + CF = 0 con CF fuera y ZF
        let mut e = fresh(true);
        assert_eq!(adc8(&mut e, 0xff, 0, false), 0);
        assert!(has(&e, F_CF) && has(&e, F_ZF));
        // adc64 con acarreo en cadena: MAX + 0 + 1 = 0, CF=1
        let mut e = fresh(true);
        assert_eq!(adc64(&mut e, u64::MAX, 0, false), 0);
        assert!(has(&e, F_CF) && has(&e, F_ZF) && has(&e, F_PF));
        // adc32: 0x7fffffff + 1 + 0 = 0x80000000 -> OF=1 SF=1
        let mut e = fresh(false);
        assert_eq!(adc32(&mut e, 0x7fff_ffff, 1, false), 0x8000_0000);
        assert!(has(&e, F_OF) && has(&e, F_SF) && !has(&e, F_CF));
    }

    #[test]
    fn cmp_y_sbb_devuelven_d_y_fijan_borrow() {
        let mut e = fresh(false);
        assert_eq!(cmp8(&mut e, 0, 1, false), 0); // devuelve d intacto
        assert!(has(&e, F_CF) && has(&e, F_SF) && has(&e, F_PF));
        assert_eq!(e.df, 0);
        // sbb8: 5 - 3 - CF(1) = 1 sin borrow final
        let mut e = fresh(true);
        assert_eq!(sbb8(&mut e, 5, 3, false), 1);
        assert!(!has(&e, F_CF));
        // sbb64: 0 - 0 - 1 = MAX con CF
        let mut e = fresh(true);
        assert_eq!(sbb64(&mut e, 0, 0, false), u64::MAX);
        assert!(has(&e, F_CF) && has(&e, F_SF));
    }

    #[test]
    fn rcl_rcr_a_traves_del_acarreo() {
        // RCL8: 0x80 rol-through-carry x1 con CF=1 -> entra 1 por abajo: 0x01, CF sale=1
        let mut e = fresh(true);
        assert_eq!(rcl8(&mut e, 0x80, 1, false), 0x01);
        assert!(has(&e, F_CF));
        // RCL8 x9 (mod 9 = 0 con s=9): identidad salvo OF si cputype
        let mut e = fresh(false);
        assert_eq!(rcl8(&mut e, 0x55, 9, false), 0x55);
        assert!(!has(&e, F_CF));
        // RCR8: 0x01 rcr x1 con CF=1 -> 0x80 (CF entra por arriba), CF sale = bit0 viejo = 1
        let mut e = fresh(true);
        assert_eq!(rcr8(&mut e, 0x01, 1, false), 0x80);
        assert!(has(&e, F_CF));
        // RCL64: MAX rcl x1 CF=0 -> MAX-1 (entra 0 por abajo), CF=1
        let mut e = fresh(false);
        assert_eq!(rcl64(&mut e, u64::MAX, 1, false), u64::MAX - 1);
        assert!(has(&e, F_CF));
        // RCR64: 1 rcr x64-> (s&0x3f=0) identidad sin tocar CF
        let mut e = fresh(true);
        assert_eq!(rcr64(&mut e, 1, 64, false), 1);
        assert!(has(&e, F_CF));
    }

    #[test]
    fn rol_ror_y_shld_shrd() {
        let mut e = fresh(false);
        assert_eq!(rol32(&mut e, 0x8000_0000, 1, false), 1);
        assert!(has(&e, F_CF));
        let mut e = fresh(false);
        assert_eq!(ror32(&mut e, 1, 1, false), 0x8000_0000);
        assert!(has(&e, F_CF));
        // rol con s=0: no toca flags ni resuelve diferidas
        let mut e = fresh(true);
        e.df = D_ADD8;
        assert_eq!(rol8(&mut e, 0x12, 0, false), 0x12);
        assert_eq!(e.df, D_ADD8);
        // SHLD32: 1 << 4 | fill(0x8000..) >> 28
        let mut e = fresh(false);
        assert_eq!(shld32(&mut e, 1, 0x8000_0000, 4, false), 0x18);
        // SHRD64: d=0, fill=1, cnt=63 -> (0>>63) | (1 << 1) = 2
        let mut e = fresh(false);
        assert_eq!(shrd64(&mut e, 0, 1, 63, false), 2);
    }

    #[test]
    fn check_flags_previo_se_resuelve() {
        // df pendiente (add8: 0x7f+1) + adc8: primero se materializan las
        // flags de la suma diferida (CF=0) y luego adc usa ese CF.
        let mut e = fresh(false);
        e.df = D_ADD8;
        e.op1 = 0x7f;
        e.op2 = 1;
        e.res = 0x80;
        // adc8(0xff, 0) con CF resuelto a 0 -> 0xff sin acarreo fuera
        assert_eq!(adc8(&mut e, 0xff, 0, false), 0xff);
        assert!(!has(&e, F_CF));
    }

    #[test]
    fn div_y_idiv_normales() {
        // DIV8: AX=0x0105 (261) / 5 -> AL=52, AH=1
        let mut e = fresh(false);
        e.regs[0] = 0x0105;
        div8(&mut e, 5, false);
        assert_eq!(e.error, 0);
        assert_eq!(e.regs[0] & 0xff, 52);
        assert_eq!((e.regs[0] >> 8) & 0xff, 1);
        // DIV64 extendida RDX:RAX = 2^64 / 2 -> RAX=2^63, RDX=0
        let mut e = fresh(false);
        e.regs[2] = 1; // RDX=1 -> dvd = 2^64
        e.regs[0] = 0;
        div64(&mut e, 2, false);
        assert_eq!(e.regs[0], 0x8000_0000_0000_0000);
        assert_eq!(e.regs[2], 0);
        // IDIV64: -2^64 / 2 = -2^63 en RAX
        let mut e = fresh(false);
        e.regs[2] = u64::MAX; // dvd = -2^64 como i128
        e.regs[0] = 0;
        idiv64(&mut e, 2, false);
        assert_eq!(e.error, 0);
        assert_eq!(e.regs[0], 0x8000_0000_0000_0000);
    }

    #[test]
    fn div0_y_overflow_son_de_limpio() {
        // div8 por cero: error fijado, registros intactos, flags de preludio puestas
        let mut e = fresh(false);
        e.regs[0] = 0x1234;
        div8(&mut e, 0, false);
        assert_eq!(e.error, ERR_DIVBY0);
        assert_eq!(e.regs[0], 0x1234);
        assert!(has(&e, F_ZF) && has(&e, F_PF) && !has(&e, F_AF));
        // div8 cociente overflow: 0xffff / 1 = 0xffff > 0xff
        let mut e = fresh(false);
        e.regs[0] = 0xffff;
        div8(&mut e, 1, false);
        assert_eq!(e.error, ERR_DIVBY0);
        assert_eq!(e.regs[0], 0xffff);
        // idiv8 overflow: -32768 / -1 = 32768 no cabe en i8
        let mut e = fresh(false);
        e.regs[0] = 0x8000;
        idiv8(&mut e, 0xff, false);
        assert_eq!(e.error, ERR_DIVBY0);
        // idiv32 dvd=INT64_MIN / -1 precheck sin panic
        let mut e = fresh(false);
        e.regs[2] = 0x8000_0000;
        e.regs[0] = 0;
        idiv32(&mut e, 0xffff_ffff, false);
        assert_eq!(e.error, ERR_DIVBY0);
        // div64 overflow: (2^64-1 <<64 | 0) / 1 -> quot no cabe en 64
        let mut e = fresh(false);
        e.regs[2] = u64::MAX;
        e.regs[0] = 0;
        div64(&mut e, 1, false);
        assert_eq!(e.error, ERR_DIVBY0);
        assert_eq!(e.regs[2], u64::MAX);
    }

    #[test]
    fn bcd_aaa_daa() {
        // AAA: AL=0x0b -> ajusta: 0x0b+6+0x100 = 0x111 & 0xff0f = 0x101? (& 0xFF0F = 0x101)
        let mut e = fresh(false);
        let r = aaa16(&mut e, 0x000b, false);
        assert_eq!(r, 0x0101);
        assert!(has(&e, F_CF) && has(&e, F_AF));
        // DAA: AL=0x9b con AF=0,CF=0: (0xb>9) -> +6 = 0xa1; 0x9b>0x99 -> +0x60 = 0x101 -> 0x01, CF=1
        let mut e = fresh(false);
        assert_eq!(daa8(&mut e, 0x9b, false), 0x01);
        assert!(has(&e, F_AF) && has(&e, F_CF));
    }

    #[test]
    fn test_fija_flags_sin_df() {
        let mut e = fresh(false);
        e.df = D_ADD8; // RESET lo descarta
        test32(&mut e, 0xf0f0, 0x0f0f, false);
        assert_eq!(e.df, 0);
        assert!(has(&e, F_ZF) && has(&e, F_PF) && !has(&e, F_CF | F_OF | F_AF | F_SF));
    }
}
