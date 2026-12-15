// SPDX-License-Identifier: MIT
//! Fase 6.4 — núcleo SIMD SSE2/SSSE3/SSE4.1 (familias de `x64run660f.c`
//! y los equivalentes PS de `x64run0f.c`).
//!
//! Modelo: el llamante C resuelve operandos (`GetEX`/`GetGX`, memoria
//! incluida) y cruza la frontera FFI **una sola vez por instrucción** con
//! punteros al destino XMM (128 bits bajos; en SSE puro se preservan los
//! 128 altos de YMM, que aquí ni se tocan) y a la fuente. Dentro, se
//! trabaja sobre copias ` [u8;16]`: eso hace la semántica con
//! `dest == src` equivalente a los bucles seguros de C, salvo los
//! shortcuts históricos de PHADD/PHSUB/PACK* con `GX==EX` (duplicar el
//! qword bajo), que se replican a propósito por paridad.
//!
//! FP: la canonización NaN de Box64 se reproduce bit a bit (quiet bit en
//! operandos NaN de entrada, bit de signo si el resultado es NaN), y
//! MIN/MAX devuelven el *segundo* operando si cualquiera es NaN
//! (`if a < b { a } else { b }` de x86), no el `f32::minimum` de Rust.
//! El redondeo lo fija C con `mxcsr_setround` antes de llamar.

use core::ffi::c_void;

pub const BOX64_SSE2_OP_PMOVSXBW: u32 = 1;
pub const BOX64_SSE2_OP_PMOVZXBW: u32 = 2;
pub const BOX64_SSE2_OP_PMOVSXWD: u32 = 3;
pub const BOX64_SSE2_OP_PMOVZXWD: u32 = 4;
pub const BOX64_SSE2_OP_PMOVSXDQ: u32 = 5;
pub const BOX64_SSE2_OP_PMOVZXDQ: u32 = 6;
pub const BOX64_SSE2_OP_PMOVSXBD: u32 = 7;
pub const BOX64_SSE2_OP_PMOVZXBD: u32 = 8;
pub const BOX64_SSE2_OP_PMOVSXWQ: u32 = 9;
pub const BOX64_SSE2_OP_PMOVZXWQ: u32 = 10;
pub const BOX64_SSE2_OP_PMOVSXBQ: u32 = 11;
pub const BOX64_SSE2_OP_PMOVZXBQ: u32 = 12;
pub const BOX64_SSE2_OP_AND: u32 = 13;
pub const BOX64_SSE2_OP_OR: u32 = 14;
pub const BOX64_SSE2_OP_XOR: u32 = 15;
pub const BOX64_SSE2_OP_ANDN: u32 = 16;
pub const BOX64_SSE2_OP_ADDPD: u32 = 17;
pub const BOX64_SSE2_OP_SUBPD: u32 = 18;
pub const BOX64_SSE2_OP_MULPD: u32 = 19;
pub const BOX64_SSE2_OP_DIVPD: u32 = 20;
pub const BOX64_SSE2_OP_MINPD: u32 = 21;
pub const BOX64_SSE2_OP_MAXPD: u32 = 22;
pub const BOX64_SSE2_OP_ADDPS: u32 = 23;
pub const BOX64_SSE2_OP_SUBPS: u32 = 24;
pub const BOX64_SSE2_OP_MULPS: u32 = 25;
pub const BOX64_SSE2_OP_DIVPS: u32 = 26;
pub const BOX64_SSE2_OP_MINPS: u32 = 27;
pub const BOX64_SSE2_OP_MAXPS: u32 = 28;
pub const BOX64_SSE2_OP_PADDB: u32 = 29;
pub const BOX64_SSE2_OP_PADDW: u32 = 30;
pub const BOX64_SSE2_OP_PADDD: u32 = 31;
pub const BOX64_SSE2_OP_PADDQ: u32 = 32;
pub const BOX64_SSE2_OP_PSUBB: u32 = 33;
pub const BOX64_SSE2_OP_PSUBW: u32 = 34;
pub const BOX64_SSE2_OP_PSUBD: u32 = 35;
pub const BOX64_SSE2_OP_PSUBQ: u32 = 36;
pub const BOX64_SSE2_OP_PADDSB: u32 = 37;
pub const BOX64_SSE2_OP_PADDSW: u32 = 38;
pub const BOX64_SSE2_OP_PADDUSB: u32 = 39;
pub const BOX64_SSE2_OP_PADDUSW: u32 = 40;
pub const BOX64_SSE2_OP_PSUBSB: u32 = 41;
pub const BOX64_SSE2_OP_PSUBSW: u32 = 42;
pub const BOX64_SSE2_OP_PSUBUSB: u32 = 43;
pub const BOX64_SSE2_OP_PSUBUSW: u32 = 44;
pub const BOX64_SSE2_OP_PMINUB: u32 = 45;
pub const BOX64_SSE2_OP_PMAXUB: u32 = 46;
pub const BOX64_SSE2_OP_PMINSW: u32 = 47;
pub const BOX64_SSE2_OP_PMAXSW: u32 = 48;
pub const BOX64_SSE2_OP_PMINSB: u32 = 49;
pub const BOX64_SSE2_OP_PMAXSB: u32 = 50;
pub const BOX64_SSE2_OP_PMINSD: u32 = 51;
pub const BOX64_SSE2_OP_PMAXSD: u32 = 52;
pub const BOX64_SSE2_OP_PMINUW: u32 = 53;
pub const BOX64_SSE2_OP_PMAXUW: u32 = 54;
pub const BOX64_SSE2_OP_PMINUD: u32 = 55;
pub const BOX64_SSE2_OP_PMAXUD: u32 = 56;
pub const BOX64_SSE2_OP_PCMPEQB: u32 = 57;
pub const BOX64_SSE2_OP_PCMPEQW: u32 = 58;
pub const BOX64_SSE2_OP_PCMPEQD: u32 = 59;
pub const BOX64_SSE2_OP_PCMPEQQ: u32 = 60;
pub const BOX64_SSE2_OP_PCMPGTB: u32 = 61;
pub const BOX64_SSE2_OP_PCMPGTW: u32 = 62;
pub const BOX64_SSE2_OP_PCMPGTD: u32 = 63;
pub const BOX64_SSE2_OP_PCMPGTQ: u32 = 64;
pub const BOX64_SSE2_OP_PMULLW: u32 = 65;
pub const BOX64_SSE2_OP_PMULHW: u32 = 66;
pub const BOX64_SSE2_OP_PMULHUW: u32 = 67;
pub const BOX64_SSE2_OP_PMULUDQ: u32 = 68;
pub const BOX64_SSE2_OP_PMULDQ: u32 = 69;
pub const BOX64_SSE2_OP_PMULLD: u32 = 70;
pub const BOX64_SSE2_OP_PMADDWD: u32 = 71;
pub const BOX64_SSE2_OP_PMADDUBSW: u32 = 72;
pub const BOX64_SSE2_OP_PMULHRSW: u32 = 73;
pub const BOX64_SSE2_OP_PAVGB: u32 = 74;
pub const BOX64_SSE2_OP_PAVGW: u32 = 75;
pub const BOX64_SSE2_OP_PSADBW: u32 = 76;
pub const BOX64_SSE2_OP_PACKSSWB: u32 = 77;
pub const BOX64_SSE2_OP_PACKUSWB: u32 = 78;
pub const BOX64_SSE2_OP_PACKSSDW: u32 = 79;
pub const BOX64_SSE2_OP_PACKUSDW: u32 = 80;
pub const BOX64_SSE2_OP_PUNPCKLBW: u32 = 81;
pub const BOX64_SSE2_OP_PUNPCKLWD: u32 = 82;
pub const BOX64_SSE2_OP_PUNPCKLDQ: u32 = 83;
pub const BOX64_SSE2_OP_PUNPCKLQDQ: u32 = 84;
pub const BOX64_SSE2_OP_PUNPCKHBW: u32 = 85;
pub const BOX64_SSE2_OP_PUNPCKHWD: u32 = 86;
pub const BOX64_SSE2_OP_PUNPCKHDQ: u32 = 87;
pub const BOX64_SSE2_OP_PUNPCKHQDQ: u32 = 88;
pub const BOX64_SSE2_OP_PSHUFD: u32 = 89;
pub const BOX64_SSE2_OP_PSHUFHW: u32 = 90;
pub const BOX64_SSE2_OP_PSHUFLW: u32 = 91;
pub const BOX64_SSE2_OP_PSHUFB: u32 = 92;
pub const BOX64_SSE2_OP_PSRLW_XMM: u32 = 93;
pub const BOX64_SSE2_OP_PSRLD_XMM: u32 = 94;
pub const BOX64_SSE2_OP_PSRLQ_XMM: u32 = 95;
pub const BOX64_SSE2_OP_PSRAW_XMM: u32 = 96;
pub const BOX64_SSE2_OP_PSRAD_XMM: u32 = 97;
pub const BOX64_SSE2_OP_PSLLW_XMM: u32 = 98;
pub const BOX64_SSE2_OP_PSLLD_XMM: u32 = 99;
pub const BOX64_SSE2_OP_PSLLQ_XMM: u32 = 100;
pub const BOX64_SSE2_OP_PSIGNB: u32 = 101;
pub const BOX64_SSE2_OP_PSIGNW: u32 = 102;
pub const BOX64_SSE2_OP_PSIGND: u32 = 103;
pub const BOX64_SSE2_OP_PABSB: u32 = 104;
pub const BOX64_SSE2_OP_PABSW: u32 = 105;
pub const BOX64_SSE2_OP_PABSD: u32 = 106;
pub const BOX64_SSE2_OP_PHADDW: u32 = 107;
pub const BOX64_SSE2_OP_PHADDD: u32 = 108;
pub const BOX64_SSE2_OP_PHADDSW: u32 = 109;
pub const BOX64_SSE2_OP_PHSUBW: u32 = 110;
pub const BOX64_SSE2_OP_PHSUBD: u32 = 111;
pub const BOX64_SSE2_OP_PHSUBSW: u32 = 112;

fn get_w(b: &[u8; 16], i: usize) -> u16 {
    u16::from_le_bytes([b[2 * i], b[2 * i + 1]])
}
fn get_dw(b: &[u8; 16], i: usize) -> u32 {
    u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
}
fn get_q(b: &[u8; 16], i: usize) -> u64 {
    u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap())
}
fn set_w(b: &mut [u8; 16], i: usize, v: u16) {
    b[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes());
}
fn set_dw(b: &mut [u8; 16], i: usize, v: u32) {
    b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
}
fn set_q(b: &mut [u8; 16], i: usize, v: u64) {
    b[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
}

fn sat_i16_to_i8(v: i32) -> u8 {
    v.clamp(-128, 127) as i8 as u8
}
fn sat_i32_to_i16(v: i32) -> u16 {
    v.clamp(-32768, 32767) as i16 as u16
}
fn sat_u16_to_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}
fn sat_i32_to_u16(v: i32) -> u16 {
    v.clamp(0, 65535) as u16
}

/// Bytes a leer de la fuente según la op (PMOVSX/ZX leen menos de 16).
fn src_len(op: u32) -> usize {
    match op {
        BOX64_SSE2_OP_PMOVSXBW | BOX64_SSE2_OP_PMOVZXBW | BOX64_SSE2_OP_PMOVSXWD
        | BOX64_SSE2_OP_PMOVZXWD | BOX64_SSE2_OP_PMOVSXDQ | BOX64_SSE2_OP_PMOVZXDQ => 8,
        BOX64_SSE2_OP_PMOVSXBD | BOX64_SSE2_OP_PMOVZXBD | BOX64_SSE2_OP_PMOVSXWQ
        | BOX64_SSE2_OP_PMOVZXWQ => 4,
        BOX64_SSE2_OP_PMOVSXBQ | BOX64_SSE2_OP_PMOVZXBQ => 2,
        _ => 16,
    }
}

/// Núcleo puro: `dst` (snapshot del destino) y `src` (snapshot de la
/// fuente, ya recortada a `src_len(op)` bytes con ceros detrás).
pub fn sse2_binop(dst: &mut [u8; 16], src: &[u8; 16], op: u32, imm: u8, alias: bool) {
    let d = *dst;
    let s = *src;
    let mut r = [0u8; 16];
    match op {
        BOX64_SSE2_OP_AND => {
            for i in 0..16 {
                r[i] = d[i] & s[i];
            }
        }
        BOX64_SSE2_OP_OR => {
            for i in 0..16 {
                r[i] = d[i] | s[i];
            }
        }
        BOX64_SSE2_OP_XOR => {
            for i in 0..16 {
                r[i] = d[i] ^ s[i];
            }
        }
        BOX64_SSE2_OP_ANDN => {
            for i in 0..16 {
                r[i] = (!d[i]) & s[i];
            }
        }
        BOX64_SSE2_OP_ADDPD => fp_pd(&mut r, &d, &s, FpKind::Add),
        BOX64_SSE2_OP_SUBPD => fp_pd(&mut r, &d, &s, FpKind::Sub),
        BOX64_SSE2_OP_MULPD => fp_pd(&mut r, &d, &s, FpKind::Mul),
        BOX64_SSE2_OP_DIVPD => fp_pd(&mut r, &d, &s, FpKind::Div),
        BOX64_SSE2_OP_MINPD => fp_minmax_pd(&mut r, &d, &s, true),
        BOX64_SSE2_OP_MAXPD => fp_minmax_pd(&mut r, &d, &s, false),
        BOX64_SSE2_OP_ADDPS => fp_ps(&mut r, &d, &s, FpKind::Add),
        BOX64_SSE2_OP_SUBPS => fp_ps(&mut r, &d, &s, FpKind::Sub),
        BOX64_SSE2_OP_MULPS => fp_ps(&mut r, &d, &s, FpKind::Mul),
        BOX64_SSE2_OP_DIVPS => fp_ps(&mut r, &d, &s, FpKind::Div),
        BOX64_SSE2_OP_MINPS => fp_minmax_ps(&mut r, &d, &s, true),
        BOX64_SSE2_OP_MAXPS => fp_minmax_ps(&mut r, &d, &s, false),
        BOX64_SSE2_OP_PADDB => {
            for i in 0..16 {
                r[i] = d[i].wrapping_add(s[i]);
            }
        }
        BOX64_SSE2_OP_PADDW => {
            for i in 0..8 {
                set_w(&mut r, i, get_w(&d, i).wrapping_add(get_w(&s, i)));
            }
        }
        BOX64_SSE2_OP_PADDD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_dw(&d, i).wrapping_add(get_dw(&s, i)));
            }
        }
        BOX64_SSE2_OP_PADDQ => {
            for i in 0..2 {
                set_q(&mut r, i, get_q(&d, i).wrapping_add(get_q(&s, i)));
            }
        }
        BOX64_SSE2_OP_PSUBB => {
            for i in 0..16 {
                r[i] = d[i].wrapping_sub(s[i]);
            }
        }
        BOX64_SSE2_OP_PSUBW => {
            for i in 0..8 {
                set_w(&mut r, i, get_w(&d, i).wrapping_sub(get_w(&s, i)));
            }
        }
        BOX64_SSE2_OP_PSUBD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_dw(&d, i).wrapping_sub(get_dw(&s, i)));
            }
        }
        BOX64_SSE2_OP_PSUBQ => {
            for i in 0..2 {
                set_q(&mut r, i, get_q(&d, i).wrapping_sub(get_q(&s, i)));
            }
        }
        BOX64_SSE2_OP_PADDSB => {
            for i in 0..16 {
                r[i] = sat_i16_to_i8(d[i] as i8 as i32 + s[i] as i8 as i32);
            }
        }
        BOX64_SSE2_OP_PADDSW => {
            for i in 0..8 {
                set_w(
                    &mut r,
                    i,
                    sat_i32_to_i16(get_w(&d, i) as i16 as i32 + get_w(&s, i) as i16 as i32),
                );
            }
        }
        BOX64_SSE2_OP_PADDUSB => {
            for i in 0..16 {
                r[i] = sat_u16_to_u8(d[i] as i32 + s[i] as i32);
            }
        }
        BOX64_SSE2_OP_PADDUSW => {
            for i in 0..8 {
                set_w(
                    &mut r,
                    i,
                    sat_i32_to_u16(get_w(&d, i) as i32 + get_w(&s, i) as i32),
                );
            }
        }
        BOX64_SSE2_OP_PSUBSB => {
            for i in 0..16 {
                r[i] = sat_i16_to_i8(d[i] as i8 as i32 - s[i] as i8 as i32);
            }
        }
        BOX64_SSE2_OP_PSUBSW => {
            for i in 0..8 {
                set_w(
                    &mut r,
                    i,
                    sat_i32_to_i16(get_w(&d, i) as i16 as i32 - get_w(&s, i) as i16 as i32),
                );
            }
        }
        BOX64_SSE2_OP_PSUBUSB => {
            for i in 0..16 {
                r[i] = sat_u16_to_u8(d[i] as i32 - s[i] as i32);
            }
        }
        BOX64_SSE2_OP_PSUBUSW => {
            for i in 0..8 {
                set_w(
                    &mut r,
                    i,
                    sat_i32_to_u16(get_w(&d, i) as i32 - get_w(&s, i) as i32),
                );
            }
        }
        BOX64_SSE2_OP_PMINUB => {
            for i in 0..16 {
                r[i] = d[i].min(s[i]);
            }
        }
        BOX64_SSE2_OP_PMAXUB => {
            for i in 0..16 {
                r[i] = d[i].max(s[i]);
            }
        }
        BOX64_SSE2_OP_PMINSW => {
            for i in 0..8 {
                let (a, b) = (get_w(&d, i) as i16, get_w(&s, i) as i16);
                set_w(&mut r, i, a.min(b) as u16);
            }
        }
        BOX64_SSE2_OP_PMAXSW => {
            for i in 0..8 {
                let (a, b) = (get_w(&d, i) as i16, get_w(&s, i) as i16);
                set_w(&mut r, i, a.max(b) as u16);
            }
        }
        BOX64_SSE2_OP_PMINSB => {
            for i in 0..16 {
                r[i] = (d[i] as i8).min(s[i] as i8) as u8;
            }
        }
        BOX64_SSE2_OP_PMAXSB => {
            for i in 0..16 {
                r[i] = (d[i] as i8).max(s[i] as i8) as u8;
            }
        }
        BOX64_SSE2_OP_PMINSD => {
            for i in 0..4 {
                let (a, b) = (get_dw(&d, i) as i32, get_dw(&s, i) as i32);
                set_dw(&mut r, i, a.min(b) as u32);
            }
        }
        BOX64_SSE2_OP_PMAXSD => {
            for i in 0..4 {
                let (a, b) = (get_dw(&d, i) as i32, get_dw(&s, i) as i32);
                set_dw(&mut r, i, a.max(b) as u32);
            }
        }
        BOX64_SSE2_OP_PMINUW => {
            for i in 0..8 {
                set_w(&mut r, i, get_w(&d, i).min(get_w(&s, i)));
            }
        }
        BOX64_SSE2_OP_PMAXUW => {
            for i in 0..8 {
                set_w(&mut r, i, get_w(&d, i).max(get_w(&s, i)));
            }
        }
        BOX64_SSE2_OP_PMINUD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_dw(&d, i).min(get_dw(&s, i)));
            }
        }
        BOX64_SSE2_OP_PMAXUD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_dw(&d, i).max(get_dw(&s, i)));
            }
        }
        BOX64_SSE2_OP_PCMPEQB => {
            for i in 0..16 {
                r[i] = if d[i] == s[i] { 0xff } else { 0 };
            }
        }
        BOX64_SSE2_OP_PCMPEQW => {
            for i in 0..8 {
                set_w(&mut r, i, if get_w(&d, i) == get_w(&s, i) { 0xffff } else { 0 });
            }
        }
        BOX64_SSE2_OP_PCMPEQD => {
            for i in 0..4 {
                set_dw(&mut r, i, if get_dw(&d, i) == get_dw(&s, i) { 0xffff_ffff } else { 0 });
            }
        }
        BOX64_SSE2_OP_PCMPEQQ => {
            for i in 0..2 {
                set_q(&mut r, i, if get_q(&d, i) == get_q(&s, i) { u64::MAX } else { 0 });
            }
        }
        BOX64_SSE2_OP_PCMPGTB => {
            for i in 0..16 {
                r[i] = if (d[i] as i8) > (s[i] as i8) { 0xff } else { 0 };
            }
        }
        BOX64_SSE2_OP_PCMPGTW => {
            for i in 0..8 {
                set_w(&mut r, i, if (get_w(&d, i) as i16) > (get_w(&s, i) as i16) { 0xffff } else { 0 });
            }
        }
        BOX64_SSE2_OP_PCMPGTD => {
            for i in 0..4 {
                set_dw(&mut r, i, if (get_dw(&d, i) as i32) > (get_dw(&s, i) as i32) { 0xffff_ffff } else { 0 });
            }
        }
        BOX64_SSE2_OP_PCMPGTQ => {
            for i in 0..2 {
                set_q(&mut r, i, if (get_q(&d, i) as i64) > (get_q(&s, i) as i64) { u64::MAX } else { 0 });
            }
        }
        BOX64_SSE2_OP_PMULLW => {
            for i in 0..8 {
                let v = (get_w(&d, i) as i16 as i32) * (get_w(&s, i) as i16 as i32);
                set_w(&mut r, i, v as u16);
            }
        }
        BOX64_SSE2_OP_PMULHW => {
            for i in 0..8 {
                let v = (get_w(&d, i) as i16 as i32) * (get_w(&s, i) as i16 as i32);
                set_w(&mut r, i, (v >> 16) as u16);
            }
        }
        BOX64_SSE2_OP_PMULHUW => {
            for i in 0..8 {
                let v = (get_w(&d, i) as u32) * (get_w(&s, i) as u32);
                set_w(&mut r, i, (v >> 16) as u16);
            }
        }
        BOX64_SSE2_OP_PMULUDQ => {
            set_q(&mut r, 0, (get_dw(&d, 0) as u64) * (get_dw(&s, 0) as u64));
            set_q(&mut r, 1, (get_dw(&d, 2) as u64) * (get_dw(&s, 2) as u64));
        }
        BOX64_SSE2_OP_PMULDQ => {
            set_q(&mut r, 0, ((get_dw(&d, 0) as i32 as i64) * (get_dw(&s, 0) as i32 as i64)) as u64);
            set_q(&mut r, 1, ((get_dw(&d, 2) as i32 as i64) * (get_dw(&s, 2) as i32 as i64)) as u64);
        }
        BOX64_SSE2_OP_PMULLD => {
            for i in 0..4 {
                set_dw(&mut r, i, (get_dw(&d, i) as i32).wrapping_mul(get_dw(&s, i) as i32) as u32);
            }
        }
        BOX64_SSE2_OP_PMADDWD => {
            for i in 0..4 {
                let a = (get_w(&d, 2 * i) as i16 as i32) * (get_w(&s, 2 * i) as i16 as i32);
                let b = (get_w(&d, 2 * i + 1) as i16 as i32) * (get_w(&s, 2 * i + 1) as i16 as i32);
                set_dw(&mut r, i, a.wrapping_add(b) as u32);
            }
        }
        BOX64_SSE2_OP_PMADDUBSW => {
            // ubx * sb emparejados, saturación a i16 (como C).
            for i in 0..8 {
                let a = (d[2 * i] as i32) * (s[2 * i] as i8 as i32);
                let b = (d[2 * i + 1] as i32) * (s[2 * i + 1] as i8 as i32);
                set_w(&mut r, i, sat_i32_to_i16(a.wrapping_add(b)));
            }
        }
        BOX64_SSE2_OP_PMULHRSW => {
            for i in 0..8 {
                let v = (get_w(&d, i) as i16 as i32) * (get_w(&s, i) as i16 as i32);
                let out = ((v >> 14) + 1) >> 1;
                set_w(&mut r, i, out as u16);
            }
        }
        BOX64_SSE2_OP_PAVGB => {
            for i in 0..16 {
                r[i] = ((d[i] as u32 + s[i] as u32 + 1) >> 1) as u8;
            }
        }
        BOX64_SSE2_OP_PAVGW => {
            for i in 0..8 {
                set_w(&mut r, i, ((get_w(&d, i) as u32 + get_w(&s, i) as u32 + 1) >> 1) as u16);
            }
        }
        BOX64_SSE2_OP_PSADBW => {
            let mut lo: u64 = 0;
            let mut hi: u64 = 0;
            for i in 0..8 {
                lo += (d[i] as i32 - s[i] as i32).unsigned_abs() as u64;
                hi += (d[8 + i] as i32 - s[8 + i] as i32).unsigned_abs() as u64;
            }
            set_q(&mut r, 0, lo);
            set_q(&mut r, 1, hi);
        }
        BOX64_SSE2_OP_PACKSSWB | BOX64_SSE2_OP_PACKUSWB => {
            let signed = op == BOX64_SSE2_OP_PACKSSWB;
            for i in 0..8 {
                let a = get_w(&d, i) as i16 as i32;
                let b = get_w(&s, i) as i16 as i32;
                r[i] = if signed { sat_i16_to_i8(a) } else { sat_u16_to_u8(a) };
                r[8 + i] = if signed { sat_i16_to_i8(b) } else { sat_u16_to_u8(b) };
            }
            if alias {
                // Shortcut de C (GX==EX): q1 = q0 tras empaquetar la mitad baja.
                let low: [u8; 8] = r[0..8].try_into().unwrap();
                r[8..16].copy_from_slice(&low);
            }
        }
        BOX64_SSE2_OP_PACKSSDW => {
            for i in 0..4 {
                set_w(&mut r, i, sat_i32_to_i16(get_dw(&d, i) as i32));
                set_w(&mut r, 4 + i, sat_i32_to_i16(get_dw(&s, i) as i32));
            }
            if alias {
                let low: [u8; 8] = r[0..8].try_into().unwrap();
                r[8..16].copy_from_slice(&low);
            }
        }
        BOX64_SSE2_OP_PACKUSDW => {
            for i in 0..4 {
                set_w(&mut r, i, sat_i32_to_u16(get_dw(&d, i) as i32));
                set_w(&mut r, 4 + i, sat_i32_to_u16(get_dw(&s, i) as i32));
            }
            if alias {
                let low: [u8; 8] = r[0..8].try_into().unwrap();
                r[8..16].copy_from_slice(&low);
            }
        }
        BOX64_SSE2_OP_PUNPCKLBW => {
            for i in 0..8 {
                r[2 * i] = d[i];
                r[2 * i + 1] = s[i];
            }
        }
        BOX64_SSE2_OP_PUNPCKLWD => {
            for i in 0..4 {
                set_w(&mut r, 2 * i, get_w(&d, i));
                set_w(&mut r, 2 * i + 1, get_w(&s, i));
            }
        }
        BOX64_SSE2_OP_PUNPCKLDQ => {
            set_dw(&mut r, 0, get_dw(&d, 0));
            set_dw(&mut r, 1, get_dw(&s, 0));
            set_dw(&mut r, 2, get_dw(&d, 1));
            set_dw(&mut r, 3, get_dw(&s, 1));
        }
        BOX64_SSE2_OP_PUNPCKLQDQ => {
            set_q(&mut r, 0, get_q(&d, 0));
            set_q(&mut r, 1, get_q(&s, 0));
        }
        BOX64_SSE2_OP_PUNPCKHBW => {
            for i in 0..8 {
                r[2 * i] = d[8 + i];
                r[2 * i + 1] = s[8 + i];
            }
        }
        BOX64_SSE2_OP_PUNPCKHWD => {
            for i in 0..4 {
                set_w(&mut r, 2 * i, get_w(&d, 4 + i));
                set_w(&mut r, 2 * i + 1, get_w(&s, 4 + i));
            }
        }
        BOX64_SSE2_OP_PUNPCKHDQ => {
            set_dw(&mut r, 0, get_dw(&d, 2));
            set_dw(&mut r, 1, get_dw(&s, 2));
            set_dw(&mut r, 2, get_dw(&d, 3));
            set_dw(&mut r, 3, get_dw(&s, 3));
        }
        BOX64_SSE2_OP_PUNPCKHQDQ => {
            set_q(&mut r, 0, get_q(&d, 1));
            set_q(&mut r, 1, get_q(&s, 1));
        }
        BOX64_SSE2_OP_PSHUFD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_dw(&s, ((imm >> (2 * i)) & 3) as usize));
            }
        }
        BOX64_SSE2_OP_PSHUFHW => {
            r = s;
            // Solo palabras 4..7 se barajan entre sí; q0 intacto (de src).
            for i in 0..4 {
                set_w(&mut r, 4 + i, get_w(&s, 4 + ((imm >> (2 * i)) & 3) as usize));
            }
        }
        BOX64_SSE2_OP_PSHUFLW => {
            r = s;
            for i in 0..4 {
                set_w(&mut r, i, get_w(&s, ((imm >> (2 * i)) & 3) as usize));
            }
        }
        BOX64_SSE2_OP_PSHUFB => {
            for i in 0..16 {
                r[i] = if s[i] & 0x80 != 0 { 0 } else { d[s[i] as usize & 15] };
            }
        }
        BOX64_SSE2_OP_PSRLW_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 15 {
                r = [0; 16];
            } else {
                for i in 0..8 {
                    set_w(&mut r, i, get_w(&d, i) >> (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSRLD_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 31 {
                r = [0; 16];
            } else {
                for i in 0..4 {
                    set_dw(&mut r, i, get_dw(&d, i) >> (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSRLQ_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 63 {
                r = [0; 16];
            } else {
                for i in 0..2 {
                    set_q(&mut r, i, get_q(&d, i) >> (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSRAW_XMM => {
            let cnt = if get_q(&s, 0) > 15 { 15 } else { s[0] as u32 };
            for i in 0..8 {
                set_w(&mut r, i, ((get_w(&d, i) as i16) >> cnt) as u16);
            }
        }
        BOX64_SSE2_OP_PSRAD_XMM => {
            let cnt = if get_q(&s, 0) > 31 { 31 } else { s[0] as u32 };
            for i in 0..4 {
                set_dw(&mut r, i, ((get_dw(&d, i) as i32) >> cnt) as u32);
            }
        }
        BOX64_SSE2_OP_PSLLW_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 15 {
                r = [0; 16];
            } else {
                for i in 0..8 {
                    set_w(&mut r, i, get_w(&d, i) << (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSLLD_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 31 {
                r = [0; 16];
            } else {
                for i in 0..4 {
                    set_dw(&mut r, i, get_dw(&d, i) << (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSLLQ_XMM => {
            let cnt = get_q(&s, 0);
            if cnt > 63 {
                r = [0; 16];
            } else {
                for i in 0..2 {
                    set_q(&mut r, i, get_q(&d, i) << (cnt as u32));
                }
            }
        }
        BOX64_SSE2_OP_PSIGNB => {
            for i in 0..16 {
                let f = (s[i] as i8).signum() as i16;
                r[i] = (d[i] as i8).wrapping_mul(f as i8) as u8;
            }
        }
        BOX64_SSE2_OP_PSIGNW => {
            for i in 0..8 {
                let f = (get_w(&s, i) as i16).signum();
                set_w(&mut r, i, ((get_w(&d, i) as i16).wrapping_mul(f)) as u16);
            }
        }
        BOX64_SSE2_OP_PSIGND => {
            for i in 0..4 {
                let f = (get_dw(&s, i) as i32).signum();
                set_dw(&mut r, i, ((get_dw(&d, i) as i32).wrapping_mul(f)) as u32);
            }
        }
        BOX64_SSE2_OP_PABSB => {
            for i in 0..16 {
                r[i] = (s[i] as i8).unsigned_abs();
            }
        }
        BOX64_SSE2_OP_PABSW => {
            for i in 0..8 {
                set_w(&mut r, i, (get_w(&s, i) as i16).unsigned_abs());
            }
        }
        BOX64_SSE2_OP_PABSD => {
            for i in 0..4 {
                set_dw(&mut r, i, (get_dw(&s, i) as i32).unsigned_abs());
            }
        }
        BOX64_SSE2_OP_PMOVSXBW => {
            for i in 0..8 {
                set_w(&mut r, i, (s[i] as i8 as i16) as u16);
            }
        }
        BOX64_SSE2_OP_PMOVSXBD => {
            for i in 0..4 {
                set_dw(&mut r, i, (s[i] as i8 as i32) as u32);
            }
        }
        BOX64_SSE2_OP_PMOVSXBQ => {
            for i in 0..2 {
                set_q(&mut r, i, (s[i] as i8 as i64) as u64);
            }
        }
        BOX64_SSE2_OP_PMOVSXWD => {
            for i in 0..4 {
                set_dw(&mut r, i, (get_w(&s, i) as i16 as i32) as u32);
            }
        }
        BOX64_SSE2_OP_PMOVSXWQ => {
            for i in 0..2 {
                set_q(&mut r, i, (get_w(&s, i) as i16 as i64) as u64);
            }
        }
        BOX64_SSE2_OP_PMOVSXDQ => {
            for i in 0..2 {
                set_q(&mut r, i, (get_dw(&s, i) as i32 as i64) as u64);
            }
        }
        BOX64_SSE2_OP_PMOVZXBW => {
            for i in 0..8 {
                set_w(&mut r, i, s[i] as u16);
            }
        }
        BOX64_SSE2_OP_PMOVZXBD => {
            for i in 0..4 {
                set_dw(&mut r, i, s[i] as u32);
            }
        }
        BOX64_SSE2_OP_PMOVZXBQ => {
            for i in 0..2 {
                set_q(&mut r, i, s[i] as u64);
            }
        }
        BOX64_SSE2_OP_PMOVZXWD => {
            for i in 0..4 {
                set_dw(&mut r, i, get_w(&s, i) as u32);
            }
        }
        BOX64_SSE2_OP_PMOVZXWQ => {
            for i in 0..2 {
                set_q(&mut r, i, get_w(&s, i) as u64);
            }
        }
        BOX64_SSE2_OP_PMOVZXDQ => {
            for i in 0..2 {
                set_q(&mut r, i, get_dw(&s, i) as u64);
            }
        }
        BOX64_SSE2_OP_PHADDW => phaddsub_w(&mut r, &d, &s, true, false, alias),
        BOX64_SSE2_OP_PHADDD => phaddsub_d(&mut r, &d, &s, true, alias),
        BOX64_SSE2_OP_PHADDSW => phaddsub_w(&mut r, &d, &s, true, true, alias),
        BOX64_SSE2_OP_PHSUBW => phaddsub_w(&mut r, &d, &s, false, false, alias),
        BOX64_SSE2_OP_PHSUBD => phaddsub_d(&mut r, &d, &s, false, alias),
        BOX64_SSE2_OP_PHSUBSW => phaddsub_w(&mut r, &d, &s, false, true, alias),
        _ => {
            // Op desconocida para el despachador: no tocar el destino.
            *dst = r;
            return;
        }
    }
    *dst = r;
}

fn phaddsub_w(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], add: bool, saturate: bool, alias: bool) {
    let combine = |a: i16, b: i16| -> u16 {
        let v = if add { a as i32 + b as i32 } else { a as i32 - b as i32 };
        if saturate {
            sat_i32_to_i16(v)
        } else {
            v as u16
        }
    };
    if alias {
        // Shortcut de C (GX==EX): q1 = q0 tras operar la mitad baja.
        for i in 0..4 {
            set_w(r, i, combine(get_w(d, 2 * i) as i16, get_w(d, 2 * i + 1) as i16));
        }
        let low: [u8; 8] = r[0..8].try_into().unwrap();
        r[8..16].copy_from_slice(&low);
    } else {
        for i in 0..4 {
            set_w(r, i, combine(get_w(d, 2 * i) as i16, get_w(d, 2 * i + 1) as i16));
            set_w(r, 4 + i, combine(get_w(s, 2 * i) as i16, get_w(s, 2 * i + 1) as i16));
        }
    }
}

fn phaddsub_d(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], add: bool, alias: bool) {
    let combine = |a: i32, b: i32| -> u32 {
        if add {
            a.wrapping_add(b) as u32
        } else {
            a.wrapping_sub(b) as u32
        }
    };
    if alias {
        set_dw(r, 0, combine(get_dw(d, 0) as i32, get_dw(d, 1) as i32));
        set_dw(r, 1, combine(get_dw(d, 2) as i32, get_dw(d, 3) as i32));
        let low: [u8; 8] = r[0..8].try_into().unwrap();
        r[8..16].copy_from_slice(&low);
    } else {
        set_dw(r, 0, combine(get_dw(d, 0) as i32, get_dw(d, 1) as i32));
        set_dw(r, 1, combine(get_dw(d, 2) as i32, get_dw(d, 3) as i32));
        set_dw(r, 2, combine(get_dw(s, 0) as i32, get_dw(s, 1) as i32));
        set_dw(r, 3, combine(get_dw(s, 2) as i32, get_dw(s, 3) as i32));
    }
}

#[derive(Debug, Clone, Copy)]
enum FpKind {
    Add,
    Sub,
    Mul,
    Div,
}

fn fp_pd(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], kind: FpKind) {
    for i in 0..2 {
        let mut aq = get_q(d, i);
        let bq = get_q(s, i);
        let a = f64::from_bits(aq);
        let b = f64::from_bits(bq);
        if a.is_nan() {
            aq |= 0x0008_0000_0000_0000;
        } else if b.is_nan() {
            aq = bq | 0x0008_0000_0000_0000;
        } else {
            let v = match kind {
                FpKind::Add => a + b,
                FpKind::Sub => a - b,
                FpKind::Mul => a * b,
                FpKind::Div => a / b,
            };
            aq = v.to_bits();
            if v.is_nan() {
                aq |= 0x8000_0000_0000_0000;
            }
        }
        set_q(r, i, aq);
    }
}

fn fp_ps(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], kind: FpKind) {
    for i in 0..4 {
        let mut aq = get_dw(d, i);
        let bq = get_dw(s, i);
        let a = f32::from_bits(aq);
        let b = f32::from_bits(bq);
        if a.is_nan() {
            aq |= 0x0040_0000;
        } else if b.is_nan() {
            aq = bq | 0x0040_0000;
        } else {
            let v = match kind {
                FpKind::Add => a + b,
                FpKind::Sub => a - b,
                FpKind::Mul => a * b,
                FpKind::Div => a / b,
            };
            aq = v.to_bits();
            if v.is_nan() {
                aq |= 0x8000_0000;
            }
        }
        set_dw(r, i, aq);
    }
}

fn fp_minmax_pd(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], is_min: bool) {
    for i in 0..2 {
        let aq = get_q(d, i);
        let bq = get_q(s, i);
        let a = f64::from_bits(aq);
        let b = f64::from_bits(bq);
        let take_b = a.is_nan() || b.is_nan() || if is_min { b <= a } else { b >= a };
        set_q(r, i, if take_b { bq } else { aq });
    }
}

fn fp_minmax_ps(r: &mut [u8; 16], d: &[u8; 16], s: &[u8; 16], is_min: bool) {
    for i in 0..4 {
        let aq = get_dw(d, i);
        let bq = get_dw(s, i);
        let a = f32::from_bits(aq);
        let b = f32::from_bits(bq);
        let take_b = a.is_nan() || b.is_nan() || if is_min { b <= a } else { b >= a };
        set_dw(r, i, if take_b { bq } else { aq });
    }
}

/// Único punto FFI: una llamada por instrucción desde C.
///
/// # Safety (C side)
/// `dest` apunta a 16 bytes escribibles (el XMM destino, low128 del YMM);
/// `src` a `src_len(op)` bytes legibles. Ambos pueden ser nulos (no-op).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_sse2_binop(
    dest: *mut u8,
    src: *const u8,
    op: u32,
    imm: u8,
) {
    if dest.is_null() || src.is_null() {
        return;
    }
    let alias = dest == src as *mut u8;
    let len = src_len(op).min(16);
    let mut dst_buf = [0u8; 16];
    let mut src_buf = [0u8; 16];
    // SAFETY: contratos de punteros de arriba (copia byte a byte, sin
    // asumir alineación del origen: puede ser memoria guest).
    unsafe {
        core::ptr::copy_nonoverlapping(dest, dst_buf.as_mut_ptr(), 16);
        core::ptr::copy_nonoverlapping(src, src_buf.as_mut_ptr(), len);
    }
    sse2_binop(&mut dst_buf, &src_buf, op, imm, alias);
    // SAFETY: escritura de los 16 bytes del destino XMM.
    unsafe {
        core::ptr::copy_nonoverlapping(dst_buf.as_ptr(), dest, 16);
    }
    let _ = core::mem::size_of::<*mut c_void>();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(op: u32, d: [u8; 16], s: [u8; 16]) -> [u8; 16] {
        let mut dst = d;
        sse2_binop(&mut dst, &s, op, 0, false);
        dst
    }
    fn run_imm(op: u32, d: [u8; 16], s: [u8; 16], imm: u8) -> [u8; 16] {
        let mut dst = d;
        sse2_binop(&mut dst, &s, op, imm, false);
        dst
    }
    fn w16s(v: &[i16]) -> [u8; 16] {
        let mut b = [0u8; 16];
        for (i, x) in v.iter().enumerate() {
            set_w(&mut b, i, *x as u16);
        }
        b
    }
    fn to_w16s(b: &[u8; 16]) -> Vec<i16> {
        (0..8).map(|i| get_w(b, i) as i16).collect()
    }

    #[test]
    fn saturados() {
        // PADDSB: 100 + 100 -> 127 ; -100 + -100 -> -128
        let d = w16s(&[100, -100, 0, 0, 0, 0, 0, 0]);
        let s = w16s(&[100, -100, 0, 0, 0, 0, 0, 0]);
        // como bytes i8: PADDSB opera por byte; construir con bytes:
        let mut db = [0u8; 16];
        db[0] = 100;
        db[1] = (-100i8) as u8;
        let mut sb = [0u8; 16];
        sb[0] = 100;
        sb[1] = (-100i8) as u8;
        let r = run(BOX64_SSE2_OP_PADDSB, db, sb);
        assert_eq!(r[0], 127);
        assert_eq!(r[1], (-128i8) as u8);
        let _ = (d, s);
        // PADDUSB: 200 + 100 -> 255 ; 10 - 20 PSUBUSB -> 0
        let mut db = [0u8; 16];
        db[0] = 200;
        db[1] = 10;
        let mut sb = [0u8; 16];
        sb[0] = 100;
        sb[1] = 20;
        let r = run(BOX64_SSE2_OP_PADDUSB, db, sb);
        assert_eq!((r[0], r[1]), (255, 30));
        let r = run(BOX64_SSE2_OP_PSUBUSB, db, sb);
        assert_eq!((r[0], r[1]), (100, 0));
        // PADDSW: 30000 + 10000 -> 32767
        let r = run(BOX64_SSE2_OP_PADDSW, w16s(&[30000, -30000, 0, 0, 0, 0, 0, 0]), w16s(&[10000, -10000, 0, 0, 0, 0, 0, 0]));
        assert_eq!(to_w16s(&r)[0], 32767);
        assert_eq!(to_w16s(&r)[1], -32768);
    }

    #[test]
    fn pmaddwd_y_pmaddubsw() {
        // PMADDWD: (2*3 + 4*5) = 26 en dword0
        let d = w16s(&[2, 4, 0, 0, 0, 0, 0, 0]);
        let s = w16s(&[3, 5, 0, 0, 0, 0, 0, 0]);
        let r = run(BOX64_SSE2_OP_PMADDWD, d, s);
        assert_eq!(get_dw(&r, 0), 26);
        // PMADDUBSW: ub 200 * sb -1 + ub 10 * sb 2 = -180
        let mut db = [0u8; 16];
        db[0] = 200;
        db[1] = 10;
        let mut sb = [0u8; 16];
        sb[0] = (-1i8) as u8;
        sb[1] = 2;
        let r = run(BOX64_SSE2_OP_PMADDUBSW, db, sb);
        assert_eq!(get_w(&r, 0) as i16, -180);
    }

    #[test]
    fn pshufb_bit7_cero_y_pshufd() {
        let mut d = [0u8; 16];
        for i in 0..16 {
            d[i] = i as u8;
        }
        let mut idx = [0u8; 16];
        idx[0] = 0x83; // bit7 -> 0
        idx[1] = 0x01; // -> d[1]
        idx[2] = 0x1f; // &15 = 15
        let r = run(BOX64_SSE2_OP_PSHUFB, d, idx);
        assert_eq!((r[0], r[1], r[2]), (0, 1, 15));
        // PSHUFD imm=0x1B (orden inverso)
        let mut s = [0u8; 16];
        set_dw(&mut s, 0, 10);
        set_dw(&mut s, 1, 20);
        set_dw(&mut s, 2, 30);
        set_dw(&mut s, 3, 40);
        let r = run_imm(BOX64_SSE2_OP_PSHUFD, [0; 16], s, 0x1b);
        assert_eq!([get_dw(&r, 0), get_dw(&r, 1), get_dw(&r, 2), get_dw(&r, 3)], [40, 30, 20, 10]);
    }

    #[test]
    fn min_max_ps_nan_devuelve_segundo() {
        let nan = f32::NAN.to_bits();
        let mut d = [0u8; 16];
        let mut s = [0u8; 16];
        set_dw(&mut d, 0, 1.0f32.to_bits());
        set_dw(&mut s, 0, nan);
        set_dw(&mut d, 1, nan);
        set_dw(&mut s, 1, 2.0f32.to_bits());
        set_dw(&mut d, 2, 5.0f32.to_bits());
        set_dw(&mut s, 2, 3.0f32.to_bits());
        let r = run(BOX64_SSE2_OP_MINPS, d, s);
        assert_eq!(get_dw(&r, 0), nan); // src NaN (segundo operando)
        assert_eq!(get_dw(&r, 1), 2.0f32.to_bits()); // dest NaN -> src
        assert_eq!(get_dw(&r, 2), 3.0f32.to_bits()); // min real
        let r = run(BOX64_SSE2_OP_MAXPS, d, s);
        assert_eq!(get_dw(&r, 1), 2.0f32.to_bits());
        assert_eq!(get_dw(&r, 2), 5.0f32.to_bits());
        // MINPD idem con f64
        let mut d = [0u8; 16];
        let mut s = [0u8; 16];
        set_q(&mut d, 0, f64::NAN.to_bits());
        set_q(&mut s, 0, 4.0f64.to_bits());
        set_q(&mut d, 1, 9.0f64.to_bits());
        set_q(&mut s, 1, f64::NAN.to_bits());
        let r = run(BOX64_SSE2_OP_MINPD, d, s);
        assert_eq!(get_q(&r, 0), 4.0f64.to_bits());
        assert_eq!(get_q(&r, 1), f64::NAN.to_bits());
    }

    #[test]
    fn addpd_nan_canonizacion_c() {
        // dest NaN: q |= quiet (payload/signo conservados)
        let mut d = [0u8; 16];
        let mut s = [0u8; 16];
        let nan_payload: u64 = 0x7ff8_0000_0000_0001;
        set_q(&mut d, 0, nan_payload);
        set_q(&mut s, 0, 1.0f64.to_bits());
        // src NaN con dest finito: result = src|quiet
        set_q(&mut d, 1, 1.0f64.to_bits());
        set_q(&mut s, 1, nan_payload);
        let r = run(BOX64_SSE2_OP_ADDPD, d, s);
        assert_eq!(get_q(&r, 0), nan_payload | 0x0008_0000_0000_0000);
        assert_eq!(get_q(&r, 1), nan_payload | 0x0008_0000_0000_0000);
        // inf + -inf = NaN -> C pone bit de signo además
        let mut d = [0u8; 16];
        let mut s = [0u8; 16];
        set_q(&mut d, 0, f64::INFINITY.to_bits());
        set_q(&mut s, 0, f64::NEG_INFINITY.to_bits());
        let r = run(BOX64_SSE2_OP_ADDPD, d, s);
        assert!(f64::from_bits(get_q(&r, 0)).is_nan());
        assert_ne!(get_q(&r, 0) & 0x8000_0000_0000_0000, 0);
    }

    #[test]
    fn pack_y_unpack() {
        // PACKSSWB: dest words saturan a bytes bajos, src a altos
        let d = w16s(&[1000, -1000, 0, 127, -128, 0, 0, 0]);
        let s = w16s(&[2000, -2000, 0, 0, 0, 0, 0, 0]);
        let r = run(BOX64_SSE2_OP_PACKSSWB, d, s);
        assert_eq!((r[0], r[1], r[8], r[9]), (127, (-128i8) as u8, 127, (-128i8) as u8));
        // PUNPCKLBW intercala bytes bajos
        let mut d = [0u8; 16];
        let mut s = [0u8; 16];
        d[0] = 0x11;
        s[0] = 0x22;
        let r = run(BOX64_SSE2_OP_PUNPCKLBW, d, s);
        assert_eq!((r[0], r[1]), (0x11, 0x22));
        // alias PACK: q1 = q0 (shortcut de C)
        let mut dst = w16s(&[1000, 0, 0, 0, 2000, 0, 0, 0]);
        let src_copy = dst;
        sse2_binop(&mut dst, &src_copy, BOX64_SSE2_OP_PACKSSWB, 0, true);
        assert_eq!(dst[8..16], dst[0..8]);
    }

    #[test]
    fn shifts_por_xmm_y_pabs_pmovsx() {
        // PSRLW count desde q0 de src=20 > 15 -> cero
        let mut s = [0u8; 16];
        set_q(&mut s, 0, 20);
        let d = w16s(&[-1i16; 8]);
        let r = run(BOX64_SSE2_OP_PSRLW_XMM, d, s);
        assert_eq!(r, [0; 16]);
        // PSRAW count>15 clampea a 15: 0x8000 >> 15 aritmético = -1
        set_q(&mut s, 0, 99);
        let dd = w16s(&[-32768, 0x4000, 0, 0, 0, 0, 0, 0]);
        let r = run(BOX64_SSE2_OP_PSRAW_XMM, dd, s);
        assert_eq!(to_w16s(&r)[0], -1);
        assert_eq!(to_w16s(&r)[1], 0);
        // PABSB: |-128| = 128
        let mut s = [0u8; 16];
        s[0] = (-128i8) as u8;
        s[1] = (-5i8) as u8;
        let r = run(BOX64_SSE2_OP_PABSB, [0; 16], s);
        assert_eq!((r[0], r[1]), (128, 5));
        // PMOVSXBW: byte -1 -> word -1
        let mut s = [0u8; 16];
        s[0] = 0xff;
        s[1] = 0x7f;
        let r = run(BOX64_SSE2_OP_PMOVSXBW, [0; 16], s);
        assert_eq!(to_w16s(&r)[0], -1);
        assert_eq!(to_w16s(&r)[1], 127);
        // PMOVZXDQ: dword 0xdeadbeef -> qword igual
        let mut s = [0u8; 16];
        set_dw(&mut s, 0, 0xdead_beef);
        let r = run(BOX64_SSE2_OP_PMOVZXDQ, [0; 16], s);
        assert_eq!(get_q(&r, 0), 0xdead_beef);
    }

    #[test]
    fn phaddw_alias_y_normal() {
        let d = w16s(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let s = w16s(&[10, 20, 30, 40, 50, 60, 70, 80]);
        let r = run(BOX64_SSE2_OP_PHADDW, d, s);
        assert_eq!(to_w16s(&r), vec![3, 7, 11, 15, 30, 70, 110, 150]);
        // alias (GX==EX en C): q1 = q0
        let mut dst = d;
        sse2_binop(&mut dst, &d, BOX64_SSE2_OP_PHADDW, 0, true);
        assert_eq!(to_w16s(&dst), vec![3, 7, 11, 15, 3, 7, 11, 15]);
    }

    #[test]
    fn ffi_nulos() {
        unsafe {
            box64_rust_sse2_binop(std::ptr::null_mut(), std::ptr::null(), BOX64_SSE2_OP_PADDB, 0);
        }
    }
}
