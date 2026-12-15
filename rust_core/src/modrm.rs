// SPDX-License-Identifier: MIT
//! Fase 6.3 — decodificación ModR/M + SIB y dirección efectiva.
//!
//! Puerto de `GetECommon{,_32,_16,_64,32O}` (x64run_private.c): dada la
//! abcisa del ModR/M (`m` con reg ya filtrado por el llamante), el byte
//! REX, el modo de direccionamiento y el cursor `ip`, consume SIB y
//! desplazamientos exactamente igual que C (avanzando el cursor) y
//! devuelve la dirección efectiva (como `usize` para el llamante C).
//!
//! Seguridad de lectura: los bytes de la instrucción se leen del cursor
//! con `read_unaligned` (el código guest puede estar desalineado), sin
//! asumir nada sobre el contenido: cualquier valor produce una dirección
//! (wrapping), nunca panic ni UB. La responsabilidad de que el cursor
//! siga dentro de memoria ejecutable válida es del bucle de ejecución C,
//! igual que con los `F8`/`F32S` originales.

use crate::emu::Box64X64Emu;
use core::ffi::{c_int, c_void};

/// Modo de direccionamiento efectivo (de `rex.is32bits`/`rex.is67`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrMode {
    /// 32 bits de código con prefijo 0x67: addressing de 16 bits.
    M16,
    /// Código de 32 bits sin 0x67: addressing de 32 bits.
    M32,
    /// Código de 64 bits con 0x67: addressing de 32 bits + offset de segmento.
    M32O,
    /// Código de 64 bits normal.
    M64,
}

fn f8(ip: &mut u64) -> u8 {
    // SAFETY: el cursor apunta al código guest en curso (contrato C).
    let v = unsafe { (*ip as *const u8).read_unaligned() };
    *ip = ip.wrapping_add(1);
    v
}
fn f8s(ip: &mut u64) -> i8 {
    f8(ip) as i8
}
fn f16s(ip: &mut u64) -> i16 {
    // SAFETY: idem, lectura desalineada de 2 bytes.
    let v = unsafe { (*ip as *const i16).read_unaligned() };
    *ip = ip.wrapping_add(2);
    v
}
fn f32s(ip: &mut u64) -> i32 {
    // SAFETY: idem, lectura desalineada de 4 bytes.
    let v = unsafe { (*ip as *const i32).read_unaligned() };
    *ip = ip.wrapping_add(4);
    v
}

fn reg_q(e: &Box64X64Emu, idx: usize) -> u64 {
    e.regs[idx & 15]
}
fn reg_d(e: &Box64X64Emu, idx: usize) -> u32 {
    e.regs[idx & 15] as u32
}
/// Índice vía `sbiidx[i]` (puntero a reg64_t, o a `emu->zero` si i==4):
/// lee el qword/dword apuntado (equivalente a `->sq[0]`/`->sdword[0]`).
fn sbi_q(e: &Box64X64Emu, idx: usize) -> i64 {
    let p = e.sbiidx[idx & 15];
    if p.is_null() {
        0
    } else {
        // SAFETY: sbiidx apunta a un reg64_t vivo del emu (o a `zero`).
        unsafe { (p as *const i64).read_unaligned() }
    }
}
fn sbi_d(e: &Box64X64Emu, idx: usize) -> i32 {
    let p = e.sbiidx[idx & 15];
    if p.is_null() {
        0
    } else {
        // SAFETY: idem, vista dword.
        unsafe { (p as *const i32).read_unaligned() }
    }
}

/// Núcleo 64 bits (`GetECommon_64` con `base`=offset, y la rama 64 de
/// `GetECommon` difieren en el caso RIP-relativo: ver flags abajo).
/// `rip_delta`/`rip_plus_base` reproducen la diferencia exacta entre
/// ambas variantes de C:
/// - `GetECommon_64`: `base += disp32; return base + *ip + delta`
/// - `GetECommon` (64): `base = disp32 + offset; return base + *ip + delta`
/// (ambas suman `base`/`offset` al desplazamiento: mismo resultado).
pub fn ea_64(
    e: &Box64X64Emu,
    ip: &mut u64,
    rex: u8,
    m: u8,
    delta: u8,
    base: u64,
) -> u64 {
    let rex_b = (rex & 1) as usize;
    let rex_x = ((rex >> 1) & 1) as usize;
    if m <= 7 {
        if m == 4 {
            let sib = f8(ip);
            let b: u64 = if (sib & 0x7) == 5 {
                f32s(ip) as i64 as u64
            } else {
                reg_q(e, (sib & 0x7) as usize + (rex_b << 3))
            };
            let idx = sbi_q(e, ((sib >> 3) & 7) as usize + (rex_x << 3));
            return base
                .wrapping_add(b)
                .wrapping_add((idx.wrapping_shl((sib >> 6) as u32)) as u64);
        } else if m == 5 {
            let disp = f32s(ip) as i64 as u64;
            return base
                .wrapping_add(disp)
                .wrapping_add(*ip)
                .wrapping_add(delta as u64);
        }
        return base.wrapping_add(reg_q(e, m as usize + (rex_b << 3)));
    }
    let mut base = base;
    if (m & 7) == 4 {
        let sib = f8(ip);
        base = base.wrapping_add(reg_q(e, (sib & 0x7) as usize + (rex_b << 3)));
        let idx = sbi_q(e, ((sib >> 3) & 7) as usize + (rex_x << 3));
        base = base.wrapping_add((idx.wrapping_shl((sib >> 6) as u32)) as u64);
    } else {
        base = base.wrapping_add(reg_q(e, (m & 0x7) as usize + (rex_b << 3)));
    }
    if m & 0x80 != 0 {
        base = base.wrapping_add(f32s(ip) as i64 as u64);
    } else {
        base = base.wrapping_add(f8s(ip) as i64 as u64);
    }
    base
}

/// Núcleo 32 bits con offset (`GetECommon32O`): registros dword,
/// base inicial = offset (o 0 desde `GetEA32`).
pub fn ea_32o(
    e: &Box64X64Emu,
    ip: &mut u64,
    rex: u8,
    m: u8,
    delta: u8,
    base: u64,
) -> u64 {
    let rex_b = (rex & 1) as usize;
    let rex_x = ((rex >> 1) & 1) as usize;
    if m <= 7 {
        if m == 4 {
            let sib = f8(ip);
            let b: u32 = if (sib & 0x7) == 5 {
                f32s(ip) as u32
            } else {
                reg_d(e, (sib & 0x7) as usize + (rex_b << 3))
            };
            let idx = sbi_d(e, ((sib >> 3) & 7) as usize + (rex_x << 3));
            let mut v = base as u32;
            v = v.wrapping_add(b);
            v = v.wrapping_add(idx.wrapping_shl((sib >> 6) as u32) as u32);
            return v as u64;
        } else if m == 5 {
            let disp = f32s(ip);
            return (base as u32)
                .wrapping_add(disp as u32)
                .wrapping_add(*ip as u32)
                .wrapping_add(delta as u32) as u64;
        }
        return (base as u32).wrapping_add(reg_d(e, m as usize + (rex_b << 3))) as u64;
    }
    let mut base32 = base as u32;
    if (m & 7) == 4 {
        let sib = f8(ip);
        base32 = base32.wrapping_add(reg_d(e, (sib & 0x7) as usize + (rex_b << 3)));
        let idx = sbi_d(e, ((sib >> 3) & 7) as usize + (rex_x << 3));
        base32 = base32.wrapping_add(idx.wrapping_shl((sib >> 6) as u32) as u32);
    } else {
        base32 = base32.wrapping_add(reg_d(e, (m & 0x7) as usize + (rex_b << 3)));
    }
    if m & 0x80 != 0 {
        base32 = base32.wrapping_add(f32s(ip) as u32);
    } else {
        base32 = base32.wrapping_add(f8s(ip) as i32 as u32);
    }
    base32 as u64
}

/// Modo 32 bits sin offset (`GetECommon_32`): todo arithmetic en u32,
/// SIB con base5+mod0 = disp32 en lugar de base.
pub fn ea_32(e: &Box64X64Emu, ip: &mut u64, m: u8, base: u32) -> u64 {
    if m <= 7 {
        if m == 4 {
            let sib = f8(ip);
            let mut v = base;
            v = v.wrapping_add(if (sib & 0x7) == 5 {
                f32s(ip) as u32
            } else {
                reg_d(e, (sib & 0x7) as usize)
            });
            let idx = sbi_d(e, ((sib >> 3) & 7) as usize);
            v = v.wrapping_add(idx.wrapping_shl((sib >> 6) as u32) as u32);
            return v as u64;
        } else if m == 5 {
            return base.wrapping_add(f32s(ip) as u32) as u64;
        }
        return base.wrapping_add(reg_d(e, m as usize)) as u64;
    }
    let mut v = base;
    if (m & 7) == 4 {
        let sib = f8(ip);
        v = v.wrapping_add(reg_d(e, (sib & 0x7) as usize));
        let idx = sbi_d(e, ((sib >> 3) & 7) as usize);
        v = v.wrapping_add(idx.wrapping_shl((sib >> 6) as u32) as u32);
    } else {
        v = v.wrapping_add(reg_d(e, (m & 0x7) as usize));
    }
    if m & 0x80 != 0 {
        v = v.wrapping_add(f32s(ip) as u32);
    } else {
        v = v.wrapping_add(f8s(ip) as i32 as u32);
    }
    v as u64
}

/// Modo 16 bits (`GetECommon_16`): sumas en u16 (BX/SI/BP/DI bajos),
/// desplazamiento final sobre el offset de segmento completo (u64).
pub fn ea_16(e: &Box64X64Emu, ip: &mut u64, m: u8, offset: u64) -> u64 {
    let r = |i: usize| -> u16 { e.regs[i] as u16 };
    // índices: BX=3, BP=5, SI=6, DI=7
    let mut base: u16 = 0;
    match m & 7 {
        0 => base = base.wrapping_add(r(3)).wrapping_add(r(6)),
        1 => base = base.wrapping_add(r(3)).wrapping_add(r(7)),
        2 => base = base.wrapping_add(r(5)).wrapping_add(r(6)),
        3 => base = base.wrapping_add(r(5)).wrapping_add(r(7)),
        4 => base = base.wrapping_add(r(6)),
        5 => base = base.wrapping_add(r(7)),
        6 => {
            if (m >> 6) & 3 != 0 {
                base = base.wrapping_add(r(5));
            } else {
                base = base.wrapping_add(f16s(ip) as u16);
            }
        }
        _ => base = base.wrapping_add(r(3)),
    }
    match (m >> 6) & 3 {
        1 => base = base.wrapping_add(f8s(ip) as i16 as u16),
        2 => base = base.wrapping_add(f16s(ip) as u16),
        _ => {}
    }
    offset.wrapping_add(base as u64)
}

/// Despacho equivalente a `GetECommon` (con `offset` = `rex.offset`).
pub fn get_e_common(
    e: &Box64X64Emu,
    ip: &mut u64,
    rex: u8,
    mode: AddrMode,
    offset: u64,
    m: u8,
    delta: u8,
) -> u64 {
    match mode {
        AddrMode::M16 => ea_16(e, ip, m, offset),
        AddrMode::M32 => ea_32(e, ip, m, offset as u32),
        AddrMode::M32O => ea_32o(e, ip, rex, m, delta, offset),
        AddrMode::M64 => ea_64(e, ip, rex, m, delta, offset),
    }
}

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

fn mode_of(flags: u16) -> AddrMode {
    let is32 = flags & 1 != 0;
    let is67 = flags & 2 != 0;
    match (is32, is67) {
        (true, true) => AddrMode::M16,
        (true, false) => AddrMode::M32,
        (false, true) => AddrMode::M32O,
        (false, false) => AddrMode::M64,
    }
}

/// `GetECommon(emu, addr, rex, m, delta)`; `flags`: bit0=is32bits, bit1=is67.
///
/// # Safety (C side)
/// `emu`/`addr` válidos (o nulos: devuelve nulo sin tocar nada).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_get_e_common(
    emu: *mut Box64X64Emu,
    addr: *mut u64,
    rex: u8,
    flags: u16,
    offset: u64,
    m: u8,
    delta: u8,
) -> *mut core::ffi::c_void {
    if emu.is_null() || addr.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: contratos C (cursor de instrucción válido, emu exclusivo).
    let e = unsafe { &*emu };
    let mut ip = unsafe { *addr };
    let ea = get_e_common(e, &mut ip, rex, mode_of(flags), offset, m, delta);
    // SAFETY: escritura del cursor avanzado en `*addr`.
    unsafe { *addr = ip };
    ea as *mut core::ffi::c_void
}

/// `GetECommon_64(emu, addr, rex, m, delta, base)`.
///
/// # Safety (C side)
/// `emu`/`addr` válidos o nulos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_get_e_common_64(
    emu: *mut Box64X64Emu,
    addr: *mut u64,
    rex: u8,
    m: u8,
    delta: u8,
    base: u64,
) -> *mut core::ffi::c_void {
    if emu.is_null() || addr.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: contratos C.
    let e = unsafe { &*emu };
    let mut ip = unsafe { *addr };
    let ea = ea_64(e, &mut ip, rex, m, delta, base);
    // SAFETY: escritura del cursor avanzado.
    unsafe { *addr = ip };
    ea as *mut core::ffi::c_void
}

/// `GetECommon32O(emu, addr, rex, m, delta, base)`.
///
/// # Safety (C side)
/// `emu`/`addr` válidos o nulos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_get_e_common32o(
    emu: *mut Box64X64Emu,
    addr: *mut u64,
    rex: u8,
    m: u8,
    delta: u8,
    base: u64,
) -> *mut core::ffi::c_void {
    if emu.is_null() || addr.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: contratos C.
    let e = unsafe { &*emu };
    let mut ip = unsafe { *addr };
    let ea = ea_32o(e, &mut ip, rex, m, delta, base);
    // SAFETY: escritura del cursor avanzado.
    unsafe { *addr = ip };
    ea as *mut core::ffi::c_void
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Emu con sbiidx apuntando a copias estables de los registros.
    fn emu_with(regs: [u64; 16]) -> (Box64X64Emu, Vec<i64>) {
        let mut e = Box64X64Emu::default();
        e.regs = regs;
        let heap: Vec<i64> = regs.iter().map(|v| *v as i64).collect();
        let leaked: &'static mut [i64] = Box::leak(heap.into_boxed_slice());
        for (i, slot) in e.sbiidx.iter_mut().enumerate() {
            *slot = if i == 4 {
                // sbiidx[4] = &zero en C (índice ausente): apunta a un cero.
                leaked.as_mut_ptr().wrapping_add(0).cast::<core::ffi::c_void>()
                // OJO: sobrescrito justo debajo con un cero dedicado.
            } else {
                leaked.as_mut_ptr().wrapping_add(i).cast::<core::ffi::c_void>()
            };
        }
        // cero dedicado para el índice ausente (escala con index==4 no se usa
        // porque sbiidx[4] en C apunta a emu->zero == 0; aquí forzamos 0):
        let zero: &'static mut i64 = Box::leak(Box::new(0));
        e.sbiidx[4] = zero as *mut i64 as *mut core::ffi::c_void;
        (e, leaked.to_vec())
    }

    fn code(bytes: &[u8]) -> Vec<u8> {
        let mut v = vec![0x90u8; 64];
        v[8..8 + bytes.len()].copy_from_slice(bytes);
        v
    }

    #[test]
    fn rip_relativo_disp32() {
        // mod=0, rm=5, disp32=0x10, delta=2 (opcode+modrm ya contados):
        // EA = cursor_tras_disp + 0x10 + 2
        let buf = code(&[0x10, 0, 0, 0]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let (e, _h) = emu_with([0; 16]);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M64, 0, 0x05, 2);
        assert_eq!(ea, base_ip + 4 + 0x10 + 2);
        assert_eq!(ip, base_ip + 4);
    }

    #[test]
    fn rsp_mas_disp8_sib_sin_indice() {
        // m=0x44 (mod=1, rm=4 SIB), SIB=0x24 (scale0, index=4 none, base=4 RSP), disp8=8
        let buf = code(&[0x24, 8]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[4] = 0x1000; // RSP
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M64, 0, 0x44, 0);
        assert_eq!(ea, 0x1008);
        assert_eq!(ip, base_ip + 2);
    }

    #[test]
    fn sib_con_indice_y_disp32() {
        // m=0x84 (mod=2), SIB=(scale=3<<6)|(index=0<<3)|base=5 RBP, disp32=0x100
        let buf = code(&[0xc5, 0x00, 0x01, 0x00, 0x00]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[5] = 0x2000; // RBP
        regs[0] = 0x10; // RAX * 8 = 0x80
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M64, 0, 0x84, 0);
        assert_eq!(ea, 0x2000 + 0x80 + 0x100);
        assert_eq!(ip, base_ip + 5);
    }

    #[test]
    fn rex_b_y_x_registros_altos() {
        // [R8] con REX.B: m=0x00 rm=0, rex=0x41
        let buf = code(&[0xaa]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[8] = 0x8000;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0x41, AddrMode::M64, 0, 0x00, 0);
        assert_eq!(ea, 0x8000);
        assert_eq!(ip, base_ip);
        // [RAX + R12*4 + disp8]: SIB=(2<<6)|(4<<3)|0 = 0xa0, disp8=0x90=-112
        let mut regs = [0u64; 16];
        regs[0] = 0x100;
        regs[12] = 0x10;
        let buf = code(&[0xa0]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0x42, AddrMode::M64, 0, 0x44, 0);
        assert_eq!(ea, 0x100u64.wrapping_add(0x10 * 4).wrapping_add((-112i32) as u64));
    }

    #[test]
    fn segmento_fs_gs_como_offset() {
        // [RAX] con offset de segmento FS ya resuelto por C en rex.offset
        let buf = code(&[]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[0] = 0x2000;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M64, 0x7f00_0000, 0x00, 0);
        assert_eq!(ea, 0x7f00_2000);
    }

    #[test]
    fn modo_67_32bits_trunca_registros() {
        // M32O: RAX=0x1_0000_0005 -> parte baja 5; disp8=3 => 8
        let buf = code(&[3]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[0] = 0x1_0000_0005;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M32O, 0, 0x40, 0);
        assert_eq!(ea, 8);
    }

    #[test]
    fn modo_32_y_16() {
        // M32: [EAX + disp8(-8)] con EAX=0x1000 -> 0xff8
        let buf = code(&[0xf8]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[0] = 0x1000;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M32, 0, 0x40, 0);
        assert_eq!(ea, 0xff8);
        // M16: [BX+SI] m=0x00 -> BX+SI (u16) + offset de segmento
        let buf = code(&[]);
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[3] = 0x100; // BX
        regs[6] = 0x20; // SI
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M16, 0x7f00, 0x00, 0);
        assert_eq!(ea, 0x7f00 + 0x120);
        assert_eq!(ip, base_ip);
    }

    #[test]
    fn disp8_negativo_en_64() {
        let buf = code(&[0xf8]); // -8
        let base_ip = buf.as_ptr() as u64 + 8;
        let mut regs = [0u64; 16];
        regs[0] = 0x1000;
        let (e, _h) = emu_with(regs);
        let mut ip = base_ip;
        let ea = get_e_common(&e, &mut ip, 0, AddrMode::M64, 0, 0x40, 0);
        assert_eq!(ea, 0xff8);
        assert_eq!(ip, base_ip + 1);
    }
}
