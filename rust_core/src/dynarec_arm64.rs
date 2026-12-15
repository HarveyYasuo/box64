// SPDX-License-Identifier: MIT
//! Fase 7.1 — emisor ARM64 seguro (núcleo puro, siempre compilado).
//!
//! A diferencia del DynaRec de C (que solo existe en targets ARM64),
//! este módulo compila en cualquier arquitectura: las funciones de
//! codificación son puras (reglas ARMv8-A de composición de bits) y se
//! testan en x86_64 contra los vectores de la especificación.
//!
//! Diferencia clave frente a las macros de `arm64_emitter.h`: aquí todo
//! inmediato/registro se valida y un valor fuera de rango devuelve
//! `Err` en vez de truncarse en silencio a los bits del campo (el error
//! clásico de ensambladores sin chequeo al mover un salto).

use core::ffi::c_int;

/// Errores de emisión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitError {
    /// Registro > 31.
    BadReg(u8),
    /// Condición > 15.
    BadCond(u8),
    /// Shift/hw/imm6 fuera de rango para el ancho.
    BadShift,
    /// Inmediato fuera del campo (imm12/imm16/imm9…).
    ImmOutOfRange,
    /// Desplazamiento no múltiplo de 4 (o del tamaño de acceso en LDR/STR).
    OffsetNotAligned,
    /// Salto relativo fuera de rango (imm26/imm19/imm14).
    BranchOutOfRange,
    /// El buffer del emisor está lleno.
    BufferFull,
}

type Res<T> = Result<T, EmitError>;

fn reg(r: u8) -> Res<u32> {
    if r > 31 {
        Err(EmitError::BadReg(r))
    } else {
        Ok(r as u32)
    }
}

fn branch26(offset: i64) -> Res<u32> {
    if offset % 4 != 0 {
        return Err(EmitError::OffsetNotAligned);
    }
    let v = offset / 4;
    if !(-0x200_0000..=0x1ff_ffff).contains(&v) {
        return Err(EmitError::BranchOutOfRange);
    }
    Ok((v as u32) & 0x3ff_ffff)
}

fn branch19(offset: i64) -> Res<u32> {
    if offset % 4 != 0 {
        return Err(EmitError::OffsetNotAligned);
    }
    let v = offset / 4;
    if !(-0x4_0000..=0x3_ffff).contains(&v) {
        return Err(EmitError::BranchOutOfRange);
    }
    Ok((v as u32) & 0x7_ffff)
}

// ---------------------------------------------------------------------------
// MOVZ / MOVN / MOVK
// ---------------------------------------------------------------------------

pub fn movz(sf: bool, hw: u8, imm16: u16, rd: u8) -> Res<u32> {
    mov_wide(sf, 0b10, hw, imm16, rd)
}
pub fn movn(sf: bool, hw: u8, imm16: u16, rd: u8) -> Res<u32> {
    mov_wide(sf, 0b00, hw, imm16, rd)
}
pub fn movk(sf: bool, hw: u8, imm16: u16, rd: u8) -> Res<u32> {
    mov_wide(sf, 0b11, hw, imm16, rd)
}

fn mov_wide(sf: bool, opc: u32, hw: u8, imm16: u16, rd: u8) -> Res<u32> {
    let max_hw = if sf { 3 } else { 1 };
    if hw > max_hw {
        return Err(EmitError::BadShift);
    }
    Ok((sf as u32) << 31
        | opc << 29
        | 0b100_101 << 23
        | (hw as u32) << 21
        | (imm16 as u32) << 5
        | reg(rd)?)
}

/// Variante con shift en bits (0/16/32/48, validado múltiplo de 16).
pub fn movz_lsl(sf: bool, imm16: u16, shift: u32, rd: u8) -> Res<u32> {
    movz_hw(sf, imm16, shift, rd, false)
}
pub fn movk_lsl(sf: bool, imm16: u16, shift: u32, rd: u8) -> Res<u32> {
    movz_hw(sf, imm16, shift, rd, true)
}

fn movz_hw(sf: bool, imm16: u16, shift: u32, rd: u8, keep: bool) -> Res<u32> {
    if shift % 16 != 0 {
        return Err(EmitError::BadShift);
    }
    let hw = (shift / 16) as u8;
    if keep {
        movk(sf, hw, imm16, rd)
    } else {
        movz(sf, hw, imm16, rd)
    }
}

// ---------------------------------------------------------------------------
// ADD/SUB (registro e inmediato) y CMP
// ---------------------------------------------------------------------------

pub fn addsub_reg(
    sf: bool,
    sub: bool,
    setflags: bool,
    shift_type: u8,
    rm: u8,
    imm6: u8,
    rn: u8,
    rd: u8,
) -> Res<u32> {
    if shift_type > 3 {
        return Err(EmitError::BadShift);
    }
    let max_imm6 = if sf { 64 } else { 32 };
    if imm6 >= max_imm6 {
        return Err(EmitError::BadShift);
    }
    Ok((sf as u32) << 31
        | (sub as u32) << 30
        | (setflags as u32) << 29
        | 0b01011 << 24
        | (shift_type as u32) << 22
        | reg(rm)? << 16
        | (imm6 as u32) << 10
        | reg(rn)? << 5
        | reg(rd)?)
}

pub fn addsub_imm(
    sf: bool,
    sub: bool,
    setflags: bool,
    shift12: bool,
    imm12: u16,
    rn: u8,
    rd: u8,
) -> Res<u32> {
    if imm12 > 0xfff {
        return Err(EmitError::ImmOutOfRange);
    }
    Ok((sf as u32) << 31
        | (sub as u32) << 30
        | (setflags as u32) << 29
        | 0b10001 << 24
        | (shift12 as u32) << 22
        | (imm12 as u32) << 10
        | reg(rn)? << 5
        | reg(rd)?)
}

pub fn cmp_reg(sf: bool, shift_type: u8, rm: u8, imm6: u8, rn: u8) -> Res<u32> {
    addsub_reg(sf, true, true, shift_type, rm, imm6, rn, 31)
}

pub fn cmp_imm(sf: bool, shift12: bool, imm12: u16, rn: u8) -> Res<u32> {
    addsub_imm(sf, true, true, shift12, imm12, rn, 31)
}

// ---------------------------------------------------------------------------
// LDR / STR (inmediato sin escalar imm9, unsigned imm12 escalado, registro)
// ---------------------------------------------------------------------------

fn ldst_unscaled(size_log2: u8, load: bool, imm9: i16, rn: u8, rt: u8) -> Res<u32> {
    if size_log2 > 3 || !(-256..=255).contains(&(imm9 as i32)) {
        return Err(EmitError::ImmOutOfRange);
    }
    let opc = if load { 0b01u32 } else { 0b00u32 };
    Ok(((size_log2 as u32) << 30)
        | 0b111 << 27
        | opc << 22
        | ((imm9 as u32 & 0x1ff) << 12)
        | reg(rn)? << 5
        | reg(rt)?)
}

pub fn ldur(size_log2: u8, imm9: i16, rn: u8, rt: u8) -> Res<u32> {
    ldst_unscaled(size_log2, true, imm9, rn, rt)
}
pub fn stur(size_log2: u8, imm9: i16, rn: u8, rt: u8) -> Res<u32> {
    ldst_unscaled(size_log2, false, imm9, rn, rt)
}

/// Unsigned offset: `byte_offset` debe ser múltiplo del tamaño de acceso.
pub fn ldst_unsigned(size_log2: u8, load: bool, byte_offset: u32, rn: u8, rt: u8) -> Res<u32> {
    if size_log2 > 3 {
        return Err(EmitError::ImmOutOfRange);
    }
    let scale = 1u32 << size_log2;
    if byte_offset % scale != 0 {
        return Err(EmitError::OffsetNotAligned);
    }
    let imm12 = byte_offset / scale;
    if imm12 > 0xfff {
        return Err(EmitError::ImmOutOfRange);
    }
    let opc = if load { 0b01u32 } else { 0b00u32 };
    Ok(((size_log2 as u32) << 30)
        | 0b111 << 27
        | 0b01 << 24
        | opc << 22
        | imm12 << 10
        | reg(rn)? << 5
        | reg(rt)?)
}

pub fn ldst_reg(
    size_log2: u8,
    load: bool,
    rm: u8,
    option: u8,
    shift: bool,
    rn: u8,
    rt: u8,
) -> Res<u32> {
    if size_log2 > 3 || option > 7 {
        return Err(EmitError::ImmOutOfRange);
    }
    let opc = if load { 0b01u32 } else { 0b00u32 };
    Ok(((size_log2 as u32) << 30)
        | 0b111 << 27
        | opc << 22
        | 1 << 21
        | reg(rm)? << 16
        | (option as u32) << 13
        | (shift as u32) << 12
        | 0b10 << 10
        | reg(rn)? << 5
        | reg(rt)?)
}

// ---------------------------------------------------------------------------
// ADR / ADRP
// ---------------------------------------------------------------------------

pub fn adr(imm21: i64, rd: u8) -> Res<u32> {
    if imm21 % 4 != 0 || !(-0x10_0000..0x10_0000).contains(&imm21) {
        return Err(if imm21 % 4 != 0 {
            EmitError::OffsetNotAligned
        } else {
            EmitError::ImmOutOfRange
        });
    }
    let imm = imm21 as u32;
    Ok(((imm & 3) << 29) | (0b10000 << 24) | (((imm >> 2) & 0x7ffff) << 5) | reg(rd)?)
}

pub fn adrp(page_offset: i64, rd: u8) -> Res<u32> {
    if page_offset % 4096 != 0 {
        return Err(EmitError::OffsetNotAligned);
    }
    let imm21 = page_offset / 4096;
    if !(-0x10_0000..0x10_0000).contains(&imm21) {
        return Err(EmitError::ImmOutOfRange);
    }
    let imm = imm21 as u32;
    Ok((1 << 31) | ((imm & 3) << 29) | (0b10000 << 24) | (((imm >> 2) & 0x7ffff) << 5) | reg(rd)?)
}

// ---------------------------------------------------------------------------
// Saltos
// ---------------------------------------------------------------------------

pub fn b(offset: i64) -> Res<u32> {
    Ok((0b000_101 << 26) | branch26(offset)?)
}
pub fn bl(offset: i64) -> Res<u32> {
    Ok((0b100_101 << 26) | branch26(offset)?)
}
pub fn bcond(cond: u8, offset: i64) -> Res<u32> {
    if cond > 15 {
        return Err(EmitError::BadCond(cond));
    }
    Ok((0b010_1010 << 25) | (branch19(offset)? << 5) | cond as u32)
}
pub fn cbz_cbnz(sf: bool, nonzero: bool, offset: i64, rt: u8) -> Res<u32> {
    Ok((sf as u32) << 31
        | 0b011010 << 25
        | (nonzero as u32) << 24
        | (branch19(offset)? << 5)
        | reg(rt)?)
}
pub fn tbz_tbnz(bit: u8, nonzero: bool, offset: i64, rt: u8) -> Res<u32> {
    if bit > 63 {
        return Err(EmitError::BadShift);
    }
    if offset % 4 != 0 {
        return Err(EmitError::OffsetNotAligned);
    }
    let v = offset / 4;
    if !(-0x2000..=0x1fff).contains(&v) {
        return Err(EmitError::BranchOutOfRange);
    }
    Ok((((bit >> 5) & 1) as u32) << 31
        | 0b011011 << 25
        | (nonzero as u32) << 24
        | ((bit & 0x1f) as u32) << 19
        | ((v as u32 & 0x3fff) << 5)
        | reg(rt)?)
}

pub fn br(rn: u8) -> Res<u32> {
    Ok((0b110_1011 << 25) | (0b11111 << 16) | (reg(rn)? << 5))
}
pub fn blr(rn: u8) -> Res<u32> {
    Ok((0b110_1011 << 25) | (0b01 << 21) | (0b11111 << 16) | (reg(rn)? << 5))
}
pub fn ret(rn: u8) -> Res<u32> {
    Ok((0b110_1011 << 25) | (0b10 << 21) | (0b11111 << 16) | (reg(rn)? << 5))
}

// ---------------------------------------------------------------------------
// CSEL / CSINC / CSINV / CSNEG
// ---------------------------------------------------------------------------

fn csel_gen(sf: bool, op: u32, s: u32, rm: u8, cond: u8, rn: u8, rd: u8) -> Res<u32> {
    if cond > 15 {
        return Err(EmitError::BadCond(cond));
    }
    let _ = s;
    Ok((sf as u32) << 31
        | op << 30
        | 0b11010100 << 21
        | reg(rm)? << 16
        | (cond as u32) << 12
        | reg(rn)? << 5
        | reg(rd)?)
}

pub fn csel(sf: bool, rm: u8, cond: u8, rn: u8, rd: u8) -> Res<u32> {
    csel_gen(sf, 0, 0, rm, cond, rn, rd)
}
pub fn csinc(sf: bool, rm: u8, cond: u8, rn: u8, rd: u8) -> Res<u32> {
    // CSINC añade bit10=1 sobre la base CSEL (op=0,S=0).
    let mut w = csel_gen(sf, 0, 0, rm, cond, rn, rd)?;
    w |= 1 << 10;
    Ok(w)
}
pub fn csinv(sf: bool, rm: u8, cond: u8, rn: u8, rd: u8) -> Res<u32> {
    csel_gen(sf, 1, 0, rm, cond, rn, rd)
}
pub fn csneg(sf: bool, rm: u8, cond: u8, rn: u8, rd: u8) -> Res<u32> {
    let mut w = csel_gen(sf, 1, 0, rm, cond, rn, rd)?;
    w |= 1 << 10;
    Ok(w)
}

pub fn inv_cond(cond: u8) -> u8 {
    cond ^ 1
}

pub fn cset(sf: bool, rd: u8, cond: u8) -> Res<u32> {
    csinc(sf, 31, inv_cond(cond), 31, rd)
}

// ---------------------------------------------------------------------------
// AND/ORR/EOR registro
// ---------------------------------------------------------------------------

pub fn logic_reg(sf: bool, opc: u8, shift_type: u8, neg: bool, rm: u8, imm6: u8, rn: u8, rd: u8) -> Res<u32> {
    if opc > 3 || shift_type > 3 {
        return Err(EmitError::BadShift);
    }
    let max_imm6 = if sf { 64 } else { 32 };
    if imm6 >= max_imm6 {
        return Err(EmitError::BadShift);
    }
    Ok((sf as u32) << 31
        | (opc as u32) << 29
        | 0b01010 << 24
        | (shift_type as u32) << 22
        | (neg as u32) << 21
        | reg(rm)? << 16
        | (imm6 as u32) << 10
        | reg(rn)? << 5
        | reg(rd)?)
}

// ---------------------------------------------------------------------------
// Inmediatos lógicos (bitmask) y secuencias MOVZ/MOVK de 32/64 bits
// ---------------------------------------------------------------------------

/// Puerto de `convert_bitmask` (arm64_immenc.c): devuelve el packed
/// `N:immr:imms` (0x2000 | N<<12 | imms<<6 | immr) o 0 si no es codificable.
pub fn convert_bitmask(bitmask: u64) -> i32 {
    if bitmask == 0 || bitmask == u64::MAX {
        return 0;
    }
    let mut size: u64 = 6;
    let mut mask: u64;
    let mut pat: u64;
    while size > 1 {
        mask = (1u64 << (1u64 << (size - 1))) - 1;
        pat = bitmask & mask;
        if pat != ((bitmask >> (1u64 << (size - 1))) & mask) {
            break;
        }
        size -= 1;
    }
    mask = if size >= 6 { u64::MAX } else { (1u64 << (1u64 << size)) - 1 };
    pat = bitmask & mask;
    for i in 1..(7 - size) {
        let boff = i * (1u64 << size);
        if ((bitmask >> boff) & mask) != pat {
            return 0;
        }
    }
    let mut immr: i32 = 0;
    let last_bit: u64 = 1u64 << ((1u64 << size) - 1);
    if pat & 1 != 0 {
        while pat & last_bit != 0 {
            pat = ((pat.wrapping_sub(last_bit)) << 1) | 1;
            immr += 1;
        }
    } else {
        immr = (1u64 << size) as i32;
        while pat & 1 == 0 {
            pat >>= 1;
            immr -= 1;
        }
    }
    if pat & (pat.wrapping_add(1)) != 0 {
        return 0;
    }
    let mut to = 1u32;
    while pat & (1u64 << to) != 0 {
        to += 1;
    }
    (0x2000 + (((size == 6) as i32) << 12) + ((((0x1E << size) & 0x3F) + (to as i32 - 1)) << 6) + immr) as i32
}

/// ORR (registro destino, xZR, inmediato lógico ya codificado por
/// `convert_bitmask`): `mask` = packed N:immr:imms.
pub fn orr_mask_imm(sf: bool, mask: i32, rd: u8) -> Res<u32> {
    let n = ((mask >> 12) & 1) as u32;
    let immr = (mask & 0x3f) as u32;
    let imms = ((mask >> 6) & 0x3f) as u32;
    Ok(((sf as u32) << 31)
        | (0b01 << 29)
        | (0b100100 << 23)
        | n << 22
        | immr << 16
        | imms << 10
        | 31 << 5
        | reg(rd)?)
}

/// Secuencia de carga de constante 32 bits (espejo de `arm64_move32`):
/// devuelve (palabras, n).
pub fn move32_sequence(val: u32, rd: u8) -> Res<([u32; 2], usize)> {
    for i in 0..2u32 {
        if val & (0xffffu32 << (i * 16)) == val {
            return Ok(([movz(false, i as u8, (val >> (i * 16)) as u16, rd)?, 0], 1));
        }
    }
    for i in 0..2u32 {
        let nv = !val;
        if nv & (0xffffu32 << (i * 16)) == nv {
            return Ok(([movn(false, i as u8, (nv >> (i * 16)) as u16, rd)?, 0], 1));
        }
    }
    let mask = convert_bitmask(((val as u64) << 32) | val as u64);
    if mask != 0 {
        return Ok(([orr_mask_imm(false, mask, rd)?, 0], 1));
    }
    Ok((
        [
            movz(false, 0, (val & 0xffff) as u16, rd)?,
            movk(false, 1, (val >> 16) as u16, rd)?,
        ],
        2,
    ))
}

/// Secuencia de carga de constante 64 bits (espejo de `arm64_move64`).
pub fn move64_sequence(val: u64, rd: u8) -> Res<([u32; 4], usize)> {
    for i in 0..4u32 {
        if val & (0xffffu64 << (i * 16)) == val {
            return Ok(([movz(true, i as u8, (val >> (i * 16)) as u16, rd)?, 0, 0, 0], 1));
        }
    }
    for i in 0..4u32 {
        let nv = !val;
        if nv & (0xffffu64 << (i * 16)) == nv {
            return Ok(([movn(true, i as u8, (nv >> (i * 16)) as u16, rd)?, 0, 0, 0], 1));
        }
    }
    let mask = convert_bitmask(val);
    if mask != 0 {
        return Ok(([orr_mask_imm(true, mask, rd)?, 0, 0, 0], 1));
    }
    if (val & 0xffff_ffff) == val {
        let (w, n) = move32_sequence(val as u32, rd)?;
        return Ok(([w[0], w[1], 0, 0], n));
    }
    let mut words = [0u32; 4];
    let mut n = 0usize;
    if val & 0xffff_0000_0000_0000 == 0xffff_0000_0000_0000 {
        // Negativos: primer chunk no-cero de ~val va con MOVN, resto MOVK.
        for i in 0..3u32 {
            let chunk = ((!val) >> (i * 16)) & 0xffff;
            if chunk != 0 {
                words[n] = if n == 0 {
                    movn(true, i as u8, chunk as u16, rd)?
                } else {
                    movk(true, i as u8, (val >> (i * 16)) as u16, rd)?
                };
                n += 1;
            }
        }
        return Ok((words, n));
    }
    for i in 0..4u32 {
        let chunk = (val >> (i * 16)) & 0xffff;
        if chunk != 0 {
            words[n] = if n == 0 {
                movz(true, i as u8, chunk as u16, rd)?
            } else {
                movk(true, i as u8, chunk as u16, rd)?
            };
            n += 1;
        }
    }
    Ok((words, n))
}

// ---------------------------------------------------------------------------
// Fase 8.2: planificador de secuencias ALU con inmediato
// ---------------------------------------------------------------------------

pub const BOX64_ARM64_ALU_ADD: u32 = 0;
pub const BOX64_ARM64_ALU_SUB: u32 = 1;
pub const BOX64_ARM64_ALU_AND: u32 = 2;
pub const BOX64_ARM64_ALU_OR: u32 = 3;
pub const BOX64_ARM64_ALU_XOR: u32 = 4;
pub const BOX64_ARM64_ALU_SHL: u32 = 5;
pub const BOX64_ARM64_ALU_SHR: u32 = 6;
pub const BOX64_ARM64_ALU_SAR: u32 = 7;

/// Codificación UBFM/SBFM para shifts inmediatos (LSL/LSR/ASR alias).
fn bfm_imm(sf: bool, opc: u32, immr: u32, imms: u32, rn: u8, rd: u8) -> Res<u32> {
    let n = sf as u32;
    Ok(((sf as u32) << 31)
        | (opc << 29)
        | (0b100110 << 23)
        | n << 22
        | (immr & 0x3f) << 16
        | (imms & 0x3f) << 10
        | reg(rn)? << 5
        | reg(rd)?)
}

/// Planifica `op dst, src, imm` (o `op dst, src, imm` con flags si
/// `setflags`) devolviendo las palabras exactas a emitir. Es la *única*
/// fuente de la secuencia: pass0/2 cuentan estas palabras y pass3 las
/// escribe, así que el conteo no puede divergir entre pasadas.
///
/// Decisiones (espejo de los `emit_*c` de C):
/// - ADD/SUB: inmediato directo si `0 <= imm <= 0xfff`; si no, materializa
///   en `scratch` (MOV64/MOV32) y opera por registro.
/// - AND/ORR/EOR: una instrucción si el inmediato es bitmask válido
///   (con `setflags` → ANDS/EOR no, solo AND tiene variante S aquí);
///   XOR con inmediato todo-unos usa MVN; si no, materializa + registro.
/// - SHL/SHR/SAR: una instrucción UBFM/SBFM (validando el conteo).
pub fn alu_imm_seq(
    op: u32,
    is64: bool,
    setflags: bool,
    dst: u8,
    src: u8,
    scratch: u8,
    imm: i64,
) -> Res<([u32; 6], usize)> {
    let sf = is64;
    match op {
        BOX64_ARM64_ALU_ADD | BOX64_ARM64_ALU_SUB => {
            let sub = op == BOX64_ARM64_ALU_SUB;
            if (0..=0xfff).contains(&imm) {
                Ok(([addsub_imm(sf, sub, setflags, false, imm as u16, src, dst)?, 0, 0, 0, 0, 0], 1))
            } else {
                let mut words = [0u32; 6];
                let (seq, n) = if is64 {
                    move64_sequence(imm as u64, scratch)?
                } else {
                    let (w, n) = move32_sequence(imm as u32, scratch)?;
                    ([w[0], w[1], 0, 0], n)
                };
                for (i, &w) in seq.iter().take(n).enumerate() {
                    words[i] = w;
                }
                words[n] = addsub_reg(sf, sub, setflags, 0, scratch, 0, src, dst)?;
                Ok((words, n + 1))
            }
        }
        BOX64_ARM64_ALU_AND | BOX64_ARM64_ALU_OR | BOX64_ARM64_ALU_XOR => {
            let opc: u32 = match op {
                BOX64_ARM64_ALU_AND => 0b00,
                BOX64_ARM64_ALU_OR => 0b01,
                _ => 0b10,
            };
            let maskval: u64 = if is64 {
                imm as u64
            } else {
                ((imm as u32 as u64) << 32) | imm as u32 as u64
            };
            let mask = convert_bitmask(maskval);
            if mask != 0 {
                let opc_eff = if op == BOX64_ARM64_ALU_AND && setflags { 0b11 } else { opc };
                let n = ((mask >> 12) & 1) as u32;
                let immr = (mask & 0x3f) as u32;
                let imms = ((mask >> 6) & 0x3f) as u32;
                let w = (sf as u32) << 31
                    | opc_eff << 29
                    | 0b100100 << 23
                    | n << 22
                    | immr << 16
                    | imms << 10
                    | reg(src)? << 5
                    | reg(dst)?;
                return Ok(([w, 0, 0, 0, 0, 0], 1));
            }
            if op == BOX64_ARM64_ALU_XOR
                && ((is64 && imm == -1) || (!is64 && imm as u32 == 0xffff_ffff))
            {
                // MVN: ORN dst, XZR, src
                return Ok(([logic_reg(sf, 0b01, 0, true, src, 0, 31, dst)?, 0, 0, 0, 0, 0], 1));
            }
            let mut words = [0u32; 6];
            let (seq, n) = if is64 {
                move64_sequence(imm as u64, scratch)?
            } else {
                let (w, n) = move32_sequence(imm as u32, scratch)?;
                ([w[0], w[1], 0, 0], n)
            };
            for (i, &w) in seq.iter().enumerate() {
                words[i] = w;
            }
            let opc_eff = if op == BOX64_ARM64_ALU_AND && setflags { 0b11 } else { opc };
            words[n] = logic_reg(sf, opc_eff as u8, 0, false, scratch, 0, src, dst)?;
            Ok((words, n + 1))
        }
        BOX64_ARM64_ALU_SHL | BOX64_ARM64_ALU_SHR | BOX64_ARM64_ALU_SAR => {
            let bits: i64 = if is64 { 64 } else { 32 };
            if imm < 0 || imm >= bits {
                return Err(EmitError::BadShift);
            }
            let sh = imm as u32;
            let w = match op {
                BOX64_ARM64_ALU_SHL => bfm_imm(sf, 0b10, (bits as u32 - sh) % (bits as u32), bits as u32 - 1 - sh, src, dst)?,
                BOX64_ARM64_ALU_SHR => bfm_imm(sf, 0b10, sh, bits as u32 - 1, src, dst)?,
                _ => bfm_imm(sf, 0b00, sh, bits as u32 - 1, src, dst)?,
            };
            Ok(([w, 0, 0, 0, 0, 0], 1))
        }
        _ => Err(EmitError::ImmOutOfRange),
    }
}

/// FFI del planificador: 0 ok (palabras+cuenta escritos), -1 error
/// (salidas intactas).
///
/// # Safety (C side)
/// `out_words` con capacidad para 6 u32; `out_n` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_alu_imm_seq(
    op: u32,
    is64: c_int,
    setflags: c_int,
    dst: u8,
    src: u8,
    scratch: u8,
    imm: i64,
    out_words: *mut u32,
    out_n: *mut u32,
) -> c_int {
    if out_words.is_null() {
        return -1;
    }
    match alu_imm_seq(op, is64 != 0, setflags != 0, dst, src, scratch, imm) {
        Ok((words, n)) => {
            // SAFETY: capacidad garantizada por contrato (6 palabras).
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), out_words, n);
                if !out_n.is_null() {
                    *out_n = n as u32;
                }
            }
            0
        }
        Err(_) => -1,
    }
}

// ---------------------------------------------------------------------------
// Fase 8.3: planificadores CMP (SUBS) y TST (ANDS) con inmediato
// ---------------------------------------------------------------------------

/// Planifica `CMP rn, imm` registrando el resultado en `dst` (el DynaRec
/// de Box64 usa un scratch como res para PF/AF; `dst=31` da el CMP
/// clásico con XZR/WZR). imm12 directo si cabe; si no, materializa en
/// `scratch` y SUBS por registro. Misma función en todas las pasadas.
pub fn cmp_imm_seq(is64: bool, dst: u8, rn: u8, scratch: u8, imm: i64) -> Res<([u32; 6], usize)> {
    if (0..=0xfff).contains(&imm) {
        return Ok(([addsub_imm(is64, true, true, false, imm as u16, rn, dst)?, 0, 0, 0, 0, 0], 1));
    }
    let mut words = [0u32; 6];
    let (seq, n) = if is64 {
        move64_sequence(imm as u64, scratch)?
    } else {
        let (w, n) = move32_sequence(imm as u32, scratch)?;
        ([w[0], w[1], 0, 0], n)
    };
    for (i, &w) in seq.iter().take(n).enumerate() {
        words[i] = w;
    }
    words[n] = addsub_reg(is64, true, true, 0, scratch, 0, rn, dst)?;
    Ok((words, n + 1))
}

/// Planifica `TST rn, imm` con resultado en `dst` (Box64 usa un scratch
/// como res para PF; `dst=31` da el TST clásico con XZR/WZR). Una
/// instrucción ANDS inmediata si el valor es bitmask válido; si no,
/// materializa en `scratch` y ANDS por registro.
pub fn tst_imm_seq(is64: bool, dst: u8, rn: u8, scratch: u8, imm: i64) -> Res<([u32; 6], usize)> {
    let maskval: u64 = if is64 {
        imm as u64
    } else {
        ((imm as u32 as u64) << 32) | imm as u32 as u64
    };
    let mask = convert_bitmask(maskval);
    if mask != 0 {
        let n = ((mask >> 12) & 1) as u32;
        let immr = (mask & 0x3f) as u32;
        let imms = ((mask >> 6) & 0x3f) as u32;
        let w = (is64 as u32) << 31
            | 0b11 << 29
            | 0b100100 << 23
            | n << 22
            | immr << 16
            | imms << 10
            | reg(rn)? << 5
            | reg(dst)?;
        return Ok(([w, 0, 0, 0, 0, 0], 1));
    }
    let mut words = [0u32; 6];
    let (seq, n) = if is64 {
        move64_sequence(imm as u64, scratch)?
    } else {
        let (w, n) = move32_sequence(imm as u32, scratch)?;
        ([w[0], w[1], 0, 0], n)
    };
    for (i, &w) in seq.iter().take(n).enumerate() {
        words[i] = w;
    }
    words[n] = logic_reg(is64, 0b11, 0, false, scratch, 0, rn, dst)?;
    Ok((words, n + 1))
}

/// FFI CMP-inmediato: 0 ok (palabras+cuenta), -1 error (salidas intactas).
///
/// # Safety (C side)
/// `out_words` con capacidad para 6 u32; `out_n` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_cmp_imm_seq(
    is64: c_int,
    dst: u8,
    rn: u8,
    scratch: u8,
    imm: i64,
    out_words: *mut u32,
    out_n: *mut u32,
) -> c_int {
    if out_words.is_null() {
        return -1;
    }
    match cmp_imm_seq(is64 != 0, dst, rn, scratch, imm) {
        Ok((words, n)) => {
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), out_words, n);
                if !out_n.is_null() {
                    *out_n = n as u32;
                }
            }
            0
        }
        Err(_) => -1,
    }
}

/// FFI TST-inmediato: 0 ok (palabras+cuenta), -1 error (salidas intactas).
///
/// # Safety (C side)
/// `out_words` con capacidad para 6 u32; `out_n` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_tst_imm_seq(
    is64: c_int,
    dst: u8,
    rn: u8,
    scratch: u8,
    imm: i64,
    out_words: *mut u32,
    out_n: *mut u32,
) -> c_int {
    if out_words.is_null() {
        return -1;
    }
    match tst_imm_seq(is64 != 0, dst, rn, scratch, imm) {
        Ok((words, n)) => {
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), out_words, n);
                if !out_n.is_null() {
                    *out_n = n as u32;
                }
            }
            0
        }
        Err(_) => -1,
    }
}

/// FFI palabra única ADD/SUB registro (con shift tipo/imm6): 0 ok,
/// -1 error (salida intacta). Para núcleos tipo `SUBSw_REG_LSL`.
///
/// # Safety (C side)
/// `out_word` válido o nulo (nulo ⇒ solo validación).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_addsub_reg_word(
    sf: c_int,
    sub: c_int,
    setflags: c_int,
    shift_type: u8,
    rm: u8,
    imm6: u8,
    rn: u8,
    rd: u8,
    out_word: *mut u32,
) -> c_int {
    match addsub_reg(sf != 0, sub != 0, setflags != 0, shift_type, rm, imm6, rn, rd) {
        Ok(w) => {
            if !out_word.is_null() {
                unsafe { *out_word = w };
            }
            0
        }
        Err(_) => -1,
    }
}

/// FFI palabra única lógica registro (con shift): 0 ok, -1 error.
/// Para núcleos tipo `ANDSw_REG_LSL` (opc=3, shift=LSL, imm6=16/24).
///
/// # Safety (C side)
/// `out_word` válido o nulo (nulo ⇒ solo validación).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_logic_reg_word(
    sf: c_int,
    opc: u8,
    shift_type: u8,
    neg: c_int,
    rm: u8,
    imm6: u8,
    rn: u8,
    rd: u8,
    out_word: *mut u32,
) -> c_int {
    match logic_reg(sf != 0, opc, shift_type, neg != 0, rm, imm6, rn, rd) {
        Ok(w) => {
            if !out_word.is_null() {
                unsafe { *out_word = w };
            }
            0
        }
        Err(_) => -1,
    }
}

// ---------------------------------------------------------------------------
// Parches de salto (campos imm de palabras ya emitidas)
// ---------------------------------------------------------------------------

pub fn patch_b(word: &mut u32, offset: i64) -> Res<()> {
    let imm = branch26(offset)?;
    *word = (*word & !0x3ff_ffff) | imm;
    Ok(())
}

pub fn patch_bcond(word: &mut u32, offset: i64) -> Res<()> {
    let imm = branch19(offset)?;
    *word = (*word & !(0x7_ffff << 5)) | (imm << 5);
    Ok(())
}

pub fn patch_cbz(word: &mut u32, offset: i64) -> Res<()> {
    let imm = branch19(offset)?;
    *word = (*word & !(0x7_ffff << 5)) | (imm << 5);
    Ok(())
}

/// FFI parcheo B/BL (imm26): 0 ok, -1 fuera de rango (palabra intacta).
///
/// # Safety (C side)
/// `word` debe apuntar a una instrucción ya emitida o plantilla válida.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_patch_b(word: *mut u32, offset: i64) -> c_int {
    if word.is_null() {
        return -1;
    }
    // SAFETY: contrato del llamante (puntero a palabra de instrucción).
    match patch_b(unsafe { &mut *word }, offset) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// FFI parcheo B.cond (imm19): 0 ok, -1 fuera de rango (palabra intacta).
///
/// # Safety (C side)
/// `word` debe apuntar a una instrucción ya emitida o plantilla válida.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_patch_bcond(word: *mut u32, offset: i64) -> c_int {
    if word.is_null() {
        return -1;
    }
    match patch_bcond(unsafe { &mut *word }, offset) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// FFI parcheo CBZ/CBNZ (imm19): 0 ok, -1 fuera de rango (palabra intacta).
///
/// # Safety (C side)
/// `word` debe apuntar a una instrucción ya emitida o plantilla válida.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_patch_cbz(word: *mut u32, offset: i64) -> c_int {
    if word.is_null() {
        return -1;
    }
    match patch_cbz(unsafe { &mut *word }, offset) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

// ---------------------------------------------------------------------------
// Emisor acotado sobre un buffer del llamante
// ---------------------------------------------------------------------------

pub struct Arm64Emitter<'a> {
    buf: &'a mut [u32],
    pos: usize,
}

impl<'a> Arm64Emitter<'a> {
    pub fn new(buf: &'a mut [u32]) -> Self {
        Arm64Emitter { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Única escritura al buffer: jamás fuera de límites.
    pub fn emit(&mut self, word: u32) -> Res<()> {
        if self.pos >= self.buf.len() {
            return Err(EmitError::BufferFull);
        }
        self.buf[self.pos] = word;
        self.pos += 1;
        Ok(())
    }

    pub fn emit_all(&mut self, words: &[u32]) -> Res<()> {
        for &w in words {
            self.emit(w)?;
        }
        Ok(())
    }

    pub fn emit_movz_lsl(&mut self, sf: bool, imm16: u16, shift: u32, rd: u8) -> Res<()> {
        self.emit(movz_lsl(sf, imm16, shift, rd)?)
    }
    pub fn emit_movk_lsl(&mut self, sf: bool, imm16: u16, shift: u32, rd: u8) -> Res<()> {
        self.emit(movk_lsl(sf, imm16, shift, rd)?)
    }
    pub fn emit_add_imm(&mut self, sf: bool, imm12: u16, rn: u8, rd: u8) -> Res<()> {
        self.emit(addsub_imm(sf, false, false, false, imm12, rn, rd)?)
    }
    pub fn emit_sub_imm(&mut self, sf: bool, imm12: u16, rn: u8, rd: u8) -> Res<()> {
        self.emit(addsub_imm(sf, true, false, false, imm12, rn, rd)?)
    }
    pub fn emit_ldst_unsigned(&mut self, size_log2: u8, load: bool, off: u32, rn: u8, rt: u8) -> Res<()> {
        self.emit(ldst_unsigned(size_log2, load, off, rn, rt)?)
    }
    /// Salto relativo a *esta* instrucción (offset en bytes, múltiplo de 4).
    pub fn emit_b_rel(&mut self, offset: i64) -> Res<()> {
        self.emit(b(offset)?)
    }
    pub fn emit_bl_rel(&mut self, offset: i64) -> Res<()> {
        self.emit(bl(offset)?)
    }
    pub fn emit_bcond_rel(&mut self, cond: u8, offset: i64) -> Res<()> {
        self.emit(bcond(cond, offset)?)
    }
    pub fn emit_ret(&mut self, rn: u8) -> Res<()> {
        self.emit(ret(rn)?)
    }
}

// ---------------------------------------------------------------------------
// Tabla compacta de instrucciones (preparación Fase 7.2)
// ---------------------------------------------------------------------------

/// Entrada compacta x64 -> nativo para la tabla de saltos internos.
/// (El `instruction_arm64_t` completo de C tiene ~30 campos de estado del
/// compilador; esto es solo el índice de mapeo necesario para resolver
/// saltos entre instrucciones traducidas.)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Box64InstTrack {
    pub x64_addr: u64,
    pub native_addr: u64,
    pub size: u32,
    pub pred_sz: u32,
}

/// Tabla creciente ordenada por dirección x86 (búsqueda binaria).
#[derive(Debug, Default)]
pub struct InstTable {
    entries: Vec<Box64InstTrack>,
}

impl InstTable {
    pub fn new() -> Self {
        InstTable { entries: Vec::new() }
    }

    pub fn push(&mut self, x64_addr: u64, native_addr: u64, size: u32, pred_sz: u32) {
        self.entries.push(Box64InstTrack {
            x64_addr,
            native_addr,
            size,
            pred_sz,
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Índice de la instrucción que empieza exactamente en `x64_addr`.
    pub fn find_exact(&self, x64_addr: u64) -> Option<usize> {
        self.entries
            .binary_search_by_key(&x64_addr, |e| e.x64_addr)
            .ok()
    }

    pub fn native_addr_of(&self, x64_addr: u64) -> Option<u64> {
        self.find_exact(x64_addr)
            .map(|i| self.entries[i].native_addr)
    }
}

// ---------------------------------------------------------------------------
// FFI mínima (para el futuro cableado en pasadas del DynaRec)
// ---------------------------------------------------------------------------

fn put_out(out: *mut u32, word: u32, ok: bool) -> c_int {
    if !ok {
        return -1;
    }
    if !out.is_null() {
        // SAFETY: salida válida o nula por contrato C.
        unsafe { *out = word };
    }
    0
}

/// Codifica B/BL: 0 ok, -1 error (rango/alineación, `*out` intacto).
///
/// # Safety (C side)
/// `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_encode_b(offset: i64, link: c_int, out: *mut u32) -> c_int {
    let r = if link != 0 { bl(offset) } else { b(offset) };
    match r {
        Ok(w) => put_out(out, w, true),
        Err(_) => -1,
    }
}

/// Codifica B.cond: 0 ok, -1 error.
///
/// # Safety (C side)
/// `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_encode_bcond(cond: u8, offset: i64, out: *mut u32) -> c_int {
    match bcond(cond, offset) {
        Ok(w) => put_out(out, w, true),
        Err(_) => -1,
    }
}

/// Codifica un salto CBZ/CBNZ: 0 ok, -1 error.
///
/// # Safety (C side)
/// `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_encode_cbz(
    sf: c_int,
    nonzero: c_int,
    offset: i64,
    rt: u8,
    out: *mut u32,
) -> c_int {
    match cbz_cbnz(sf != 0, nonzero != 0, offset, rt) {
        Ok(w) => put_out(out, w, true),
        Err(_) => -1,
    }
}

/// Codifica MOVZ/MOVK (opc: 0=MOVN, 2=MOVZ, 3=MOVK): 0 ok, -1 error.
///
/// # Safety (C side)
/// `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_encode_movwide(
    sf: c_int,
    opc: u32,
    hw: u8,
    imm16: u16,
    rd: u8,
    out: *mut u32,
) -> c_int {
    let r = mov_wide(sf != 0, opc, hw, imm16, rd);
    match r {
        Ok(w) => put_out(out, w, true),
        Err(_) => -1,
    }
}

/// Secuencia MOV64x lista para EMIT: escribe hasta 4 palabras y su
/// cuenta. 0 ok, -1 error (reg > 31 o salidas nulas).
///
/// # Safety (C side)
/// `out_words` debe tener capacidad para 4 u32; `out_n` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_move64_seq(
    val: u64,
    rd: u8,
    out_words: *mut u32,
    out_n: *mut u32,
) -> c_int {
    if out_words.is_null() {
        return -1;
    }
    match move64_sequence(val, rd) {
        Ok((words, n)) => {
            // SAFETY: capacidad garantizada por contrato (4 palabras).
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), out_words, n);
                if !out_n.is_null() {
                    *out_n = n as u32;
                }
            }
            0
        }
        Err(_) => -1,
    }
}

/// Secuencia MOV32w lista para EMIT (hasta 2 palabras): 0 ok, -1 error.
///
/// # Safety (C side)
/// `out_words` debe tener capacidad para 2 u32; `out_n` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_arm64_move32_seq(
    val: u32,
    rd: u8,
    out_words: *mut u32,
    out_n: *mut u32,
) -> c_int {
    if out_words.is_null() {
        return -1;
    }
    match move32_sequence(val, rd) {
        Ok((words, n)) => {
            // SAFETY: capacidad garantizada por contrato (2 palabras).
            unsafe {
                core::ptr::copy_nonoverlapping(words.as_ptr(), out_words, n);
                if !out_n.is_null() {
                    *out_n = n as u32;
                }
            }
            0
        }
        Err(_) => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectores_movwide() {
        assert_eq!(movz(true, 0, 0, 0).unwrap(), 0xD280_0000);
        assert_eq!(movz(true, 0, 0x1234, 0).unwrap(), 0xD282_4680);
        assert_eq!(movz_lsl(true, 0xabcd, 16, 3).unwrap(), 0xD2B5_79A3);
        assert_eq!(movk_lsl(false, 0x5678, 16, 5).unwrap(), 0x72AA_CF05);
        // MOVN x0, #0 -> todo a unos
        assert_eq!(movn(true, 0, 0, 0).unwrap(), 0x9280_0000);
        // hw fuera de rango para 32 bits / shift no múltiplo de 16
        assert_eq!(movz(false, 2, 0, 0), Err(EmitError::BadShift));
        assert_eq!(movz_lsl(true, 0, 8, 0), Err(EmitError::BadShift));
        assert_eq!(movz_lsl(true, 0, 64, 0), Err(EmitError::BadShift));
        assert_eq!(movz(true, 0, 0, 32), Err(EmitError::BadReg(32)));
    }

    #[test]
    fn vectores_add_sub_cmp() {
        assert_eq!(addsub_imm(true, false, false, false, 1, 1, 0).unwrap(), 0x9100_0420);
        assert_eq!(addsub_imm(true, true, false, false, 1, 0, 0).unwrap(), 0xD100_0400);
        assert_eq!(addsub_imm(true, false, false, true, 0xfff, 1, 0).unwrap(), 0x917F_FC20);
        assert_eq!(addsub_reg(true, false, false, 0, 4, 3, 3, 2).unwrap(), 0x8B04_0C62);
        assert_eq!(cmp_reg(true, 0, 2, 0, 1).unwrap(), 0xEB02_003F);
        assert_eq!(cmp_imm(true, false, 5, 1).unwrap(), 0xF100_143F);
        // imm12 fuera de rango ya no se trunca en silencio
        assert_eq!(addsub_imm(true, false, false, false, 0x1000, 1, 0), Err(EmitError::ImmOutOfRange));
        // imm6 >= 32 en modo w
        assert_eq!(addsub_reg(false, false, false, 0, 1, 32, 1, 0), Err(EmitError::BadShift));
    }

    #[test]
    fn vectores_ldst() {
        assert_eq!(ldst_unsigned(3, true, 8, 1, 0).unwrap(), 0xF940_0420);
        assert_eq!(ldst_unsigned(3, false, 8, 1, 0).unwrap(), 0xF900_0420);
        assert_eq!(ldst_unsigned(0, true, 5, 3, 2).unwrap(), 0x3940_1462);
        assert_eq!(ldst_unsigned(1, true, 6, 3, 2).unwrap(), 0x7940_0C62);
        // offset no múltiplo del acceso / demasiado grande escalado
        assert_eq!(ldst_unsigned(3, true, 7, 1, 0), Err(EmitError::OffsetNotAligned));
        assert_eq!(ldst_unsigned(3, true, 8 * 4096, 1, 0), Err(EmitError::ImmOutOfRange));
        // LDUR/STUR imm9
        assert_eq!(ldur(3, -8, 1, 0).unwrap(), 0xF85F_8020);
        assert_eq!(ldur(3, 256, 1, 0), Err(EmitError::ImmOutOfRange));
        // registro con extensión SXTW
        assert_eq!(ldst_reg(3, true, 2, 0b110, false, 1, 0).unwrap(), 0xF862_C820);
    }

    #[test]
    fn vectores_saltos_y_adr() {
        assert_eq!(b(0).unwrap(), 0x1400_0000);
        assert_eq!(b(0x1000).unwrap(), 0x1400_0400);
        assert_eq!(bl(-8).unwrap(), 0x97FF_FFFE);
        assert_eq!(bcond(0, 0x40).unwrap(), 0x5400_0200);
        assert_eq!(bcond(1, -16).unwrap(), 0x54FF_FF81);
        assert_eq!(cbz_cbnz(true, false, 0, 0).unwrap(), 0xB400_0000);
        assert_eq!(cbz_cbnz(false, true, 32, 5).unwrap(), 0x3500_0105);
        assert_eq!(ret(30).unwrap(), 0xD65F_03C0);
        assert_eq!(br(16).unwrap(), 0xD61F_0200);
        assert_eq!(blr(3).unwrap(), 0xD63F_0060);
        assert_eq!(adr(0, 0).unwrap(), 0x1000_0000);
        assert_eq!(adr(0x100, 1).unwrap(), 0x1000_0801);
        assert_eq!(adrp(0, 0).unwrap(), 0x9000_0000);
        assert_eq!(adrp(0xffff_f000, 2).unwrap(), 0xF07F_FFE2);
        // fuera de rango: jamás truncar
        assert_eq!(b(0x800_0000), Err(EmitError::BranchOutOfRange)); // +128MiB
        assert_eq!(b(-0x800_0004), Err(EmitError::BranchOutOfRange));
        assert_eq!(bl(0x800_0000), Err(EmitError::BranchOutOfRange));
        assert_eq!(bcond(0, 0x10_0000), Err(EmitError::BranchOutOfRange)); // +1MiB
        assert_eq!(bcond(16, 0), Err(EmitError::BadCond(16)));
        assert_eq!(cbz_cbnz(true, true, 2, 0), Err(EmitError::OffsetNotAligned));
        assert_eq!(adr(0x10_0000, 0), Err(EmitError::ImmOutOfRange));
        assert_eq!(adr(2, 0), Err(EmitError::OffsetNotAligned));
        assert_eq!(tbz_tbnz(63, false, 0x8000, 1), Err(EmitError::BranchOutOfRange));
        assert_eq!(tbz_tbnz(64, false, 0, 1), Err(EmitError::BadShift));
    }

    #[test]
    fn csel_y_cset() {
        assert_eq!(csel(true, 2, 0, 1, 0).unwrap(), 0x9A82_0020);
        assert_eq!(csel(false, 7, 1, 6, 5).unwrap(), 0x1A87_10C5);
        // CSET x0, EQ = CSINC x0, xzr, xzr, NE(1)
        assert_eq!(cset(true, 0, 0).unwrap(), csinc(true, 31, 1, 31, 0).unwrap());
        assert_eq!(csel(true, 2, 16, 1, 0), Err(EmitError::BadCond(16)));
    }

    #[test]
    fn emisor_acotado() {
        let mut buf = [0xdead_beefu32; 3];
        {
            let mut e = Arm64Emitter::new(&mut buf);
            e.emit_movz_lsl(true, 0x1234, 0, 0).unwrap();
            e.emit_add_imm(true, 1, 0, 0).unwrap();
            e.emit_b_rel(-8).unwrap();
            assert_eq!(e.position(), 3);
            assert_eq!(e.emit_ret(30), Err(EmitError::BufferFull));
            assert_eq!(e.position(), 3);
        }
        assert_eq!(buf[0], 0xD282_4680);
        assert_eq!(buf[1], 0x9100_0400);
        assert_eq!(buf[2], 0x17FF_FFFE);
    }

    #[test]
    fn parches_de_salto() {
        let mut w = bl(0).unwrap();
        patch_b(&mut w, -8).unwrap();
        assert_eq!(w, bl(-8).unwrap());
        assert_eq!(patch_b(&mut w, 0x800_0000), Err(EmitError::BranchOutOfRange));
        let mut w = bcond(0, 0).unwrap();
        patch_bcond(&mut w, 0x40).unwrap();
        assert_eq!(w, bcond(0, 0x40).unwrap());
        let mut w = cbz_cbnz(true, false, 0, 3).unwrap();
        patch_cbz(&mut w, -4).unwrap();
        assert_eq!(w, cbz_cbnz(true, false, -4, 3).unwrap());
    }

    #[test]
    fn tabla_instrucciones() {
        assert_eq!(std::mem::size_of::<Box64InstTrack>(), 24);
        assert_eq!(core::mem::offset_of!(Box64InstTrack, native_addr), 8);
        let mut t = InstTable::new();
        assert!(t.is_empty());
        t.push(0x400000, 0x1000, 16, 0);
        t.push(0x400010, 0x1010, 8, 1);
        t.push(0x400020, 0x1020, 4, 2);
        assert_eq!(t.len(), 3);
        assert_eq!(t.native_addr_of(0x400010), Some(0x1010));
        assert_eq!(t.native_addr_of(0x400011), None);
        assert_eq!(t.find_exact(0x400020), Some(2));
    }

    #[test]
    fn secuencias_move() {
        // Simple: una sola palabra
        let (w, n) = move64_sequence(0x1234, 0).unwrap();
        assert_eq!((n, w[0]), (1, movz(true, 0, 0x1234, 0).unwrap()));
        let (w, n) = move64_sequence(0, 3).unwrap();
        assert_eq!((n, w[0]), (1, 0xD280_0003));
        let (w, n) = move64_sequence(u64::MAX, 0).unwrap();
        assert_eq!((n, w[0]), (1, movn(true, 0, 0, 0).unwrap()));
        // 32 bits que no caben en un lane: MOVZ+MOVK (2 palabras)
        let (w, n) = move32_sequence(0x1234_5678, 1).unwrap();
        assert_eq!(n, 2);
        assert_eq!(w[0], movz(false, 0, 0x5678, 1).unwrap());
        assert_eq!(w[1], movk(false, 1, 0x1234, 1).unwrap());
        // Bitmask encodable: una sola ORR (vectores calculados en Python)
        let (w, n) = move64_sequence(0x5555_5555_5555_5555, 0).unwrap();
        assert_eq!((n, w[0]), (1, 0xB200_F3E0));
        let (w, n) = move32_sequence(0x5555_5555, 0).unwrap();
        assert_eq!((n, w[0]), (1, 0x3200_F3E0));
        // Genérico 64 bits: MOVZ + 3 MOVK
        let (w, n) = move64_sequence(0x0123_4567_89AB_CDEF, 2).unwrap();
        assert_eq!(n, 4);
        assert_eq!(w[0], movz(true, 0, 0xCDEF, 2).unwrap());
        assert_eq!(w[3], movk(true, 3, 0x0123, 2).unwrap());
        // Negativo con chunks en ~val: MOVN en el primer chunk no-cero
        let (w, n) = move64_sequence(0xF000_FFFF_FFFF_FFFF, 1).unwrap();
        assert_eq!(n, 1);
        assert_eq!(w[0], movn(true, 3, 0x0FFF, 1).unwrap());
        // Registro inválido
        assert!(move64_sequence(0, 32).is_err());
    }

    #[test]
    fn convert_bitmask_vectores() {
        assert_eq!(convert_bitmask(0), 0);
        assert_eq!(convert_bitmask(u64::MAX), 0);
        assert_eq!(convert_bitmask(0x5555_5555_5555_5555), 0x2F00);
        assert_eq!(convert_bitmask(0x3333_3333_3333_3333), 0x2E40);
        // No encodable: patrón no repetible
        assert_eq!(convert_bitmask(0x0123_4567_89AB_CDEF), 0);
    }

    #[test]
    fn alu_imm_bordes() {
        // ADD/SUB imm12 directo (incl. 0 y 0xfff): 1 palabra
        for imm in [0i64, 1, 0xfff] {
            let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, true, false, 0, 1, 2, imm).unwrap();
            assert_eq!(n, 1);
            assert_eq!(w[0], addsub_imm(true, false, false, false, imm as u16, 1, 0).unwrap());
        }
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, true, false, 0, 1, 2, 0xfff).unwrap();
        assert_eq!((n, w[0]), (1, 0x913F_FC20));
        // SUB con flags: ADDS/SUBS por registro tras materializar
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SUB, true, true, 0, 1, 2, -1).unwrap();
        assert_eq!(n, 2); // MOVN + SUBS(reg)
        assert_eq!(w[0], movn(true, 0, 0, 2).unwrap());
        assert_eq!(w[1], 0xEB02_0020);
        // Fuera de imm12: ADD 0x1000 -> MOVZ + ADD(reg) = 2
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, true, false, 0, 1, 2, 0x1000).unwrap();
        assert_eq!(n, 2);
        assert_eq!(w[0], 0xD282_0002);
        assert_eq!(w[1], addsub_reg(true, false, false, 0, 2, 0, 1, 0).unwrap());
        // Constante 64 arbitraria: MOVZ+3*MOVK + ADD(reg) = 5
        let (_, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, true, false, 0, 1, 2, 0x0123_4567_89AB_CDEFu64 as i64).unwrap();
        assert_eq!(n, 5);
        // 32 bits fuera de imm12: MOV32 (2 palabras) + ADDw(reg) = 3
        let (_, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, false, false, 0, 1, 2, 0x1234_5678).unwrap();
        assert_eq!(n, 3);
    }

    #[test]
    fn alu_imm_logica() {
        // Patrones repetidos 2/4/8/16 bits: 1 instrucción de bitmask
        for (val, expect_and) in [
            (0x5555_5555_5555_5555u64, 0x9200_F020u32),
            (0x3333_3333_3333_3333u64, 0x9200_E420),
            (0x0101_0101_0101_0101u64, 0x9200_C020),
            (0x00FF_00FF_00FF_00FFu64, 0x9200_9C20),
            (0x0000_FFFF_0000_FFFFu64, 0x9200_3C20),
        ] {
            let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_AND, true, false, 0, 1, 2, val as i64).unwrap();
            assert_eq!((n, w[0]), (1, expect_and));
            // Con flags: ANDS (opc=11)
            let (w2, n2) = alu_imm_seq(BOX64_ARM64_ALU_AND, true, true, 0, 1, 2, val as i64).unwrap();
            assert_eq!(n2, 1);
            assert_eq!(w2[0], expect_and | (0b11 << 29));
        }
        // ORR de 32 bits con patrón repetido en ambas mitades
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_OR, false, false, 0, 1, 2, 0x5555_5555).unwrap();
        assert_eq!((n, w[0]), (1, 0x3200_F020));
        // 0 no es bitmask: materializa (MOVZ 0) + ORR(reg) = 2
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_OR, true, false, 0, 1, 2, 0).unwrap();
        assert_eq!(n, 2);
        assert_eq!(w[0], 0xD280_0002);
        assert_eq!(w[1], 0xAA02_0020);
        // XOR todo-unos: MVN (1 palabra), en 64 y en 32 bits
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_XOR, true, false, 0, 1, 2, -1).unwrap();
        assert_eq!((n, w[0]), (1, 0xAA21_03E0));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_XOR, false, false, 0, 1, 2, 0xFFFF_FFFF).unwrap();
        assert_eq!(n, 1);
        assert_eq!(w[0], logic_reg(false, 0b01, 0, true, 1, 0, 31, 0).unwrap());
        // No encodable: MOV64 (4) + EOR(reg) = 5
        let (_, n) = alu_imm_seq(BOX64_ARM64_ALU_XOR, true, false, 0, 1, 2, 0x0123_4567_89AB_CDEFu64 as i64).unwrap();
        assert_eq!(n, 5);
    }

    #[test]
    fn alu_imm_shifts_y_determinismo() {
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHL, true, false, 0, 1, 2, 1).unwrap();
        assert_eq!((n, w[0]), (1, 0xD37F_F820));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHL, false, false, 0, 1, 2, 31).unwrap();
        assert_eq!((n, w[0]), (1, 0x5301_0020));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHR, true, false, 0, 1, 2, 63).unwrap();
        assert_eq!((n, w[0]), (1, 0xD37F_FC20));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SAR, false, false, 0, 1, 2, 5).unwrap();
        assert_eq!((n, w[0]), (1, 0x1305_7C20));
        // Fuera de rango: error (en C se cae al macro original)
        assert!(alu_imm_seq(BOX64_ARM64_ALU_SHL, true, false, 0, 1, 2, 64).is_err());
        assert!(alu_imm_seq(BOX64_ARM64_ALU_SHL, false, false, 0, 1, 2, 32).is_err());
        assert!(alu_imm_seq(BOX64_ARM64_ALU_SHR, true, false, 0, 1, 2, -1).is_err());
        assert!(alu_imm_seq(99, true, false, 0, 1, 2, 0).is_err());
        assert!(alu_imm_seq(BOX64_ARM64_ALU_ADD, true, false, 0, 1, 32, 0x1000).is_err());
        // Determinismo pass0/pass2 vs pass3: misma llamada, misma (seq, n)
        for (op, is64, imm) in [
            (BOX64_ARM64_ALU_ADD, true, 0x1000i64),
            (BOX64_ARM64_ALU_AND, true, 0x5555_5555_5555_5555u64 as i64),
            (BOX64_ARM64_ALU_XOR, false, -1),
            (BOX64_ARM64_ALU_SHL, true, 17),
        ] {
            let a = alu_imm_seq(op, is64, true, 0, 1, 2, imm).unwrap();
            let b = alu_imm_seq(op, is64, true, 0, 1, 2, imm).unwrap();
            assert_eq!(a, b);
        }
        // FFI: escribe exactamente n palabras y devuelve 0
        let mut words = [0xDEAD_BEEFu32; 6];
        let mut n = 0u32;
        let rc = unsafe {
            box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_OR, 1, 0, 0, 1, 2, 0, words.as_mut_ptr(), &mut n)
        };
        assert_eq!(rc, 0);
        assert_eq!(n, 2);
        assert_eq!(words[0], 0xD280_0002);
        assert_eq!(words[2], 0xDEAD_BEEF); // intacta más allá de n
        let rc = unsafe {
            box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_SHL, 0, 0, 0, 1, 2, 32, words.as_mut_ptr(), &mut n)
        };
        assert_eq!(rc, -1);
    }

    #[test]
    fn cmp_tst_secuencias() {
        // CMP imm12 directo: 0, positivos y el límite 0xfff
        let (w, n) = cmp_imm_seq(true, 5, 0, 2, 5).unwrap();
        assert_eq!((n, w[0]), (1, 0xF100_1405));
        let (w, n) = cmp_imm_seq(true, 31, 1, 2, 0xfff).unwrap();
        assert_eq!((n, w[0]), (1, 0xF13F_FC3F)); // SUBS XZR (CMP clásico)
        let (w, n) = cmp_imm_seq(false, 31, 1, 2, 0).unwrap();
        assert_eq!(n, 1);
        assert_eq!(w[0], addsub_imm(false, true, true, false, 0, 1, 31).unwrap());
        // CMP negativo: materializa (MOVN) + SUBS reg
        let (w, n) = cmp_imm_seq(true, 5, 0, 2, -1).unwrap();
        assert_eq!(n, 2);
        assert_eq!(w[0], movn(true, 0, 0, 2).unwrap());
        assert_eq!(w[1], 0xEB02_0005);
        // CMP constante arbitraria 64 bits: MOVZ+3*MOVK + SUBS(reg) = 5
        let (_, n) = cmp_imm_seq(true, 31, 0, 2, 0x0123_4567_89AB_CDEFu64 as i64).unwrap();
        assert_eq!(n, 5);
        // CMP 32 bits fuera de imm12: MOV32 (2) + SUBSw(reg) = 3
        let (_, n) = cmp_imm_seq(false, 31, 0, 2, 0x1234_5678).unwrap();
        assert_eq!(n, 3);
        // TST bitmask: 1 instrucción ANDS (dst scratch de Box64 y XZR)
        let (w, n) = tst_imm_seq(true, 3, 1, 3, 0x5555_5555_5555_5555u64 as i64).unwrap();
        assert_eq!((n, w[0]), (1, 0xF200_F023));
        let (w, n) = tst_imm_seq(true, 31, 1, 2, 0x5555_5555_5555_5555u64 as i64).unwrap();
        assert_eq!((n, w[0]), (1, 0xF200_F03F));
        // TST 0 no es bitmask: materializa + ANDS reg
        let (w, n) = tst_imm_seq(true, 3, 1, 3, 0).unwrap();
        assert_eq!(n, 2);
        assert_eq!(w[0], 0xD280_0003);
        assert_eq!(w[1], logic_reg(true, 0b11, 0, false, 3, 0, 1, 3).unwrap());
        // TST constante no encodable: 4 MOV + ANDS(reg) = 5
        let (_, n) = tst_imm_seq(true, 3, 1, 3, 0x0123_4567_89AB_CDEFu64 as i64).unwrap();
        assert_eq!(n, 5);
        // Determinismo y errores
        assert_eq!(
            cmp_imm_seq(true, 5, 0, 2, 0x1000).unwrap(),
            cmp_imm_seq(true, 5, 0, 2, 0x1000).unwrap()
        );
        assert!(cmp_imm_seq(true, 5, 32, 2, 0).is_err());
        assert!(tst_imm_seq(true, 3, 1, 32, 0x0123_4567_89AB_CDEFu64 as i64).is_err());
        // FFI
        let mut words = [0xDEAD_BEEFu32; 6];
        let mut n = 0u32;
        let rc = unsafe { box64_rust_arm64_cmp_imm_seq(1, 31, 1, 2, -1, words.as_mut_ptr(), &mut n) };
        assert_eq!((rc, n), (0, 2));
        assert_eq!(words[1], 0xEB02_003F);
        let rc = unsafe { box64_rust_arm64_tst_imm_seq(1, 3, 1, 3, 0x5555_5555_5555_5555u64 as i64, words.as_mut_ptr(), &mut n) };
        assert_eq!((rc, n), (0, 1));
        assert_eq!(words[0], 0xF200_F023);
    }

    #[test]
    fn parcheo_saltos_rangos() {
        // Adelante y atrás (bucles): offset en bytes, múltiplo de 4
        let mut w = bcond(1, 0).unwrap();
        patch_bcond(&mut w, -40).unwrap();
        assert_eq!(w, bcond(1, -40).unwrap());
        patch_bcond(&mut w, 40).unwrap();
        assert_eq!(w, bcond(1, 40).unwrap());
        let mut w = cbz_cbnz(true, false, 0, 2).unwrap();
        patch_cbz(&mut w, -16).unwrap();
        assert_eq!(w, cbz_cbnz(true, false, -16, 2).unwrap());
        let mut w = b(0).unwrap();
        patch_b(&mut w, -8).unwrap();
        assert_eq!(w, b(-8).unwrap());
        // Límites imm19: ±1 MiB en bytes (palabras -262144..=262143)
        let mut w = bcond(0, 0).unwrap();
        assert!(patch_bcond(&mut w, 1_048_572).is_ok());
        assert!(patch_bcond(&mut w, -1_048_576).is_ok());
        let keep = w;
        assert!(patch_bcond(&mut w, 1_048_576).is_err());
        assert!(patch_bcond(&mut w, -1_048_580).is_err());
        assert!(patch_cbz(&mut w, 2).is_err()); // no múltiplo de 4
        assert_eq!(w, keep); // error ⇒ palabra intacta (sin truncar)
        // Límites imm26 (B/BL): ±128 MiB
        let mut w = b(0).unwrap();
        assert!(patch_b(&mut w, 134_217_724).is_ok());
        assert!(patch_b(&mut w, -134_217_728).is_ok());
        let keep = w;
        assert!(patch_b(&mut w, 134_217_728).is_err());
        assert_eq!(w, keep);
        // FFI
        let mut w = bcond(2, 0).unwrap();
        assert_eq!(unsafe { box64_rust_arm64_patch_bcond(&mut w, -12) }, 0);
        assert_eq!(w, bcond(2, -12).unwrap());
        let keep = w;
        assert_eq!(unsafe { box64_rust_arm64_patch_bcond(&mut w, 2_000_000) }, -1);
        assert_eq!(w, keep);
        assert_eq!(unsafe { box64_rust_arm64_patch_cbz(std::ptr::null_mut(), 16) }, -1);
        assert_eq!(unsafe { box64_rust_arm64_patch_b(std::ptr::null_mut(), 16) }, -1);
    }

    #[test]
    fn palabras_registro_y_lsl16_24() {
        // SUBSw_REG_LSL (cmp16/test16, LSL #16) vía FFI
        let mut w = 0u32;
        let rc = unsafe { box64_rust_arm64_addsub_reg_word(0, 1, 1, 0, 2, 16, 5, 5, &mut w) };
        assert_eq!((rc, w), (0, 0x6B02_40A5));
        // SUBw_REG (sin flags)
        let rc = unsafe { box64_rust_arm64_addsub_reg_word(0, 1, 0, 0, 2, 0, 1, 5, &mut w) };
        assert_eq!((rc, w), (0, 0x4B02_0025));
        // ANDSw_REG_LSL (test8, LSL #24)
        let rc = unsafe { box64_rust_arm64_logic_reg_word(0, 3, 0, 0, 2, 24, 3, 3, &mut w) };
        assert_eq!((rc, w), (0, 0x6A02_6063));
        // ANDw_REG
        let rc = unsafe { box64_rust_arm64_logic_reg_word(0, 0, 0, 0, 2, 0, 1, 3, &mut w) };
        assert_eq!((rc, w), (0, 0x0A02_0023));
        // Errores: imm6 fuera de rango (32 bits) deja la salida intacta
        let keep = w;
        let rc = unsafe { box64_rust_arm64_logic_reg_word(0, 0, 0, 0, 2, 32, 1, 3, &mut w) };
        assert_eq!(rc, -1);
        assert_eq!(w, keep);
        // LSLw/LSRw #16 y #24 vía planificador de shifts (UBFM 32 bits)
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHL, false, false, 5, 1, 2, 16).unwrap();
        assert_eq!((n, w[0]), (1, 0x5310_3C25));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHL, false, false, 3, 1, 2, 24).unwrap();
        assert_eq!((n, w[0]), (1, 0x5308_1C23));
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SHR, false, false, 5, 5, 2, 24).unwrap();
        assert_eq!((n, w[0]), (1, 0x5318_7CA5));
        // ADD8/SUB8: imm8 cabe siempre en imm12 (ADDw_U12 directo)
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_ADD, false, false, 1, 1, 4, 0xFF).unwrap();
        assert_eq!(n, 1);
        assert_eq!(w[0], addsub_imm(false, false, false, false, 0xFF, 1, 1).unwrap());
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_SUB, false, false, 1, 1, 4, 0x80).unwrap();
        assert_eq!(n, 1);
        assert_eq!(w[0], addsub_imm(false, true, false, false, 0x80, 1, 1).unwrap());
        // ORR8: patrón 0xFF duplicado a 32 bits es bitmask válido (1 palabra)
        let (w, n) = alu_imm_seq(BOX64_ARM64_ALU_OR, false, false, 1, 1, 3, 0xFF).unwrap();
        assert_eq!(n, 1);
        let m = convert_bitmask(0x0000_00FF_0000_00FF);
        assert_ne!(m, 0);
        let expect = (0b01u32 << 29)
            | (0b100100 << 23)
            | (((m >> 12) & 1) as u32) << 22
            | ((m & 0x3f) as u32) << 16
            | (((m >> 6) & 0x3f) as u32) << 10
            | (1 << 5)
            | 1;
        assert_eq!(w[0], expect);
    }

    #[test]
    fn ffi_codificadores() {
        let mut out = 0u32;
        assert_eq!(unsafe { box64_rust_arm64_encode_b(0x1000, 1, &mut out) }, 0);
        assert_eq!(out, bl(0x1000).unwrap());
        let sentinel = 0xdead_beef;
        out = sentinel;
        assert_eq!(unsafe { box64_rust_arm64_encode_b(0x800_0000, 0, &mut out) }, -1);
        assert_eq!(out, sentinel); // intacto en error
        assert!(unsafe { box64_rust_arm64_encode_bcond(1, 0x40, &mut out) } == 0);
        assert_eq!(unsafe { box64_rust_arm64_encode_cbz(1, 0, 0, 0, std::ptr::null_mut()) }, 0);
        assert_eq!(
            unsafe { box64_rust_arm64_encode_movwide(1, 2, 0, 0x1234, 0, &mut out) },
            0
        );
        assert_eq!(out, movz(true, 0, 0x1234, 0).unwrap());
    }
}
