// SPDX-License-Identifier: MIT
//! Rust core of Box64 — incremental migration scaffolding (Fase 1).
//!
//! This crate is linked into Box64 as a static library. Everything exposed
//! to C must be `#[no_mangle] pub extern "C"` and must never panic across
//! the FFI boundary: the release profile uses `panic = "abort"`.
//!
//! Golden rules for this crate (see the migration roadmap):
//! - No heap allocations on hot paths: work on slices (`&[u8]`, `&str`).
//! - No `String`/`Vec` unless a cold, one-time path really needs them.
//! - Keep generic code (monomorphization) out of the hottest loops.
//! - `unsafe` only at the exact FFI boundary, documented per function.

#![forbid(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_char, c_int};

/// Fase 2.1: variables de entorno simples `BOX64_*`
/// (`Box64EnvConfig` + `box64_rust_load_env_config`).
pub mod env;
/// Fase 3.1: mapa de intervalos de protecciones (`memprot`).
pub mod protmap;
/// Fase 3.3: asignador privado vía mmap directo (preparatorio).
pub mod alloc;
/// Fase 3.5: storage del arreglo `p_blocks[]` (crecimiento exponencial).
pub mod blocks;
/// Fase 4.1: parser ELF64 zero-copy + huella de carga.
pub mod elf;
/// Fase 5: hashes de símbolos ELF + diccionario de símbolos.
pub mod symbols;
/// Fase 6.1: espejo prefijo de x64emu_t + UpdateFlags.
pub mod emu;
/// Fase 6.2: primitivas ALU de x64primop.c.
pub mod alu;
/// Fase 6.3: decodificación ModR/M + SIB y direcciones efectivas.
pub mod modrm;
/// Fase 6.4: núcleo SIMD SSE2/SSSE3.
pub mod simd_sse2;
/// Fase 7.1: emisor ARM64 seguro (logica pura, siempre compilada).
pub mod dynarec_arm64;
/// Fase 7.2: rastreador de bridges (sustituye kh_bridgemap).
pub mod bridge;

/// Fase 3.4: el `MmapAllocator` pasa a ser el asignador global del crate.
/// A partir de aquí **ninguna** asignación de Rust (incluidos los nodos del
/// `BTreeMap` de `RangeMap`) pasa por el `malloc` interceptado de Box64:
/// usa `mmap` directo. Eso elimina la clase de deadlocks por reentrada de
/// la Fase 3.2 en origen, en vez de defenderse en cada estructura.
#[global_allocator]
static GLOBAL: alloc::MmapAllocator = alloc::MmapAllocator::new();

/// Version of the C <-> Rust ABI implemented by this crate.
/// Bump it whenever the function signatures below change incompatibly.
pub const BOX64_RUST_ABI_VERSION: u32 = 18;

/// Human-readable version string, without a trailing NUL.
const VERSION: &[u8] = b"box64_rust_core 0.1.0";

/// Returns the ABI version of the Rust core (see `BOX64_RUST_ABI_VERSION`).
///
/// # Safety (C side)
/// No pointers involved; always safe to call.
#[no_mangle]
pub extern "C" fn box64_rust_core_abi_version() -> u32 {
    BOX64_RUST_ABI_VERSION
}

/// Writes the Rust core version string (NUL-terminated) into `buf`.
///
/// Returns the number of bytes written excluding the NUL, or a negative
/// error code:
/// - `-1` if `buf` is null or `buf_len` is 0,
/// - `-2` if `buf_len` is too small to hold the string plus its NUL.
///
/// # Safety (C side)
/// `buf` must point to `buf_len` writable bytes, or be null.
#[no_mangle]
pub extern "C" fn box64_rust_core_version(buf: *mut c_char, buf_len: usize) -> c_int {
    if buf.is_null() || buf_len == 0 {
        return -1;
    }
    if buf_len <= VERSION.len() {
        return -2;
    }
    // SAFETY: length checked above; buf is writable for `buf_len` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(VERSION.as_ptr(), buf.cast::<u8>(), VERSION.len());
        *buf.add(VERSION.len()) = 0;
    }
    VERSION.len() as c_int
}

/// Parses a boolean value from a byte slice without allocating.
///
/// Accepts (ASCII case-insensitive): `1`, `true`, `yes`, `on` -> `1` and
/// `0`, `false`, `no`, `off`, `` (empty) -> `0`. Anything else -> `-1`.
///
/// This is the seed of Fase 2.1 (BOX64_* environment variables): C owns the
/// string, Rust only reads it through a slice — zero copies, zero heap.
///
/// # Safety (C side)
/// `value` must point to `len` readable bytes, or be null with `len == 0`.
#[no_mangle]
pub extern "C" fn box64_rust_parse_bool(value: *const c_char, len: usize) -> c_int {
    if value.is_null() {
        return if len == 0 { 0 } else { -1 };
    }
    // SAFETY: the caller guarantees `len` readable bytes at `value`.
    let bytes = unsafe { core::slice::from_raw_parts(value.cast::<u8>(), len) };
    match parse_bool(bytes) {
        Some(true) => 1,
        Some(false) => 0,
        None => -1,
    }
}

/// Pure, allocation-free boolean parser (unit-tested below). Kept separate
/// from the FFI shim so the logic is testable in safe Rust.
fn parse_bool(bytes: &[u8]) -> Option<bool> {
    // ASCII case-insensitive comparison without allocating: fold A-Z to a-z.
    let lower = |input: &[u8], expected: &[u8]| -> bool {
        input.len() == expected.len()
            && input
                .iter()
                .zip(expected.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
    };

    if bytes.is_empty() || lower(bytes, b"0") || lower(bytes, b"false") || lower(bytes, b"no") || lower(bytes, b"off") {
        Some(false)
    } else if lower(bytes, b"1") || lower(bytes, b"true") || lower(bytes, b"yes") || lower(bytes, b"on") {
        Some(true)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_eighteen() {
        // 1: Fase 1 (version + parse_bool). 2: Fase 2.1 (Box64EnvConfig).
        // 3: Fase 3.1 (Box64ProtMap). 4: Fase 3.2 (RangeMap genérico +
        // Box64AllMemMap). 5: Fase 3.5 (U64Map, DbSizesMap, blocks storage).
        // 6: Fase 4.1 (parser ELF64 zero-copy + huella de carga).
        // 7: Fase 4.2 (Box64ElfFile mmap + validación de relocalizaciones).
        // 8: Fase 5 (hashes ELF + Box64SymbolMap).
        // 9: Fase 6.1 (Box64X64Emu prefijo + UpdateFlags).
        // 10: Fase 6.2 (primitivas ALU de x64primop.c).
        // 11: Fase 6.3 (ModR/M + SIB, direcciones efectivas).
        // 12: Fase 6.4 (SSE2/SSSE3 binop).
        // 13: Fase 7.1 (emisor ARM64 + tabla de instrucciones).
        // 14: Fase 7.2 (rastreador de bridges).
        // 15: Fase 8.2 (planificador ALU-inmediato del emisor ARM64).
        // 16: Fase 8.3 (CMP/TST inmediatos + parches de salto FFI).
        // 17: Fase 8.4 (palabras registro addsub/logic con shift).
        // 18: Fase 9.2 (filtro ABI glibc-linked en elf.rs).
        assert_eq!(box64_rust_core_abi_version(), 18);
    }

    #[test]
    fn version_string_fits_and_is_nul_terminated() {
        let mut buf = [0i8; 64];
        let n = box64_rust_core_version(buf.as_mut_ptr(), buf.len());
        assert_eq!(n as usize, VERSION.len());
        let written = &buf[..n as usize];
        assert_eq!(written, VERSION.iter().map(|b| *b as i8).collect::<Vec<_>>().as_slice());
        assert_eq!(buf[n as usize], 0);
    }

    #[test]
    fn version_rejects_null_and_small_buffers() {
        assert_eq!(box64_rust_core_version(core::ptr::null_mut(), 64), -1);
        let mut buf = [0i8; 4];
        assert_eq!(box64_rust_core_version(buf.as_mut_ptr(), buf.len()), -2);
    }

    #[test]
    fn parse_bool_accepts_common_spellings() {
        for (input, expected) in [
            (b"" as &[u8], 0),
            (b"0", 0),
            (b"false", 0),
            (b"NO", 0),
            (b"Off", 0),
            (b"1", 1),
            (b"true", 1),
            (b"TRUE", 1),
            (b"yes", 1),
            (b"On", 1),
            (b"maybe", -1),
            (b"2", -1),
        ] {
            let got = box64_rust_parse_bool(input.as_ptr().cast::<c_char>(), input.len());
            assert_eq!(got, expected, "input: {:?}", core::str::from_utf8(input));
        }
        assert_eq!(box64_rust_parse_bool(core::ptr::null(), 0), 0);
        assert_eq!(box64_rust_parse_bool(core::ptr::null(), 3), -1);
    }
}
