// SPDX-License-Identifier: MIT
//! Fase 5 — hashes de símbolos ELF y tabla de símbolos compacta.
//!
//! - `sysv_elf_hash` / `gnu_elf_hash`: funciones puras sobre `&[u8]`,
//!   bit a bit idénticas a `old_elf_hash`/`new_elf_hash` de `elfhash.c`
//!   (verificado contra vectores conocidos en los tests).
//! - `Box64SymbolMap`: tabla hash nombre(+versión) → valor, con claves
//!   *prestadas* `(ptr, len)` dentro de buffers del llamante (nunca se
//!   duplican cadenas: en C cada `kh_put` retenía el puntero del nombre
//!   del mapa estático de cada librería envuelta). Hasher FNV-1a propio
//!   (sin dependencias), protegido por el `ReentrantMutex` de `protmap`
//!   (las asignaciones van por el `MmapAllocator` global: sin reentrada
//!   por el `malloc` interceptado).
//!
//! Contrato de vida de las claves: los bytes apuntados por nombre/versión
//! deben seguir válidos mientras la entrada viva en el mapa (en la
//! práctica: literales estáticos de las tablas de wrappers o el `DynStr`
//! mapeado zero-copy de la Fase 4.2).

use core::ffi::c_int;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use crate::protmap::{ReentrantGuard, ReentrantMutex};

// ---------------------------------------------------------------------------
// Hashes ELF (puros, sin asignaciones)
// ---------------------------------------------------------------------------

/// Hash SysV (`elf_hash` clásico), idéntico al de `elfhash.c`.
pub fn sysv_elf_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in bytes {
        h = (h << 4).wrapping_add(c as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// Hash GNU (`gnu_hash`, djb2), idéntico a `new_elf_hash` de `elfhash.c`.
pub fn gnu_elf_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &c in bytes {
        h = h.wrapping_mul(33).wrapping_add(c as u32);
    }
    h
}

/// `box64_rust_sysv_elf_hash(ptr, len)` — ver `elfhash.c`.
///
/// # Safety (C side)
/// `ptr` debe apuntar a `len` bytes legibles (o ser nulo con `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_sysv_elf_hash(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() {
        return sysv_elf_hash(&[]);
    }
    // SAFETY: válido por contrato.
    sysv_elf_hash(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// `box64_rust_gnu_elf_hash(ptr, len)` — ver `elfhash.c`.
///
/// # Safety (C side)
/// `ptr` debe apuntar a `len` bytes legibles (o ser nulo con `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_gnu_elf_hash(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() {
        return gnu_elf_hash(&[]);
    }
    // SAFETY: válido por contrato.
    gnu_elf_hash(unsafe { core::slice::from_raw_parts(ptr, len) })
}

// ---------------------------------------------------------------------------
// Hasher FNV-1a (sin dependencias externas)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct FnvHasher(u64);

impl Hasher for FnvHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 { 0xcbf2_9ce4_8422_2325 } else { self.0 };
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        self.0 = h;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Default)]
struct FnvBuildHasher;

impl BuildHasher for FnvBuildHasher {
    type Hasher = FnvHasher;
    fn build_hasher(&self) -> FnvHasher {
        FnvHasher(0xcbf2_9ce4_8422_2325)
    }
}

// ---------------------------------------------------------------------------
// Tabla de símbolos
// ---------------------------------------------------------------------------

/// Espejo de `symbol1_t` (librarian/library_private.h): layout idéntico.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Box64Symbol1Value {
    pub w: usize, // wrapper_t (puntero a función C)
    pub resolved: i32,
    pub _pad: u32,
    pub addr: u64,
}

/// Clave prestada: nombre (+ versión opcional) sin copiar bytes.
#[derive(Clone, Copy)]
struct SymKey {
    name_ptr: *const u8,
    name_len: u32,
    ver_ptr: *const u8,
    ver_len: u32,
}

// SAFETY: los punteros son de solo lectura y el acceso va serializado por
// el ReentrantMutex del mapa; el llamante garantiza su vida (ver doc).
unsafe impl Send for SymKey {}
unsafe impl Sync for SymKey {}

impl SymKey {
    fn name(&self) -> &[u8] {
        if self.name_len == 0 || self.name_ptr.is_null() {
            &[]
        } else {
            // SAFETY: válido por contrato de vida de la clave.
            unsafe { core::slice::from_raw_parts(self.name_ptr, self.name_len as usize) }
        }
    }
    fn ver(&self) -> &[u8] {
        if self.ver_len == 0 || self.ver_ptr.is_null() {
            &[]
        } else {
            // SAFETY: válido por contrato de vida de la clave.
            unsafe { core::slice::from_raw_parts(self.ver_ptr, self.ver_len as usize) }
        }
    }
}

impl PartialEq for SymKey {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name() && self.ver() == other.ver()
    }
}
impl Eq for SymKey {}

impl core::hash::Hash for SymKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.name());
        state.write_u8(0xff);
        state.write(self.ver());
    }
}

/// Mapa de símbolos: nombre(+versión) → `Box64Symbol1Value`.
pub struct Box64SymbolMap {
    inner: ReentrantMutex<HashMap<SymKey, Box64Symbol1Value, FnvBuildHasher>>,
}

impl Box64SymbolMap {
    pub fn new() -> Self {
        Box64SymbolMap {
            inner: ReentrantMutex::new(HashMap::with_hasher(FnvBuildHasher)),
        }
    }

    fn lock(&self) -> ReentrantGuard<'_, HashMap<SymKey, Box64Symbol1Value, FnvBuildHasher>> {
        self.inner.lock()
    }

    pub fn insert(&self, name: &[u8], ver: Option<&[u8]>, value: Box64Symbol1Value) {
        let key = SymKey {
            name_ptr: name.as_ptr(),
            name_len: name.len() as u32,
            ver_ptr: ver.map(|v| v.as_ptr()).unwrap_or(std::ptr::null()),
            ver_len: ver.map(|v| v.len() as u32).unwrap_or(0),
        };
        self.lock().insert(key, value);
    }

    pub fn get(&self, name: &[u8], ver: Option<&[u8]>) -> Option<Box64Symbol1Value> {
        let key = SymKey {
            name_ptr: name.as_ptr(),
            name_len: name.len() as u32,
            ver_ptr: ver.map(|v| v.as_ptr()).unwrap_or(std::ptr::null()),
            ver_len: ver.map(|v| v.len() as u32).unwrap_or(0),
        };
        self.lock().get(&key).copied()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for Box64SymbolMap {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// FFI (null-safe; ver = NULL/0 para "sin versión", igual que en C)
// ---------------------------------------------------------------------------

fn bytes_of<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: válido por contrato C (nombre del llamante).
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }
}

/// Crea un diccionario de símbolos vacío.
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_symbolmap_new() -> *mut Box64SymbolMap {
    Box::into_raw(Box::new(Box64SymbolMap::new()))
}

/// Libera el diccionario (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser de `box64_rust_symbolmap_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_symbolmap_free(map: *mut Box64SymbolMap) {
    if !map.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// Inserta o reemplaza `(nombre[, versión]) -> *value`. 0 ok, -1 mapa nulo.
///
/// # Safety (C side)
/// `map` válido o nulo; `name`/`ver` con `len` bytes válidos mientras la
/// entrada viva en el mapa; `value` válido.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_symbolmap_insert(
    map: *mut Box64SymbolMap,
    name: *const u8,
    name_len: usize,
    ver: *const u8,
    ver_len: usize,
    value: *const Box64Symbol1Value,
) -> c_int {
    if map.is_null() || value.is_null() {
        return -1;
    }
    let ver_slice = bytes_of(ver, ver_len);
    let ver_opt = if ver_len == 0 { None } else { Some(ver_slice) };
    // SAFETY: handle y value válidos por contrato.
    unsafe { &*map }.insert(
        bytes_of(name, name_len),
        ver_opt,
        unsafe { *value },
    );
    0
}

/// Busca `(nombre[, versión])`: 1 si existe (`*out` rellenado), 0 si no.
///
/// # Safety (C side)
/// `map` válido o nulo; `name`/`ver` válidos; `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_symbolmap_get(
    map: *mut Box64SymbolMap,
    name: *const u8,
    name_len: usize,
    ver: *const u8,
    ver_len: usize,
    out: *mut Box64Symbol1Value,
) -> c_int {
    if map.is_null() {
        return 0;
    }
    let ver_slice = bytes_of(ver, ver_len);
    let ver_opt = if ver_len == 0 { None } else { Some(ver_slice) };
    // SAFETY: handle válido por contrato.
    match unsafe { &*map }.get(bytes_of(name, name_len), ver_opt) {
        Some(v) => {
            // SAFETY: salida válida o nula por contrato.
            unsafe {
                if !out.is_null() {
                    *out = v;
                }
            }
            1
        }
        None => 0,
    }
}

/// Nº de entradas del diccionario (0 si nulo).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_symbolmap_len(map: *mut Box64SymbolMap) -> usize {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido por contrato.
        unsafe { &*map }.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectores_hash_conocidos() {
        // (nombre, sysv, gnu) calculados con la especificación ELF.
        let vectors: &[(&[u8], u32, u32)] = &[
            (b"", 0, 5381),
            (b"main", 473086, 2090499946),
            (b"printf", 125371814, 359345080),
            (b"malloc", 121123667, 221883709),
            (b"_ZdlPv", 105951606, 3960365556),
            (b"GLIBC_2.2.5", 157882997, 1114838458),
        ];
        for &(name, sysv, gnu) in vectors {
            assert_eq!(sysv_elf_hash(name), sysv, "sysv {:?}", core::str::from_utf8(name));
            assert_eq!(gnu_elf_hash(name), gnu, "gnu {:?}", core::str::from_utf8(name));
            // La FFI por (ptr, len) coincide con la pura.
            assert_eq!(
                unsafe { box64_rust_sysv_elf_hash(name.as_ptr(), name.len()) },
                sysv
            );
            assert_eq!(
                unsafe { box64_rust_gnu_elf_hash(name.as_ptr(), name.len()) },
                gnu
            );
        }
    }

    fn val(addr: u64) -> Box64Symbol1Value {
        Box64Symbol1Value {
            w: 0x1000,
            resolved: 0,
            _pad: 0,
            addr,
        }
    }

    #[test]
    fn inserta_busca_y_sobreescribe() {
        let m = Box64SymbolMap::new();
        assert!(m.is_empty());
        m.insert(b"printf", None, val(0x1111));
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(b"printf", None).unwrap().addr, 0x1111);
        assert_eq!(m.get(b"missing", None), None);
        // Misma clave (otros bytes, mismo contenido): reemplaza, no duplica.
        m.insert(b"printf", None, val(0x2222));
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(b"printf", None).unwrap().addr, 0x2222);
    }

    #[test]
    fn versiones_distinguen_entradas() {
        let m = Box64SymbolMap::new();
        m.insert(b"memcpy", None, val(1));
        m.insert(b"memcpy", Some(b"GLIBC_2.2.5"), val(2));
        m.insert(b"memcpy", Some(b"GLIBC_2.14"), val(3));
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(b"memcpy", None).unwrap().addr, 1);
        assert_eq!(m.get(b"memcpy", Some(b"GLIBC_2.2.5")).unwrap().addr, 2);
        assert_eq!(m.get(b"memcpy", Some(b"GLIBC_2.14")).unwrap().addr, 3);
        assert_eq!(m.get(b"memcpy", Some(b"GLIBC_9.9")), None);
    }

    #[test]
    fn muchas_claves_y_colisiones() {
        // Nombres filtrados (leaked) para que las claves prestadas vivan.
        let names: Vec<&'static [u8]> = (0..5000)
            .map(|i| {
                let s = Box::leak(format!("sym_{i}").into_boxed_str());
                s.as_bytes() as &'static [u8]
            })
            .collect();
        let m = Box64SymbolMap::new();
        for (i, n) in names.iter().enumerate() {
            m.insert(n, None, val(i as u64 + 1));
        }
        assert_eq!(m.len(), 5000);
        for (i, n) in names.iter().enumerate() {
            assert_eq!(m.get(n, None).unwrap().addr, i as u64 + 1);
        }
    }

    #[test]
    fn valor_espejo_symbol1_layout() {
        // symbol1_t (network C: ptr, int, uintptr) = 24 bytes, align 8.
        assert_eq!(std::mem::size_of::<Box64Symbol1Value>(), 24);
        assert_eq!(std::mem::align_of::<Box64Symbol1Value>(), 8);
    }

    #[test]
    fn ffi_nulo_y_ciclo_completo() {
        assert_eq!(unsafe { box64_rust_symbolmap_len(std::ptr::null_mut()) }, 0);
        let mut out = Box64Symbol1Value::default();
        assert_eq!(
            unsafe {
                box64_rust_symbolmap_get(
                    std::ptr::null_mut(),
                    b"x".as_ptr(),
                    1,
                    std::ptr::null(),
                    0,
                    &mut out,
                )
            },
            0
        );
        let map = box64_rust_symbolmap_new();
        assert!(!map.is_null());
        let v = val(0xcafe);
        assert_eq!(
            unsafe {
                box64_rust_symbolmap_insert(map, b"foo".as_ptr(), 3, std::ptr::null(), 0, &v)
            },
            0
        );
        assert_eq!(unsafe { box64_rust_symbolmap_len(map) }, 1);
        assert_eq!(
            unsafe {
                box64_rust_symbolmap_get(map, b"foo".as_ptr(), 3, std::ptr::null(), 0, &mut out)
            },
            1
        );
        assert_eq!(out.addr, 0xcafe);
        unsafe { box64_rust_symbolmap_free(map) };
        unsafe { box64_rust_symbolmap_free(std::ptr::null_mut()) };
    }
}
