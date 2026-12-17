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
pub(crate) struct FnvHasher(pub(crate) u64);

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
pub(crate) struct FnvBuildHasher;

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
///
/// Los dos punteros van primero para que el layout sea 24 B y no 32 B
/// (con `name_ptr, name_len, ver_ptr, ver_len` había 4 B de padding).
#[derive(Clone, Copy)]
struct SymKey {
    name_ptr: *const u8,
    ver_ptr: *const u8,
    name_len: u32,
    ver_len: u32,
}

// La tabla de símbolos de cada librería envuelta puede tener miles de
// entradas por proceso; evitar padding aquí reduce el HashMap completo.
const _: () = assert!(core::mem::size_of::<SymKey>() == 24);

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

// ---------------------------------------------------------------------------
// Fase 5.2: versymbols (nombre -> lista de versiones) + MatchVersion
// ---------------------------------------------------------------------------

/// Clave propia y terminada en NUL (copia independiente de buffers
/// potencialmente descargables: .dynstr de una librería con dlclose).
/// Se busca por `&[u8]` sin construir otra copia.
#[derive(Debug, Clone)]
struct OwnedSymName(std::ffi::CString);

impl core::hash::Hash for OwnedSymName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.0.as_bytes());
    }
}

impl PartialEq for OwnedSymName {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes() == other.0.as_bytes()
    }
}
impl Eq for OwnedSymName {}

/// Clave de sondeo para lookups: copia corta solo en la ruta de
/// resolución (carga de librerías), nunca en rutas calientes de ejecución.
fn probe_key(name: &[u8]) -> OwnedSymName {
    OwnedSymName(std::ffi::CString::new(name).unwrap_or_default())
}

/// Una versión de un símbolo (espejo de `versymbol_t` de symbols.c).
#[derive(Debug, Clone)]
pub struct VerSymbol {
    pub version: i32, // -1 sin versión, 0 local, 1 global, >1 versionado
    pub veropt: i32,
    pub vername: Option<Box<std::ffi::CString>>, // copia propia (anti-dangling)
    pub offs: u64,
    pub sz: u32,
}

/// Mapa nombre -> versiones de ese símbolo (espejo de `kh_mapsymbols_t`).
pub struct Box64VerSymbolsMap {
    inner: ReentrantMutex<HashMap<OwnedSymName, Vec<VerSymbol>, FnvBuildHasher>>,
}

fn same_version(s: &VerSymbol, ver: i32, vername: Option<&[u8]>, veropt: bool) -> bool {
    if ver < 2 && s.veropt != 0 {
        return true;
    }
    if ver < 2 {
        return s.version == ver;
    }
    if veropt && s.version < 2 {
        return true;
    }
    match (&s.vername, vername) {
        (Some(existing), Some(wanted)) => existing.as_bytes() == wanted,
        _ => false,
    }
}

fn find_by<'a>(syms: &'a [VerSymbol], size: u64, pred: impl Fn(&VerSymbol) -> bool) -> Option<&'a VerSymbol> {
    syms.iter()
        .find(|s| pred(s) && (size == 0 || size as u32 == s.sz))
}

fn find_local<'a>(syms: &'a [VerSymbol], size: u64) -> Option<&'a VerSymbol> {
    find_by(syms, size, |s| s.version == 0)
}
fn find_no_version<'a>(syms: &'a [VerSymbol], size: u64) -> Option<&'a VerSymbol> {
    find_by(syms, size, |s| s.version == -1)
}
fn find_global<'a>(syms: &'a [VerSymbol], size: u64) -> Option<&'a VerSymbol> {
    find_by(syms, size, |s| {
        s.version == 1 || (s.version > 1 && s.veropt != 0)
    })
}
fn find_named<'a>(syms: &'a [VerSymbol], size: u64, vername: Option<&[u8]>) -> Option<&'a VerSymbol> {
    let vername = vername?;
    find_by(syms, size, |s| match &s.vername {
        Some(v) => v.as_bytes() == vername,
        None => false,
    })
}

/// Port exacto de `MatchVersion` (symbols.c), incluido el orden de
/// cascada ver=0/-1/-2/1/veropt/nombre. Devuelve el índice elegido.
pub fn match_version_index(
    syms: &[VerSymbol],
    ver: i32,
    vername: Option<&[u8]>,
    size: u64,
    local: bool,
    veropt: bool,
) -> Option<usize> {
    if syms.is_empty() {
        return None;
    }
    let pos = |sym: Option<&VerSymbol>| sym.map(|s| s as *const VerSymbol as usize);
    let idx = |sym: Option<&VerSymbol>| -> Option<usize> {
        sym.map(|target| syms.iter().position(|s| std::ptr::eq(s, target)).unwrap())
    };
    let _ = pos;
    match ver {
        0 | -1 => {
            if local {
                if let Some(i) = idx(find_local(syms, size)) {
                    return Some(i);
                }
            }
            if let Some(i) = idx(find_no_version(syms, size)) {
                return Some(i);
            }
            idx(find_global(syms, size))
        }
        -2 => {
            if local {
                if let Some(i) = idx(find_local(syms, size)) {
                    return Some(i);
                }
            }
            idx(find_global(syms, size))
        }
        1 => {
            if local {
                if let Some(i) = idx(find_local(syms, size)) {
                    return Some(i);
                }
            }
            if let Some(i) = idx(find_global(syms, size)) {
                return Some(i);
            }
            idx(find_no_version(syms, size))
        }
        _ => {
            if veropt && ver > 1 {
                if let Some(i) = idx(find_global(syms, size)) {
                    return Some(i);
                }
            }
            if let Some(i) = idx(find_named(syms, size, vername)) {
                return Some(i);
            }
            if local {
                return idx(find_local(syms, size));
            }
            None
        }
    }
}

impl Box64VerSymbolsMap {
    pub fn new() -> Self {
        Box64VerSymbolsMap {
            inner: ReentrantMutex::new(HashMap::with_hasher(FnvBuildHasher)),
        }
    }

    fn lock(&self) -> ReentrantGuard<'_, HashMap<OwnedSymName, Vec<VerSymbol>, FnvBuildHasher>> {
        self.inner.lock()
    }

    fn owned(name: &[u8]) -> OwnedSymName {
        // `name` viene de una C string (sin NUL interior) por contrato.
        OwnedSymName(std::ffi::CString::new(name).unwrap_or_default())
    }

    /// `AddSymbol` (unique=false) / `AddUniqueSymbol` (unique=true).
    /// Devuelve true si se añadió un registro nuevo.
    pub fn add(
        &self,
        name: &[u8],
        addr: u64,
        sz: u32,
        ver: i32,
        vername: Option<&[u8]>,
        veropt: bool,
        unique: bool,
    ) -> bool {
        let mut map = self.lock();
        // Buscar sin copiar la clave si ya existe (copia solo al crear).
        let probe = probe_key(name);
        let entry_exists = map.contains_key(&probe);
        if !entry_exists {
            map.insert(Self::owned(name), Vec::new());
        }
        let syms = map.get_mut(&probe).unwrap();
        for s in syms.iter_mut() {
            if same_version(s, ver, vername, veropt) {
                if !unique {
                    s.offs = addr;
                    s.sz = sz;
                }
                return false;
            }
        }
        syms.push(VerSymbol {
            version: ver,
            veropt: veropt as i32,
            vername: vername.map(|v| {
                Box::new(std::ffi::CString::new(v).unwrap_or_default())
            }),
            offs: addr,
            sz,
        });
        true
    }

    /// `ForceUpdateSymbol`: actualiza addr/sz de todas las versiones.
    pub fn force_update(&self, name: &[u8], addr: u64, sz: u32) {
        let mut map = self.lock();
        let probe = probe_key(name);
        if !map.contains_key(&probe) {
            map.insert(Self::owned(name), Vec::new());
        }
        if let Some(syms) = map.get_mut(&probe) {
            for s in syms.iter_mut() {
                s.offs = addr;
                s.sz = sz;
            }
        }
    }

    pub fn find(
        &self,
        name: &[u8],
        ver: i32,
        vername: Option<&[u8]>,
        size: u64,
        local: bool,
        veropt: bool,
    ) -> Option<(u64, u32)> {
        let map = self.lock();
        let syms = map.get(&probe_key(name))?;
        let s = &syms[match_version_index(syms, ver, vername, size, local, veropt)?];
        Some((s.offs, s.sz))
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }
}

impl Default for Box64VerSymbolsMap {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// FFI versymbols (espejo de la API de symbols.h)
// ---------------------------------------------------------------------------

fn cstr_bytes<'a>(ptr: *const core::ffi::c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        None
    } else {
        // SAFETY: C string válida por contrato del llamante C.
        Some(unsafe { core::ffi::CStr::from_ptr(ptr) }.to_bytes())
    }
}

/// Crea un `kh_mapsymbols_t` vacío (backend Rust).
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_versymbols_new() -> *mut Box64VerSymbolsMap {
    Box::into_raw(Box::new(Box64VerSymbolsMap::new()))
}

/// Libera el mapa (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser de `box64_rust_versymbols_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_versymbols_free(map: *mut Box64VerSymbolsMap) {
    if !map.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `AddSymbol`/`AddUniqueSymbol`: devuelve 1 si añadió registro nuevo.
///
/// # Safety (C side)
/// `map`/`name` válidos; `vername` C string válida o nula. Las claves se
/// copian: el llamante puede liberar sus buffers tras la llamada.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_versymbols_add(
    map: *mut Box64VerSymbolsMap,
    name: *const core::ffi::c_char,
    addr: u64,
    sz: u32,
    ver: i32,
    vername: *const core::ffi::c_char,
    veropt: c_int,
    unique: c_int,
) -> c_int {
    if map.is_null() || name.is_null() {
        return 0;
    }
    // SAFETY: contratos de strings C según la documentación.
    let added = unsafe { &*map }.add(
        cstr_bytes(name).unwrap_or(&[]),
        addr,
        sz,
        ver,
        cstr_bytes(vername),
        veropt != 0,
        unique != 0,
    );
    added as c_int
}

/// `ForceUpdateSymbol`.
///
/// # Safety (C side)
/// `map`/`name` válidos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_versymbols_force_update(
    map: *mut Box64VerSymbolsMap,
    name: *const core::ffi::c_char,
    addr: u64,
    sz: u32,
) {
    if map.is_null() || name.is_null() {
        return;
    }
    // SAFETY: contratos según documentación.
    unsafe { &*map }.force_update(cstr_bytes(name).unwrap_or(&[]), addr, sz);
}

/// `FindSymbol` / parte común de `Get*SymbolStartEnd`: 1 si hay match
/// (`*out_start`/`*out_end` rellenados), 0 si no.
///
/// # Safety (C side)
/// `map`/`name` válidos o nulos; `vername` válido o nulo; salidas válidas o nulas.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_versymbols_find(
    map: *mut Box64VerSymbolsMap,
    name: *const core::ffi::c_char,
    ver: i32,
    vername: *const core::ffi::c_char,
    local: c_int,
    veropt: c_int,
    size: u64,
    out_start: *mut u64,
    out_end: *mut u64,
) -> c_int {
    if map.is_null() || name.is_null() {
        return 0;
    }
    // SAFETY: contratos según documentación.
    let found = unsafe { &*map }.find(
        cstr_bytes(name).unwrap_or(&[]),
        ver,
        cstr_bytes(vername),
        size,
        local != 0,
        veropt != 0,
    );
    match found {
        Some((offs, sz)) => {
            // SAFETY: salidas válidas o nulas por contrato.
            unsafe {
                if !out_start.is_null() {
                    *out_start = offs;
                }
                if !out_end.is_null() {
                    *out_end = offs.wrapping_add(sz as u64);
                }
            }
            1
        }
        None => 0,
    }
}

/// `GetSymbolName`: busca por dirección. Devuelve puntero al nombre
/// (C string poseída por el mapa) o nulo. La condición de rango reproduce
/// la de C tal cual (`offs >= addr && offs+sz < addr`), aunque sea
/// insatisfactible en la práctica: la paridad manda en esta fase.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_versymbols_name_at(
    map: *mut Box64VerSymbolsMap,
    addr: u64,
    out_start: *mut u64,
    out_sz: *mut u32,
    out_vername: *mut *const core::ffi::c_char,
) -> *const core::ffi::c_char {
    if map.is_null() {
        return std::ptr::null();
    }
    // SAFETY: handle válido según contrato.
    let map_ref = unsafe { &*map };
    let guard = map_ref.lock();
    for (name, syms) in guard.iter() {
        for s in syms.iter() {
            if s.offs >= addr && s.offs.wrapping_add(s.sz as u64) < addr {
                // SAFETY: salidas válidas o nulas por contrato.
                unsafe {
                    if !out_start.is_null() {
                        *out_start = s.offs;
                    }
                    if !out_sz.is_null() {
                        *out_sz = s.sz;
                    }
                    if !out_vername.is_null() {
                        *out_vername = s
                            .vername
                            .as_ref()
                            .map(|v| v.as_ptr())
                            .unwrap_or(std::ptr::null());
                    }
                }
                return name.0.as_ptr();
            }
        }
    }
    std::ptr::null()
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

    fn vs(ver: i32, veropt: i32, vername: Option<&str>, offs: u64) -> VerSymbol {
        VerSymbol {
            version: ver,
            veropt,
            vername: vername.map(|v| Box::new(std::ffi::CString::new(v).unwrap())),
            offs,
            sz: 16,
        }
    }

    fn fixture() -> Vec<VerSymbol> {
        vec![
            vs(2, 0, Some("GLIBC_2.2.5"), 100),
            vs(-1, 0, None, 200),
            vs(0, 0, None, 300),
            vs(1, 0, None, 400),
            vs(2, 1, Some("GLIBC_2.14"), 500),
        ]
    }

    #[test]
    fn matchversion_cascada_exacta() {
        let syms = fixture();
        let find = |ver: i32, vn: Option<&[u8]>, size: u64, local: bool, veropt: bool| {
            match_version_index(&syms, ver, vn, size, local, veropt)
                .map(|i| syms[i].offs as i32)
        };
        // ver=0: sin local -> no-version gana a global
        assert_eq!(find(0, None, 0, false, false), Some(200));
        assert_eq!(find(0, None, 0, true, false), Some(300));
        // ver=-1: misma cascada que ver=0
        assert_eq!(find(-1, None, 0, false, false), Some(200));
        // ver=-2: local si se pide, si no global (1 o versionada+veropt)
        assert_eq!(find(-2, None, 0, false, false), Some(400));
        assert_eq!(find(-2, None, 0, true, false), Some(300));
        // ver=1: global gana a no-version
        assert_eq!(find(1, None, 0, false, false), Some(400));
        assert_eq!(find(1, None, 0, true, false), Some(300));
        // ver>1 por nombre exacto
        assert_eq!(find(2, Some(b"GLIBC_2.2.5"), 0, false, false), Some(100));
        assert_eq!(find(2, Some(b"GLIBC_2.14"), 0, false, false), Some(500));
        // veropt prefiere global aunque el nombre no exista
        assert_eq!(find(2, Some(b"NOPE"), 0, false, true), Some(400));
        // sin veropt y nombre ausente: local de fallback
        assert_eq!(find(2, Some(b"NOPE"), 0, true, false), Some(300));
        assert_eq!(find(2, Some(b"NOPE"), 0, false, false), None);
        assert_eq!(find(2, None, 0, false, false), None);
        // filtro por tamaño: ningún sz=999
        assert_eq!(find(0, None, 999, true, false), None);
        assert_eq!(find(0, None, 16, true, false), Some(300));
    }

    #[test]
    fn versymbols_add_unique_y_force_update() {
        let m = Box64VerSymbolsMap::new();
        // AddSymbol actualiza si la versión ya existe
        assert!(m.add(b"foo", 100, 16, 1, None, false, false));
        assert!(!m.add(b"foo", 200, 32, 1, None, false, false));
        assert_eq!(m.find(b"foo", 1, None, 0, false, false), Some((200, 32)));
        // AddUniqueSymbol no actualiza
        assert!(!m.add(b"foo", 300, 16, 1, None, false, true));
        assert_eq!(m.find(b"foo", 1, None, 0, false, false), Some((200, 32)));
        // Nueva versión del mismo nombre: convive
        assert!(m.add(b"foo", 400, 16, 2, Some(b"V2"), false, false));
        assert_eq!(m.find(b"foo", 2, Some(b"V2"), 0, false, false), Some((400, 16)));
        // ForceUpdate toca todas las versiones
        m.force_update(b"foo", 900, 8);
        assert_eq!(m.find(b"foo", 1, None, 0, false, false), Some((900, 8)));
        assert_eq!(m.find(b"foo", 2, Some(b"V2"), 0, false, false), Some((900, 8)));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn versymbols_clave_propia_anti_dangling() {
        // La clave y la versión se copian: mutar/liberar el origen no afecta.
        let m = Box64VerSymbolsMap::new();
        {
            let mut buf = String::from("dynsym_orig");
            let mut ver = String::from("GLIBC_2.2.5");
            assert!(m.add(buf.as_bytes(), 0x777, 16, 2, Some(ver.as_bytes()), false, false));
            buf.clear();
            buf.push_str("basura_basura_basura");
            ver.clear();
        }
        assert_eq!(
            m.find(b"dynsym_orig", 2, Some(b"GLIBC_2.2.5"), 0, false, false),
            Some((0x777, 16))
        );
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
