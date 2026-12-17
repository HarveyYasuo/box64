// SPDX-License-Identifier: MIT
//! Fase 7.2 — rastreador de bridges (sustituye `kh_bridgemap` de bridge.c).
//!
//! El mapa indexa `(wrapper, fnc, fnc2) -> dirección del stub` con la
//! misma clave empaquetada que el khash original: `w` truncado a 32 bits
//! y `fnc`/`fnc2` enmascarados a 48 bits (las direcciones son < 2^48).
//! Los bricks de memoria ejecutable y la emisión del stub (bytes x86
//! guest que lee el intérprete, no código ARM nativo) siguen en C; aquí
//! vive solo el índice, respaldado por el `MmapAllocator` global.
//!
//! La búsqueda inversa (dirección -> wrapper/fnc) no necesita mapa: se
//! lee de los campos del propio stub (`CC`/`S`/`C` + `w`/`f`), igual que
//! en C (`getBridgeFnc2`, `GetNativeFnc`…).

use crate::protmap::{ReentrantGuard, ReentrantMutex};
use crate::symbols::FnvBuildHasher;
use core::ffi::c_int;
use std::collections::HashMap;

/// Clave del mapa: (w:32, fnc:48, fnc2:48) como en `getKey()` de bridge.c.
///
/// Empaquetada en 128 bits (16 B) en lugar de una estructura de 3 campos
/// (24 B con padding): el mapa de bridges puede tener decenas de miles de
/// entradas por proceso, así que cada byte por entrada importa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BridgeKey(u128);

pub fn bridge_key(w: usize, fnc: u64, fnc2: u64) -> BridgeKey {
    let w32 = (w as u32) as u128;
    let f48 = (fnc & 0xffff_ffff_ffff) as u128;
    let f2_48 = (fnc2 & 0xffff_ffff_ffff) as u128;
    BridgeKey((w32 << 96) | (f48 << 48) | f2_48)
}

/// Nº de entradas `onebridge_t` que caben en un brick de `page_size`
/// (equivalente a `NBRICK` en bridge.c). 0 si `entry_size` es 0.
pub fn bridge_brick_entries(page_size: usize, entry_size: usize) -> usize {
    if entry_size == 0 {
        0
    } else {
        page_size / entry_size
    }
}

/// Bytes útiles de un brick (≤ page_size; el resto de la página es
/// el desperdicio por truncación cuando `entry_size` no divide).
pub fn bridge_brick_size(page_size: usize, entry_size: usize) -> usize {
    bridge_brick_entries(page_size, entry_size) * entry_size
}

/// Mapa de bridges: clave -> dirección del stub.
pub struct Box64BridgeMap {
    inner: ReentrantMutex<HashMap<BridgeKey, u64, FnvBuildHasher>>,
}

impl Box64BridgeMap {
    pub fn new() -> Self {
        Box64BridgeMap {
            inner: ReentrantMutex::new(HashMap::with_hasher(FnvBuildHasher)),
        }
    }

    fn lock(&self) -> ReentrantGuard<'_, HashMap<BridgeKey, u64, FnvBuildHasher>> {
        self.inner.lock()
    }

    /// Inserta o reemplaza el valor de `key` (semántica `kh_put`).
    pub fn insert(&self, key: BridgeKey, addr: u64) {
        self.lock().insert(key, addr);
    }

    pub fn get(&self, key: BridgeKey) -> u64 {
        self.lock().get(&key).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Elimina una entrada (invalidación puntual; el mapa completo se
    /// libera con `free`, como `kh_destroy` en `FreeBridge`).
    pub fn remove(&self, key: BridgeKey) -> Option<u64> {
        self.lock().remove(&key)
    }
}

impl Default for Box64BridgeMap {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// FFI (espejo de bridgemap: put/get/new/free)
// ---------------------------------------------------------------------------

/// Crea un rastreador de bridges vacío.
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_bridgemap_new() -> *mut Box64BridgeMap {
    Box::into_raw(Box::new(Box64BridgeMap::new()))
}

/// Libera el rastreador (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser de `box64_rust_bridgemap_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_bridgemap_free(map: *mut Box64BridgeMap) {
    if !map.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `kh_put(bridgemap, …)` = addr. Devuelve 0 ok, -1 mapa nulo.
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_bridgemap_put(
    map: *mut Box64BridgeMap,
    w: usize,
    fnc: u64,
    fnc2: u64,
    addr: u64,
) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*map }.insert(bridge_key(w, fnc, fnc2), addr);
    0
}

/// `kh_get(bridgemap, …)`: dirección del stub o 0 si no existe.
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_bridgemap_get(
    map: *mut Box64BridgeMap,
    w: usize,
    fnc: u64,
    fnc2: u64,
) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.get(bridge_key(w, fnc, fnc2))
    }
}

/// Nº de entradas (0 si nulo).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_bridgemap_len(map: *mut Box64BridgeMap) -> usize {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.len()
    }
}

/// Elimina una entrada y devuelve su valor previo (0 si no existía).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_bridgemap_remove(
    map: *mut Box64BridgeMap,
    w: usize,
    fnc: u64,
    fnc2: u64,
) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }
            .remove(bridge_key(w, fnc, fnc2))
            .unwrap_or(0)
    }
}

/// `NBRICK` para un `page_size`/`entry_size` dados (0 si entry_size==0).
#[no_mangle]
pub extern "C" fn box64_rust_bridge_brick_entries(page_size: usize, entry_size: usize) -> usize {
    bridge_brick_entries(page_size, entry_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clave_empaquetada_ocupa_16_bytes() {
        assert_eq!(core::mem::size_of::<BridgeKey>(), 16);
    }

    #[test]
    fn registro_y_busqueda_bidireccional_por_clave() {
        let m = Box64BridgeMap::new();
        assert!(m.is_empty());
        let k = bridge_key(0x1000, 0x2000, 0);
        m.insert(k, 0x8000);
        assert_eq!(m.get(k), 0x8000);
        assert_eq!(m.get(bridge_key(0x1000, 0x3000, 0)), 0);
        // fnc2 distingue entradas con el mismo wrapper/fnc
        let k2 = bridge_key(0x1000, 0x2000, 0x9000);
        m.insert(k2, 0x9000);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(k2), 0x9000);
        assert_eq!(m.get(k), 0x8000);
    }

    #[test]
    fn mascara_de_clave_48_y_32_bits() {
        // Como en C: fnc/fnc2 se enmascaran a 48 bits y w a 32.
        let m = Box64BridgeMap::new();
        let hi: u64 = 0x1_0000_0000_0000; // bit 48: fuera de la máscara
        m.insert(bridge_key(0x1_0000_1000usize, 0x2000 | hi, hi | 0x3000), 0x4321);
        assert_eq!(m.get(bridge_key(0x1000, 0x2000, 0x3000)), 0x4321);
        // Sobre-escritura con la misma clave enmascarada no duplica
        m.insert(bridge_key(0x1000, 0x2000, 0x3000), 0x9999);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(bridge_key(0x1000, 0x2000, 0x3000)), 0x9999);
    }

    #[test]
    fn colisiones_muchas_entradas() {
        let m = Box64BridgeMap::new();
        for i in 0..10_000u64 {
            let k = bridge_key(0x1000 + (i as usize % 64), 0x100_0000 + i.wrapping_mul(0x9e37_79b9), i % 7);
            m.insert(k, 0x8000 + i);
        }
        // Las claves generadas pueden colisionar en (w,fnc2) pero fnc es
        // inyectivo en i (multiplicación impar módulo 2^48 aprox.), len>0.
        assert!(m.len() > 9000);
        for i in (0..10_000u64).step_by(997) {
            let k = bridge_key(0x1000 + (i as usize % 64), 0x100_0000 + i.wrapping_mul(0x9e37_79b9), i % 7);
            assert_eq!(m.get(k), 0x8000 + i);
        }
    }

    #[test]
    fn invalidacion_remove() {
        let m = Box64BridgeMap::new();
        let k = bridge_key(1, 2, 3);
        m.insert(k, 0x55);
        assert_eq!(m.remove(k), Some(0x55));
        assert_eq!(m.remove(k), None);
        assert_eq!(m.get(k), 0);
        assert!(m.is_empty());
    }

    #[test]
    fn bricks_paginas_4k_y_16k() {
        // onebridge_t = 32 B empaquetado
        assert_eq!(bridge_brick_entries(4096, 32), 128);
        assert_eq!(bridge_brick_size(4096, 32), 4096);
        assert_eq!(bridge_brick_entries(16384, 32), 512);
        assert_eq!(bridge_brick_size(16384, 32), 16384);
        // entrada que no divide la página: truncación como en C (NBRICK)
        assert_eq!(bridge_brick_entries(4096, 40), 102);
        assert_eq!(bridge_brick_size(4096, 40), 4080);
        assert_eq!(bridge_brick_entries(4096, 0), 0);
    }

    #[test]
    fn ffi_ciclo_completo() {
        let m = box64_rust_bridgemap_new();
        assert!(!m.is_null());
        assert_eq!(unsafe { box64_rust_bridgemap_put(m, 0x1000, 0x2000, 0, 0x8000) }, 0);
        assert_eq!(unsafe { box64_rust_bridgemap_get(m, 0x1000, 0x2000, 0) }, 0x8000);
        assert_eq!(unsafe { box64_rust_bridgemap_len(m) }, 1);
        assert_eq!(unsafe { box64_rust_bridgemap_remove(m, 0x1000, 0x2000, 0) }, 0x8000);
        assert_eq!(unsafe { box64_rust_bridgemap_get(m, 0x1000, 0x2000, 0) }, 0);
        unsafe { box64_rust_bridgemap_free(m) };
        // Nulos seguros
        assert_eq!(unsafe { box64_rust_bridgemap_put(std::ptr::null_mut(), 1, 2, 3, 4) }, -1);
        assert_eq!(unsafe { box64_rust_bridgemap_get(std::ptr::null_mut(), 1, 2, 3) }, 0);
        unsafe { box64_rust_bridgemap_free(std::ptr::null_mut()) };
    }
}
