// SPDX-License-Identifier: MIT
//! Fase 3.1 — rastreador de protecciones de páginas (árbol `memprot`).
//!
//! Sustituye el rbtree C de rangos `[start, end) -> prot` por un mapa de
//! intervalos plano sobre `BTreeMap`. Invariante en todo momento: intervalos
//! ordenados, sin solapes, y adyacentes con el mismo valor siempre
//! fusionados en uno solo (misma semántica observable que `rb_set`).
//!
//! Los rangos llegan ya alineados desde C (`ALIGN`/`ALIGN_DOWN` usan
//! `box64_pagesize`, dinámico: 4 KiB en x86_64, 4 KiB o 16 KiB en
//! Android/ARM64 según el kernel). Este módulo nunca asume un tamaño de
//! página: las helpers de alineación reciben `page_size` por parámetro.
//!
//! handle opaco para C: `Box64ProtMap` se crea/destruye con
//! `box64_rust_prot_map_new/free` y todas las operaciones son null-safe.

use std::collections::BTreeMap;
use std::ffi::c_int;

/// Mapa de intervalos `[start, end) -> valor` (protección, en la práctica).
pub struct Box64ProtMap {
    ranges: BTreeMap<u64, (u64, u32)>,
}

/// Alinea hacia abajo. `page_size` debe ser potencia de dos no nula;
/// en caso contrario devuelve `addr` sin cambios.
pub fn align_down(addr: u64, page_size: u64) -> u64 {
    if page_size == 0 || !page_size.is_power_of_two() {
        return addr;
    }
    addr & !(page_size - 1)
}

/// Alinea hacia arriba con checked arithmetic; `None` si desborda o si
/// `page_size` no es una potencia de dos no nula.
pub fn align_up(addr: u64, page_size: u64) -> Option<u64> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return None;
    }
    let mask = page_size - 1;
    addr.checked_add(mask).map(|a| a & !mask)
}

/// Rango `[addr, addr+size)` alineado a `page_size` por ambos extremos,
/// como hacen `ALIGN_DOWN`/`ALIGN` en C. `None` si desborda.
pub fn align_range(addr: u64, size: u64, page_size: u64) -> Option<(u64, u64)> {
    let start = align_down(addr, page_size);
    let end = align_up(addr.checked_add(size)?, page_size)?;
    Some((start, end))
}

impl Box64ProtMap {
    pub fn new() -> Self {
        Box64ProtMap {
            ranges: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Garantiza que ningún intervalo cruce `pos` por dentro: si lo hace,
    /// lo parte en dos con el mismo valor.
    fn split_at(&mut self, pos: u64) {
        if pos == 0 {
            return;
        }
        let split = match self.ranges.range_mut(..pos).next_back() {
            Some((&start, (end, value))) if *end > pos => Some((start, *end, *value)),
            _ => None,
        };
        if let Some((start, end, value)) = split {
            if let Some(entry) = self.ranges.get_mut(&start) {
                entry.0 = pos;
            }
            self.ranges.insert(pos, (end, value));
        }
    }

    /// Sobrescribe `[start, end)` con `value` (como `rb_set`), partiendo
    /// vecinos y fusionando adyacentes con el mismo valor.
    ///
    /// Tras `split_at` en ambos bordes, ningún intervalo cruza la frontera,
    /// así que el segmento central puede extraerse por rango con
    /// `extract_if` (O(log n) + símbolos borrados) sin recorrer el mapa.
    pub fn set(&mut self, start: u64, end: u64, value: u32) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        // Eliminar solo las claves de [start, end) (tras split_at ninguna
        // cruza los bordes): extract_if visita únicamente ese rango.
        let _ = self.ranges.extract_if(start..end, |_, _| true).count();

        // ¿Fusionar con el sucesor (empieza justo en `end` con mismo valor)?
        let next = match self.ranges.range(end..).next() {
            Some((&ns, (ne, nv))) if ns == end && *nv == value => Some(*ne),
            _ => None,
        };
        if next.is_some() {
            self.ranges.remove(&end);
        }

        // ¿Fusionar con el predecesor (termina justo en `start`)?
        let merge_prev = matches!(
            self.ranges.range(..start).next_back(),
            Some((_, (prev_end, prev_value))) if *prev_end == start && *prev_value == value
        );
        let merged_start = if merge_prev {
            let (&prev_start, _) = self.ranges.range(..start).next_back().unwrap();
            if let Some(entry) = self.ranges.get_mut(&prev_start) {
                entry.0 = end;
            }
            prev_start
        } else {
            self.ranges.insert(start, (end, value));
            start
        };

        if let Some(next_end) = next {
            if let Some(entry) = self.ranges.get_mut(&merged_start) {
                entry.0 = next_end;
            }
        }
    }

    /// Elimina `[start, end)` partiendo los intervalos que lo crucen
    /// (como `rb_unset`).
    pub fn unset(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        let _ = self.ranges.extract_if(start..end, |_, _| true).count();
    }

    /// Valor del intervalo que contiene `addr`, o 0 (como `rb_get`).
    pub fn get(&self, addr: u64) -> u32 {
        match self.ranges.range(..=addr).next_back() {
            Some((_, (end, value))) if *end > addr => *value,
            _ => 0,
        }
    }

    /// Como `rb_get_end`: si `addr` está contenido, `(true, valor, fin)`;
    /// si no, `(false, 0, siguiente_start)` o `(false, 0, u64::MAX)` si
    /// no hay siguiente.
    pub fn get_end(&self, addr: u64) -> (bool, u32, u64) {
        match self.ranges.range(..=addr).next_back() {
            Some((_, (end, value))) if *end > addr => return (true, *value, *end),
            _ => {}
        }
        match self.ranges.range(addr..).next() {
            Some((&start, _)) => (false, 0, start),
            None => (false, 0, u64::MAX),
        }
    }
}

impl Default for Box64ProtMap {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// FFI (null-safe; el mapa es un handle opaco creado con `_new`)
// ---------------------------------------------------------------------------

/// Crea un mapa de protecciones vacío. Nunca devuelve nulo en la práctica
/// (`Box::new` aborta si no hay memoria, coherente con `panic = "abort"`).
#[no_mangle]
pub extern "C" fn box64_rust_prot_map_new() -> *mut Box64ProtMap {
    Box::into_raw(Box::new(Box64ProtMap::new()))
}

/// Libera un mapa creado con `box64_rust_prot_map_new` (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser un puntero de `box64_rust_prot_map_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_map_free(map: *mut Box64ProtMap) {
    if !map.is_null() {
        // SAFETY: el contrato garantiza un único `Box` vivo por handle.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `rb_set` sobre el mapa. Devuelve 0 si ok, -1 si el mapa es nulo.
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_set(map: *mut Box64ProtMap, start: u64, end: u64, value: u32) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según el contrato; acceso exclusivo (lock en C).
    unsafe { &mut *map }.set(start, end, value);
    0
}

/// `rb_unset` sobre el mapa. Devuelve 0 si ok, -1 si el mapa es nulo.
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_unset(map: *mut Box64ProtMap, start: u64, end: u64) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según el contrato; acceso exclusivo (lock en C).
    unsafe { &mut *map }.unset(start, end);
    0
}

/// `rb_get` sobre el mapa (0 si nulo o sin intervalo contenedor).
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_get(map: *mut Box64ProtMap, addr: u64) -> u32 {
    if map.is_null() {
        return 0;
    }
    // SAFETY: handle válido según el contrato.
    unsafe { &*map }.get(addr)
}

/// `rb_get_end` sobre el mapa: devuelve 1 si `addr` está contenido
/// (`*out_value`/`*out_end` = valor/fin del intervalo) y 0 si no
/// (`*out_value` = 0, `*out_end` = siguiente start o `u64::MAX`).
/// Los punteros de salida pueden ser nulos.
///
/// # Safety (C side)
/// `map` válido o nulo; los punteros de salida válidos o nulos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_get_end(
    map: *mut Box64ProtMap,
    addr: u64,
    out_value: *mut u32,
    out_end: *mut u64,
) -> c_int {
    let (found, value, end) = if map.is_null() {
        (false, 0, u64::MAX)
    } else {
        // SAFETY: handle válido según el contrato.
        unsafe { &*map }.get_end(addr)
    };
    // SAFETY: los punteros de salida son válidos o nulos por contrato.
    unsafe {
        if !out_value.is_null() {
            *out_value = value;
        }
        if !out_end.is_null() {
            *out_end = end;
        }
    }
    found as c_int
}

/// Número de intervalos del mapa (0 si nulo). Útil para tests/depuración.
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_prot_len(map: *mut Box64ProtMap) -> usize {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según el contrato.
        unsafe { &*map }.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vacio_get_y_get_end() {
        let m = Box64ProtMap::new();
        assert!(m.is_empty());
        assert_eq!(m.get(0x1000), 0);
        assert_eq!(m.get_end(0x1000), (false, 0, u64::MAX));
    }

    #[test]
    fn set_basico_y_fusion_adyacentes() {
        let mut m = Box64ProtMap::new();
        m.set(0x1000, 0x2000, 5);
        assert_eq!(m.get(0x1000), 5);
        assert_eq!(m.get(0x1fff), 5);
        assert_eq!(m.get(0x2000), 0);
        // Adyacente con mismo valor: se fusiona (len sigue 1).
        m.set(0x2000, 0x3000, 5);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get_end(0x1000), (true, 5, 0x3000));
        // Adyacente con distinto valor: len 2.
        m.set(0x3000, 0x4000, 7);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(0x3000), 7);
    }

    #[test]
    fn sobreescritura_parcial_parte_en_tres() {
        let mut m = Box64ProtMap::new();
        m.set(0x1000, 0x5000, 1);
        m.set(0x2000, 0x4000, 2);
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(0x1000), 1);
        assert_eq!(m.get(0x2000), 2);
        assert_eq!(m.get(0x3fff), 2);
        assert_eq!(m.get(0x4000), 1);
        assert_eq!(m.get_end(0x2000), (true, 2, 0x4000));
    }

    #[test]
    fn sobreescritura_colisiones_por_los_bordes() {
        let mut m = Box64ProtMap::new();
        m.set(0x2000, 0x4000, 1);
        // Solapa por la izquierda.
        m.set(0x1000, 0x3000, 9);
        assert_eq!(m.get(0x1000), 9);
        assert_eq!(m.get(0x2fff), 9);
        assert_eq!(m.get(0x3000), 1);
        // Solapa por la derecha y fusiona con el de la derecha si coincide.
        m.set(0x3000, 0x5000, 1);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(0x4fff), 1);
        // Encapsula todo lo anterior.
        m.set(0x0000, 0x6000, 3);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(0x0), 3);
        assert_eq!(m.get(0x5fff), 3);
    }

    #[test]
    fn unset_parte_y_recorta() {
        let mut m = Box64ProtMap::new();
        m.set(0x1000, 0x5000, 1);
        m.unset(0x2000, 0x4000);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(0x1fff), 1);
        assert_eq!(m.get(0x2000), 0);
        assert_eq!(m.get(0x4000), 1);
        // Recorte por la izquierda y borrado total.
        m.unset(0x0000, 0x1800);
        assert_eq!(m.get(0x1000), 0);
        assert_eq!(m.get(0x1800), 1);
        m.unset(0x0, 0x9000);
        assert!(m.is_empty());
    }

    #[test]
    fn get_end_en_huecos_devuelve_siguiente_start() {
        let mut m = Box64ProtMap::new();
        m.set(0x3000, 0x4000, 7);
        assert_eq!(m.get_end(0x1000), (false, 0, 0x3000));
        assert_eq!(m.get_end(0x3000), (true, 7, 0x4000));
        assert_eq!(m.get_end(0x4000), (false, 0, u64::MAX));
    }

    #[test]
    fn rangos_vacios_e_invalidos_son_no_op() {
        let mut m = Box64ProtMap::new();
        m.set(0x2000, 0x2000, 1);
        m.set(0x3000, 0x1000, 1);
        m.unset(0x2000, 0x2000);
        assert!(m.is_empty());
    }

    #[test]
    fn alineacion_4k_y_16k() {
        // 4 KiB (x86_64 y ARM64 clásico)
        assert_eq!(align_range(0x1001, 1, 4096), Some((0x1000, 0x2000)));
        assert_eq!(align_range(0x1000, 0x1000, 4096), Some((0x1000, 0x2000)));
        assert_eq!(align_range(0x1fff, 2, 4096), Some((0x1000, 0x3000)));
        // 16 KiB (ARM64 moderno / Android)
        assert_eq!(align_range(0x1001, 1, 16 * 1024), Some((0x0000, 0x4000)));
        assert_eq!(align_range(0x4abc, 0x10, 16 * 1024), Some((0x4000, 0x8000)));
        // page_size inválido
        assert_eq!(align_range(0x1000, 0x10, 0), None);
        assert_eq!(align_range(0x1000, 0x10, 3000), None);
        // Overflow al alinear el fin
        assert_eq!(align_range(u64::MAX - 0x100, 0x200, 4096), None);
    }

    #[test]
    fn modelo_por_paginas_contra_operaciones_aleatorias() {
        // Modelo ingenuo por páginas de 4 KiB sobre [0, 0x10000).
        const PAGES: usize = 16;
        let mut model = [0u32; PAGES];
        let mut m = Box64ProtMap::new();
        let mut state: u64 = 0x853c49e6748fea9b;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let page = (next() % PAGES as u64) as usize;
            let count = 1 + (next() % 4) as usize;
            let start = page as u64 * 0x1000;
            let end = ((page + count).min(PAGES)) as u64 * 0x1000;
            if next() % 3 == 0 {
                m.unset(start, end);
                for p in page..(page + count).min(PAGES) {
                    model[p] = 0;
                }
            } else {
                let value = (next() % 3) as u32;
                m.set(start, end, value);
                for p in page..(page + count).min(PAGES) {
                    model[p] = value;
                }
            }
            for (i, &expected) in model.iter().enumerate() {
                let addr = i as u64 * 0x1000 + 0x800;
                assert_eq!(m.get(addr), expected, "addr {:#x}", addr);
            }
        }
        // Invariante: intervalos disjuntos y ordenados (lo garantiza el
        // BTreeMap por start; comprobamos que ninguno se solapa).
        let mut prev_end = 0;
        for (&s, &(e, _)) in m.ranges.iter() {
            assert!(s >= prev_end && e > s, "solape en {:#x}-{:#x}", s, e);
            prev_end = e;
        }
    }

    #[test]
    fn ffi_nulo_es_seguro() {
        // SAFETY: el contrato documenta null-safe.
        unsafe {
            assert_eq!(box64_rust_prot_set(std::ptr::null_mut(), 0, 0x1000, 1), -1);
            assert_eq!(box64_rust_prot_unset(std::ptr::null_mut(), 0, 0x1000), -1);
            assert_eq!(box64_rust_prot_get(std::ptr::null_mut(), 0x1000), 0);
            let mut v = 99u32;
            let mut e = 99u64;
            assert_eq!(box64_rust_prot_get_end(std::ptr::null_mut(), 0x1000, &mut v, &mut e), 0);
            assert_eq!((v, e), (0, u64::MAX));
            assert_eq!(box64_rust_prot_len(std::ptr::null_mut()), 0);
            box64_rust_prot_map_free(std::ptr::null_mut());
        }
    }
}
