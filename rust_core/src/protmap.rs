// SPDX-License-Identifier: MIT
//! Fase 3.1 — rastreador de protecciones de páginas (árbol `memprot`).
//!
//! Sustituye el rbtree C de rangos `[start, end) -> prot` por un mapa de
//! intervalos plano sobre un `BTreeMap` (ver nota en `RangeMap`). Invariante en todo momento: intervalos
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

use std::ffi::c_int;

/// Mapa genérico de intervalos `[start, end) -> valor` sin solapes.
/// Dos intervalos adyacentes solo se fusionan si su valor es idéntico
/// (`val_left == val_right`), igual que `rb_set`.
/// Entrada del mapa: fin del intervalo y su valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeEntry<V> {
    end: u64,
    value: V,
}

pub struct RangeMap<V> {
    /// Intervalos ordenados por start, sin solapes.
    ///
    /// Fase 3.4: de vuelta a `BTreeMap` (log n por operación tras el primer
    /// crecimiento) porque la Fase 3.2 demostró que el problema no era el
    /// árbol sino el allocator: los nodos se asignaban con el
    /// `malloc` interceptado de Box64, que reentraba en este mismo mapa.
    /// Con `MmapAllocator` como `#[global_allocator]` (mmap directo) esa
    /// vía de reentrada ya no existe.
    ranges: std::collections::BTreeMap<u64, RangeEntry<V>>,
}

/// Specialización usada por `memprot` (protecciones `u32`).
pub type Box64ProtMap = RangeMap<u32>;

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

impl<V: Copy + Eq + Default> RangeMap<V> {
    pub fn new() -> Self {
        RangeMap {
            ranges: std::collections::BTreeMap::new(),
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
            Some((&start, entry)) if entry.end > pos => Some((start, entry.end, entry.value)),
            _ => None,
        };
        if let Some((start, end, value)) = split {
            if let Some(entry) = self.ranges.get_mut(&start) {
                entry.end = pos;
            }
            self.ranges.insert(pos, RangeEntry { end, value });
        }
    }

    /// Sobrescribe `[start, end)` con `value` (como `rb_set`), partiendo
    /// vecinos y fusionando adyacentes solo si su valor es idéntico.
    ///
    /// Tras `split_at` en ambos bordes, ningún intervalo cruza la frontera,
    /// así que el segmento central se extrae por rango con `extract_if`
    /// (O(log n) + símbolos borrados) sin recorrer el mapa entero.
    pub fn set(&mut self, start: u64, end: u64, value: V) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        let _ = self.ranges.extract_if(start..end, |_, _| true).count();

        // ¿Fusionar con el sucesor (empieza justo en `end` con mismo valor)?
        let next_end = match self.ranges.get(&end) {
            Some(entry) if entry.value == value => Some(entry.end),
            _ => None,
        };
        if next_end.is_some() {
            self.ranges.remove(&end);
        }
        let final_end = next_end.unwrap_or(end);

        // ¿Fusionar con el predecesor (termina justo en `start`)?
        let merge_prev = matches!(
            self.ranges.range(..start).next_back(),
            Some((_, entry)) if entry.end == start && entry.value == value
        );
        if merge_prev {
            let (&prev_start, _) = self.ranges.range(..start).next_back().unwrap();
            if let Some(entry) = self.ranges.get_mut(&prev_start) {
                entry.end = final_end;
            }
        } else {
            self.ranges.insert(
                start,
                RangeEntry {
                    end: final_end,
                    value,
                },
            );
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

    /// Valor del intervalo que contiene `addr`, o `V::default()`
    /// (como `rb_get`, que devuelve 0 si no hay contenedor).
    pub fn get(&self, addr: u64) -> V {
        match self.ranges.range(..=addr).next_back() {
            Some((_, entry)) if entry.end > addr => entry.value,
            _ => V::default(),
        }
    }

    /// Como `rb_get_end`: si `addr` está contenido, `(true, valor, fin)`;
    /// si no, `(false, default, siguiente_start)` o
    /// `(false, default, u64::MAX)` si no hay siguiente.
    pub fn get_end(&self, addr: u64) -> (bool, V, u64) {
        match self.ranges.range(..=addr).next_back() {
            Some((_, entry)) if entry.end > addr => return (true, entry.value, entry.end),
            _ => {}
        }
        match self.ranges.range(addr..).next() {
            Some((&start, _)) => (false, V::default(), start),
            None => (false, V::default(), u64::MAX),
        }
    }

    /// Start del intervalo más a la derecha, o 0 si está vacío
    /// (como `rb_get_rightmost`).
    pub fn rightmost(&self) -> u64 {
        self.ranges.last_key_value().map(|(&s, _)| s).unwrap_or(0)
    }

    /// Start del intervalo más a la izquierda, o 0 si está vacío
    /// (como `rb_get_leftmost`).
    pub fn leftmost(&self) -> u64 {
        self.ranges.first_key_value().map(|(&s, _)| s).unwrap_or(0)
    }

    /// Primer hueco libre de `size` bytes en `[start, upper)`, con la
    /// misma semántica que `rb_find_free_range` (incluido su quirk: el
    /// primer hueco se devuelve sin alinear; la alineación con
    /// `align_mask` solo se aplica al saltar intervalos ocupados).
    pub fn find_free_range(
        &self,
        start: u64,
        upper: u64,
        size: u64,
        align_mask: u64,
    ) -> Option<u64> {
        if start >= upper || size > upper - start {
            return None;
        }
        let mut cur = start;
        for (&s, entry) in self.ranges.iter() {
            let e = entry.end;
            if e <= cur {
                continue;
            }
            if s >= upper {
                break;
            }
            if cur < s && size <= s - cur {
                return Some(cur);
            }
            if cur < e {
                if e >= upper {
                    return None;
                }
                cur = e.checked_add(align_mask)? & !align_mask;
            }
        }
        if cur < upper && size <= upper - cur {
            Some(cur)
        } else {
            None
        }
    }
}

impl<V: Copy + Eq + Default> Default for RangeMap<V> {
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

/// Mutex reentrante mínimo (spinlock con owner+depth por hilo).
///
/// Necesario porque las asignaciones de la std durante una operación
/// sobre el mapa pueden reentrar en este mismo mapa en el mismo hilo
/// (Box64 intercepta malloc/free: `free` -> `isGuestHeap` ->
/// `mapallmem_get`). Un `std::sync::Mutex` se autodeadlockea ahí (visto
/// en gdb); con Vec plano el estado es válido en todo momento de la
/// `realloc`, así que la relectura reentrante es segura.
pub(crate) struct ReentrantMutex<T> {
    locked: std::sync::atomic::AtomicBool,
    owner: std::sync::atomic::AtomicU64,
    depth: std::sync::atomic::AtomicUsize,
    data: std::cell::UnsafeCell<T>,
}

// SAFETY: el acceso a `data` está serializado por el spinlock + ownership.
unsafe impl<T: Send> Send for ReentrantMutex<T> {}
// SAFETY: ídem; el interior solo se toca con el lock cogido.
unsafe impl<T: Send> Sync for ReentrantMutex<T> {}

fn current_thread_id() -> u64 {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};
    thread_local! {
        static ID: Cell<u64> = const { Cell::new(0) };
    }
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    ID.with(|cell| {
        let id = cell.get();
        if id == 0 {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            cell.set(id);
            id
        } else {
            id
        }
    })
}

pub(crate) struct ReentrantGuard<'a, T> {
    mutex: &'a ReentrantMutex<T>,
}

impl<'a, T> ReentrantMutex<T> {
    pub(crate) fn new(data: T) -> Self {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
        ReentrantMutex {
            locked: AtomicBool::new(false),
            owner: AtomicU64::new(0),
            depth: AtomicUsize::new(0),
            data: std::cell::UnsafeCell::new(data),
        }
    }

    pub(crate) fn lock(&self) -> ReentrantGuard<'_, T> {
        use std::sync::atomic::Ordering;
        let me = current_thread_id();
        loop {
            if self.locked.load(Ordering::Acquire) && self.owner.load(Ordering::Acquire) == me {
                self.depth.fetch_add(1, Ordering::AcqRel);
                return ReentrantGuard { mutex: self };
            }
            if self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                self.owner.store(me, Ordering::Release);
                self.depth.store(1, Ordering::Release);
                return ReentrantGuard { mutex: self };
            }
            std::hint::spin_loop();
        }
    }
}

impl<T> std::ops::Deref for ReentrantGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: lock cogido por este hilo (owner+depth protegen el acceso).
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> std::ops::DerefMut for ReentrantGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock cogido por este hilo en exclusiva lógica.
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for ReentrantGuard<'_, T> {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        if self.mutex.depth.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.mutex.owner.store(0, Ordering::Release);
            self.mutex.locked.store(false, Ordering::Release);
        }
    }
}

/// Handle para `mapallmem` (flags `mem_flag_t` por rango).
///
/// A diferencia de `memprot` —todos cuyos accesos en C están bajo
/// `mutex_prot`—, `mapallmem` tiene lecturas sin lock en C
/// (`getMmapped`, `isGuestHeap`, `memExist`, walks de debug), una
/// condición de carrera preexistente en C que en Rust sería UB. Por eso
/// este handle lleva un mutex reentrante interno: es un lock hoja (nunca se llama
/// de vuelta a C con él cogido) y el orden de adquisición es siempre
/// C-mutex → Rust-mutex, sin deadlock posible.
pub struct Box64AllMemMap {
    inner: ReentrantMutex<RangeMap<u32>>,
}

impl Box64AllMemMap {
    pub fn new() -> Self {
        Box64AllMemMap {
            inner: ReentrantMutex::new(RangeMap::new()),
        }
    }

    fn lock(&self) -> ReentrantGuard<'_, RangeMap<u32>> {
        self.inner.lock()
    }
}

impl Default for Box64AllMemMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Crea un mapa `mapallmem` vacío.
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_allmem_new() -> *mut Box64AllMemMap {
    Box::into_raw(Box::new(Box64AllMemMap::new()))
}

/// Libera un mapa `mapallmem` (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser un puntero de `box64_rust_allmem_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_free(map: *mut Box64AllMemMap) {
    if !map.is_null() {
        // SAFETY: el contrato garantiza un único `Box` vivo por handle.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `rb_set` sobre `mapallmem`. Devuelve 0 si ok, -1 si el mapa es nulo.
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_set(map: *mut Box64AllMemMap, start: u64, end: u64, value: u32) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según el contrato.
    unsafe { &*map }.lock().set(start, end, value);
    0
}

/// `rb_unset` sobre `mapallmem`. Devuelve 0 si ok, -1 si el mapa es nulo.
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_unset(map: *mut Box64AllMemMap, start: u64, end: u64) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según el contrato.
    unsafe { &*map }.lock().unset(start, end);
    0
}

/// `rb_get` sobre `mapallmem` (0 si nulo o sin contenedor).
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_get(map: *mut Box64AllMemMap, addr: u64) -> u32 {
    if map.is_null() {
        return 0;
    }
    // SAFETY: handle válido según el contrato.
    unsafe { &*map }.lock().get(addr)
}

/// `rb_get_end` sobre `mapallmem` (1 si contenido, 0 si no).
///
/// # Safety (C side)
/// `map` válido o nulo; salidas válidas o nulos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_get_end(
    map: *mut Box64AllMemMap,
    addr: u64,
    out_value: *mut u32,
    out_end: *mut u64,
) -> c_int {
    let (found, value, end) = if map.is_null() {
        (false, 0, u64::MAX)
    } else {
        // SAFETY: handle válido según el contrato.
        unsafe { &*map }.lock().get_end(addr)
    };
    // SAFETY: punteros de salida válidos o nulos por contrato.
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

/// `rb_get_leftmost` sobre `mapallmem` (0 si nulo o vacío).
///
/// # Safety (C side)
/// `map` debe ser un handle válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_leftmost(map: *mut Box64AllMemMap) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según el contrato.
        unsafe { &*map }.lock().leftmost()
    }
}

/// `rb_find_free_range` sobre `mapallmem`: devuelve 1 y escribe el
/// resultado en `*out_result` si hay hueco, 0 si no.
///
/// # Safety (C side)
/// `map` válido o nulo; `out_result` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_allmem_find_free_range(
    map: *mut Box64AllMemMap,
    start: u64,
    upper: u64,
    size: u64,
    align_mask: u64,
    out_result: *mut u64,
) -> c_int {
    let found = if map.is_null() {
        None
    } else {
        // SAFETY: handle válido según el contrato.
        unsafe { &*map }.lock().find_free_range(start, upper, size, align_mask)
    };
    match found {
        Some(result) => {
            // SAFETY: puntero de salida válido o nulo por contrato.
            unsafe {
                if !out_result.is_null() {
                    *out_result = result;
                }
            }
            1
        }
        None => 0,
    }
}

/// Handle genérico de payload `u64` (punteros como enteros):
/// usado para `rbt_dynmem` (chunk pointers) y `envmap` (mapping_t*).
/// Misma protección que `Box64AllMemMap` (mutex reentrante interno).
pub struct Box64U64Map {
    inner: ReentrantMutex<RangeMap<u64>>,
}

impl Box64U64Map {
    pub fn new() -> Self {
        Box64U64Map {
            inner: ReentrantMutex::new(RangeMap::new()),
        }
    }
    fn lock(&self) -> ReentrantGuard<'_, RangeMap<u64>> {
        self.inner.lock()
    }
}

impl Default for Box64U64Map {
    fn default() -> Self {
        Self::new()
    }
}

/// Crea un mapa u64 vacío.
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_u64map_new() -> *mut Box64U64Map {
    Box::into_raw(Box::new(Box64U64Map::new()))
}

/// Libera un mapa u64 (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser un puntero de `box64_rust_u64map_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_free(map: *mut Box64U64Map) {
    if !map.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `rb_set_64` sobre el mapa u64 (0 ok, -1 si nulo).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_set(map: *mut Box64U64Map, start: u64, end: u64, value: u64) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*map }.lock().set(start, end, value);
    0
}

/// `rb_unset` sobre el mapa u64 (0 ok, -1 si nulo).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_unset(map: *mut Box64U64Map, start: u64, end: u64) -> c_int {
    if map.is_null() {
        return -1;
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*map }.lock().unset(start, end);
    0
}

/// `rb_get_64` sobre el mapa u64 (0 si nulo o sin contenedor).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_get(map: *mut Box64U64Map, addr: u64) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.lock().get(addr)
    }
}

/// `rb_get_end_64` sobre el mapa u64 (1 si contenido, 0 si no).
///
/// # Safety (C side)
/// `map` válido o nulo; salidas válidas o nulas.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_get_end(
    map: *mut Box64U64Map,
    addr: u64,
    out_value: *mut u64,
    out_end: *mut u64,
) -> c_int {
    let (found, value, end) = if map.is_null() {
        (false, 0, u64::MAX)
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.lock().get_end(addr)
    };
    // SAFETY: salidas válidas o nulas por contrato.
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

/// `rb_get_leftmost` sobre el mapa u64 (0 si nulo o vacío).
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_u64map_leftmost(map: *mut Box64U64Map) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.lock().leftmost()
    }
}

/// Handle para `db_sizes`: conteo de dynablocks por tamaño x86.
/// Sobre `RangeMap<u64>` con rangos unitarios `[size, size+1)` cuyo
/// valor es el contador (misma representación que los nodos de `rb_inc`).
pub struct Box64DbSizesMap {
    inner: ReentrantMutex<RangeMap<u64>>,
}

impl Box64DbSizesMap {
    pub fn new() -> Self {
        Box64DbSizesMap {
            inner: ReentrantMutex::new(RangeMap::new()),
        }
    }
    fn lock(&self) -> ReentrantGuard<'_, RangeMap<u64>> {
        self.inner.lock()
    }
    /// Incrementa el contador de `size`; devuelve el nuevo valor.
    pub fn inc(&self, size: u64) -> u64 {
        let mut m = self.lock();
        let n = m.get(size) + 1;
        m.set(size, size + 1, n);
        n
    }
    /// Decrementa el contador de `size`; borra la clave al llegar a 0.
    /// Devuelve el nuevo valor (0 si no existía o quedó a cero).
    pub fn dec(&self, size: u64) -> u64 {
        let mut m = self.lock();
        let cur = m.get(size);
        if cur == 0 {
            return 0;
        }
        let n = cur - 1;
        if n == 0 {
            m.unset(size, size + 1);
        } else {
            m.set(size, size + 1, n);
        }
        n
    }
    pub fn rightmost(&self) -> u64 {
        self.lock().rightmost()
    }
    pub fn snapshot(&self) -> Vec<(u64, u64, u64)> {
        self.lock()
            .ranges
            .iter()
            .map(|(&s, e)| (s, e.end, e.value))
            .collect()
    }
}

impl Default for Box64DbSizesMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Crea un mapa `db_sizes` vacío.
///
/// # Safety (C side)
/// No recibe punteros; siempre devuelve un handle válido.
#[no_mangle]
pub extern "C" fn box64_rust_db_sizes_new() -> *mut Box64DbSizesMap {
    Box::into_raw(Box::new(Box64DbSizesMap::new()))
}

/// Libera un mapa `db_sizes` (nulo = no-op).
///
/// # Safety (C side)
/// `map` debe ser un puntero de `box64_rust_db_sizes_new` sin liberar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_db_sizes_free(map: *mut Box64DbSizesMap) {
    if !map.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(map)) };
    }
}

/// `rb_inc(db_sizes, size, size+1)`: devuelve el nuevo contador.
///
/// # Safety (C side)
/// `map` válido o nulo (nulo devuelve el contador actual + 1 = 1 sin guardar).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_db_sizes_inc(map: *mut Box64DbSizesMap, size: u64) -> u64 {
    if map.is_null() {
        return 1;
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*map }.inc(size)
}

/// `rb_dec(db_sizes, size, size+1)`: devuelve el contador resultante.
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_db_sizes_dec(map: *mut Box64DbSizesMap, size: u64) -> u64 {
    if map.is_null() {
        return 0;
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*map }.dec(size)
}

/// `rb_get_rightmost(db_sizes)`: mayor tamaño con contador > 0.
///
/// # Safety (C side)
/// `map` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_db_sizes_rightmost(map: *mut Box64DbSizesMap) -> u64 {
    if map.is_null() {
        0
    } else {
        // SAFETY: handle válido según contrato.
        unsafe { &*map }.rightmost()
    }
}

/// Callback de `rbtree_walk`: `(start, end, value, userdata)`.
pub type Box64DbSizesWalkCb =
    Option<extern "C" fn(start: u64, end: u64, value: u64, userdata: *mut std::ffi::c_void)>;

/// `rbtree_walk(db_sizes, cb, userdata)` en orden de tamaño ascendente.
/// La foto de intervalos se toma antes de invocar el callback (sin lock).
///
/// # Safety (C side)
/// `map` válido o nulo; `cb` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_db_sizes_walk(
    map: *mut Box64DbSizesMap,
    cb: Box64DbSizesWalkCb,
    userdata: *mut std::ffi::c_void,
) {
    let Some(cb) = cb else { return };
    if map.is_null() {
        return;
    }
    // SAFETY: handle válido según contrato.
    let snapshot = unsafe { &*map }.snapshot();
    for (start, end, value) in snapshot {
        cb(start, end, value, userdata);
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
        for (&s, entry) in m.ranges.iter() {
            let e = entry.end;
            assert!(s >= prev_end && e > s, "solape en {:#x}-{:#x}", s, e);
            prev_end = e;
        }
    }

    #[test]
    fn adyacencia_solo_fusiona_con_valor_igual() {
        // u32 (payload de memprot/mapallmem)
        let mut m: RangeMap<u32> = RangeMap::new();
        m.set(0x1000, 0x2000, 1);
        m.set(0x2000, 0x3000, 2); // distinto valor: NO fusiona
        assert_eq!(m.len(), 2);
        m.set(0x2000, 0x3000, 1); // ahora igual que el vecino: fusiona
        assert_eq!(m.len(), 1);
        assert_eq!(m.get_end(0x1000), (true, 1, 0x3000));

        // u64 (payload genérico)
        let mut m: RangeMap<u64> = RangeMap::new();
        m.set(0, 0x1000, 0xdead_beef);
        m.set(0x1000, 0x2000, 0xdead_beef);
        assert_eq!(m.len(), 1);
        m.set(0x2000, 0x3000, 0xfeed_face);
        assert_eq!(m.len(), 2);

        // Enum propio (Copy + Eq + Default): fusión por igualdad, no por valor numérico.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        enum Prot {
            #[default]
            None_,
            R,
            RW,
        }
        let mut m: RangeMap<Prot> = RangeMap::new();
        m.set(0x0, 0x1000, Prot::R);
        m.set(0x1000, 0x2000, Prot::RW);
        assert_eq!(m.len(), 2);
        m.set(0x1000, 0x2000, Prot::R);
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(0x800), Prot::R);
        assert_eq!(m.get(0x8000), Prot::None_);
    }

    #[test]
    fn leftmost_y_find_free_range() {
        let mut m: RangeMap<u32> = RangeMap::new();
        assert_eq!(m.leftmost(), 0);
        assert_eq!(m.find_free_range(0x1000, 0x10000, 0x1000, 0xffff), Some(0x1000));
        m.set(0x1000, 0x3000, 1);
        m.set(0x5000, 0x6000, 1);
        assert_eq!(m.leftmost(), 0x1000);
        // Hueco [0x3000, 0x5000): cabe 0x1000 sin alinear (quirk rb_find_free_range).
        // Ojo: empezando en 0x1000 (dentro del intervalo ocupado) el hueco
        // no se encuentra, igual que en C.
        assert_eq!(m.find_free_range(0x1000, 0x10000, 0x1000, 0xffff), None);
        assert_eq!(m.find_free_range(0x3000, 0x10000, 0x1000, 0xffff), Some(0x3000));
        // No cabe antes del siguiente ocupado -> salta alineando (0x6000 -> 0x10000).
        assert_eq!(m.find_free_range(0x1000, 0x100000, 0x3000, 0xffff), Some(0x10000));
        // Sin hueco suficiente antes de `upper`.
        assert_eq!(m.find_free_range(0x1000, 0x7000, 0x3000, 0xffff), None);
        assert_eq!(m.find_free_range(0x7000, 0x7000, 0x1000, 0xffff), None);
    }

    #[test]
    fn guest_16k_subdividido_en_paginas_4k() {
        // Simula memprot_guest: host de 16 KiB (0x4000) con 4 páginas guest
        // de 4 KiB (0x1000) cada una, con protecciones distintas por página.
        let host = 0x4_0000u64;
        let (start, end) = align_range(host + 0x123, 0x100, 16 * 1024).unwrap();
        assert_eq!((start, end), (0x4_0000, 0x4_4000));

        let mut guest: RangeMap<u32> = RangeMap::new();
        guest.set(host, host + 0x1000, 5); // guest page 0
        guest.set(host + 0x1000, host + 0x2000, 5); // guest page 1: misma -> fusiona
        guest.set(host + 0x2000, host + 0x3000, 7); // guest page 2: distinta
        guest.set(host + 0x3000, host + 0x4000, 5); // guest page 3
        assert_eq!(guest.len(), 3);
        for i in 0..4u64 {
            let expected = if i == 2 { 7 } else { 5 };
            assert_eq!(guest.get(host + i * 0x1000 + 0x800), expected, "guest page {i}");
        }
        // Protección uniforme para todo el host: un solo intervalo.
        guest.set(host, host + 0x4000, 9);
        assert_eq!(guest.len(), 1);
        assert_eq!(guest.get_end(host), (true, 9, host + 0x4000));
        // Quitar las dos páginas centrales deja los bordes.
        guest.unset(host + 0x1000, host + 0x3000);
        assert_eq!(guest.len(), 2);
        assert_eq!(guest.get(host + 0x800), 9);
        assert_eq!(guest.get(host + 0x1800), 0);
        assert_eq!(guest.get(host + 0x3800), 9);
    }

    #[test]
    fn estres_50000_ops_contra_modelo() {
        const PAGES: usize = 512;
        let mut model = [0u32; PAGES];
        let mut m: RangeMap<u32> = RangeMap::new();
        let mut state: u64 = 0xa0761d6478bd642f;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for op in 0..50_000u64 {
            let page = (next() % PAGES as u64) as usize;
            let count = 1 + (next() % 8) as usize;
            let last = (page + count).min(PAGES);
            let start = page as u64 * 0x1000;
            let end = last as u64 * 0x1000;
            if next() % 3 == 0 {
                m.unset(start, end);
                for p in page..last {
                    model[p] = 0;
                }
            } else {
                let value = 1 + (next() % 4) as u32;
                m.set(start, end, value);
                for p in page..last {
                    model[p] = value;
                }
            }
            if op % 5000 == 4999 {
                // Barrido completo periódico: get y get_end contra el modelo.
                for (i, &expected) in model.iter().enumerate() {
                    let addr = i as u64 * 0x1000 + 0x800;
                    assert_eq!(m.get(addr), expected, "op {op} addr {addr:#x}");
                    let (found, value, end) = m.get_end(addr);
                    if expected == 0 {
                        assert!(!found, "op {op} addr {addr:#x} no debería estar contenido");
                    } else {
                        assert!(found);
                        assert_eq!(value, expected);
                        assert!(end > addr);
                    }
                }
                // Invariantes internos: sin solapes y sin adyacentes
                // contiguos con igual valor (los separados por un hueco
                // con el mismo valor son legítimos y no se fusionan).
                let mut prev_end = 0u64;
                let mut prev_value: Option<u32> = None;
                for (&s, entry) in m.ranges.iter() {
                    let e = entry.end;
                    let v = entry.value;
                    assert!(s >= prev_end && e > s, "solape en {s:#x}-{e:#x}");
                    assert!(
                        !(prev_end == s && prev_value == Some(v)),
                        "contiguos iguales sin fusionar en {s:#x}"
                    );
                    prev_end = e;
                    prev_value = Some(v);
                }
            }
        }
    }

    #[test]
    fn blockstree_like_lookup_por_indice() {
        // Simula blockstree: rangos de bloques -> índice en p_blocks.
        let mut m: RangeMap<u32> = RangeMap::new();
        m.set(0x100000, 0x180000, 0);
        m.set(0x200000, 0x280000, 1);
        m.set(0x300000, 0x340000, 2);
        assert_eq!(m.get_end(0x100000), (true, 0, 0x180000));
        assert_eq!(m.get_end(0x17ffff), (true, 0, 0x180000));
        assert_eq!(m.get_end(0x180000), (false, 0, 0x200000));
        assert_eq!(m.get_end(0x340000), (false, 0, u64::MAX));
        assert_eq!(m.leftmost(), 0x100000);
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
