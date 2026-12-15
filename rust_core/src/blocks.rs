// SPDX-License-Identifier: MIT
//! Fase 3.5 — storage del arreglo `p_blocks[]` de `custommem.c`.
//!
//! En C, `p_blocks` es un `blocklist_t[]` que crece con `realloc` en
//! incrementos de +8 (+4 en un camino): cada crecimiento copia el arreglo
//! entero. Aquí el buffer lo posee un `Vec` de Rust (crecimiento amortizado
//! exponencial vía `reserve`, asignado con el `MmapAllocator` global —nunca
//! el malloc interceptado—) y C conserva su puntero tipado `blocklist_t*`:
//! solo cambian los 4 sitios de crecimiento y el `free` del fini.
//!
//! El layout de `Box64BlockEntry` debe coincidir byte a byte con
//! `blocklist_t` (sin `BOX64EC`); `custommem.c` lo verifica con un
//! `_Static_assert(sizeof(...))` en tiempo de compilación.

use std::ffi::c_void;
use std::sync::Mutex;

/// Espejo exacto de `blocklist_t` (src/custommem.c, sin BOX64EC):
/// block, maxfree, size, first, lowest, type, is32bits (+ padding final).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Box64BlockEntry {
    pub block: *mut c_void,
    pub maxfree: usize,
    pub size: usize,
    pub first: *mut c_void,
    pub lowest: u32,
    /// En C se llama `type` (palabra reservada en Rust): solo importa el layout.
    pub typ: u8,
    pub is32bits: u8,
    /// Padding explícito hasta 40 bytes (alineación 8 del struct).
    pub _pad: [u8; 2],
}

// SAFETY: solo contiene punteros crudos y enteros; el acceso concurrente
// lo serializa el `Mutex` de abajo y, en C, `mutex_blocks`.
unsafe impl Send for Box64BlockEntry {}

static BLOCKS: Mutex<Vec<Box64BlockEntry>> = Mutex::new(Vec::new());

fn lock() -> std::sync::MutexGuard<'static, Vec<Box64BlockEntry>> {
    match BLOCKS.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Garantiza capacidad para al menos `capacity` entradas y devuelve el
/// puntero base (estable hasta el próximo crecimiento). El crecimiento lo
/// decide C (`c_blocks`); Rust solo reserva con amortización exponencial.
///
/// # Safety (C side)
/// El puntero devuelto es válido hasta la próxima llamada a esta función
/// que crezca el Vec, o hasta `box64_rust_blocks_free`.
#[no_mangle]
pub extern "C" fn box64_rust_blocks_ensure(capacity: usize) -> *mut Box64BlockEntry {
    let mut v = lock();
    if v.capacity() < capacity {
        let needed = capacity - v.len();
        v.reserve(needed);
    }
    v.as_mut_ptr()
}

/// Libera el buffer de bloques (equivalente al `box_free(p_blocks)` de C).
/// Debe llamarse solo en el fini, sin hilos activos sobre el arreglo.
///
/// # Safety (C side)
/// Tras esta llamada, ningún puntero previo de `p_blocks` es válido.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_blocks_free() {
    let mut v = lock();
    *v = Vec::new();
}

/// Capacidad actual (solo para tests/depuración).
#[no_mangle]
pub extern "C" fn box64_rust_blocks_capacity() -> usize {
    lock().capacity()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_crece_y_preserva_contenido() {
        // Único test sobre el estado global: secuencial a propósito.
        unsafe { box64_rust_blocks_free() };
        let p1 = box64_rust_blocks_ensure(8);
        assert!(!p1.is_null());
        assert!(box64_rust_blocks_capacity() >= 8);
        unsafe {
            (*p1).size = 0x1234;
            (*p1).lowest = 7;
            (*p1.add(1)).maxfree = 99;
        }
        // Al crecer más allá de la capacidad, lo escrito se conserva.
        let big = box64_rust_blocks_capacity() * 4 + 16;
        let p2 = box64_rust_blocks_ensure(big);
        assert!(!p2.is_null());
        assert!(box64_rust_blocks_capacity() >= big);
        unsafe {
            assert_eq!((*p2).size, 0x1234);
            assert_eq!((*p2).lowest, 7);
            assert_eq!((*p2.add(1)).maxfree, 99);
        }
        unsafe { box64_rust_blocks_free() };
        assert_eq!(box64_rust_blocks_capacity(), 0);
        // Y se puede volver a usar tras liberar.
        let p3 = box64_rust_blocks_ensure(4);
        assert!(!p3.is_null());
        unsafe { box64_rust_blocks_free() };
    }

    #[test]
    fn tamano_entrada_40_bytes() {
        assert_eq!(std::mem::size_of::<Box64BlockEntry>(), 40);
        assert_eq!(std::mem::align_of::<Box64BlockEntry>(), 8);
    }
}
