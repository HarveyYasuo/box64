// SPDX-License-Identifier: MIT
//! Fase 3.3 — asignador privado basado en `mmap` directo (preparatorio).
//!
//! Problema que resuelve: el `malloc`/`free` que ve la std de Rust dentro
//! del proceso Box64 es el *interceptado* por Box64, y sus caminos pueden
//! reentrar en estructuras Rust ya migradas (`free` → `guestalloc` →
//! `isGuestHeap` → `mapallmem`). Con el `Vec` plano actual eso es seguro,
//! pero cualquier futura estructura con nodos (p. ej. un `BTreeMap`)
//! volvería a arriesgar un deadlock por reentrada.
//!
//! Este asignador evita el `malloc` interceptado por completo:
//! - bloques pequeños (≤ 4096 B, alineación ≤ 16): arenas reservadas con
//!   `mmap(MAP_PRIVATE | MAP_ANONYMOUS)`, talladas en clases de tamaño
//!   potencia de dos con free-lists intrusivas;
//! - bloques grandes: un `mmap` dedicado por asignación (+ `munmap` al
//!   liberar), redondeado a 16 KiB para valer en hosts de 4K y de 16K.
//!
//! Todavía **no** está registrado como `#[global_allocator]` (eso se hará
//! cuando una estructura con nodos lo necesite); queda listo y testeado.
//! Para activarlo en el futuro basta, en `lib.rs`:
//! `#[global_allocator] static GLOBAL: MmapAllocator = MmapAllocator::new();`

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicBool, Ordering};

extern "C" {
    fn mmap(
        addr: *mut std::ffi::c_void,
        length: usize,
        prot: std::ffi::c_int,
        flags: std::ffi::c_int,
        fd: std::ffi::c_int,
        offset: i64,
    ) -> *mut std::ffi::c_void;
    fn munmap(addr: *mut std::ffi::c_void, length: usize) -> std::ffi::c_int;
}

const PROT_READ: std::ffi::c_int = 0x1;
const PROT_WRITE: std::ffi::c_int = 0x2;
const MAP_PRIVATE: std::ffi::c_int = 0x02;
const MAP_ANONYMOUS: std::ffi::c_int = 0x20;

/// Tamaño de cada arena reservada con un `mmap`.
const CHUNK_SIZE: usize = 1 << 20;
/// Clase pequeña máxima servida desde arenas (el resto va a `mmap` dedicado).
const MAX_SMALL: usize = 4096;
/// Redondeo de la ruta grande (compatible con páginas de 4K y de 16K).
const LARGE_ROUND: usize = 16 * 1024;
/// Nº de clases: 16, 32, 64, ..., 4096.
const NCLASSES: usize = 9;

fn class_index(size: usize) -> usize {
    // size >= 16 garantizado por el llamante (mínimo de bloque).
    size.next_power_of_two().trailing_zeros() as usize - 4
}

fn class_size(idx: usize) -> usize {
    16usize << idx
}

/// Estado mutable del asignador, protegido por un spinlock hoja (el
/// asignador nunca llama a nada que pueda asignar: solo `mmap`/`munmap`).
struct State {
    chunk_ptr: usize,
    chunk_used: usize,
    free_heads: [usize; NCLASSES],
}

pub struct MmapAllocator {
    locked: AtomicBool,
    state: std::cell::UnsafeCell<State>,
}

// SAFETY: todo acceso a `state` está serializado por el spinlock.
unsafe impl Sync for MmapAllocator {}

impl MmapAllocator {
    pub const fn new() -> Self {
        MmapAllocator {
            locked: AtomicBool::new(false),
            state: std::cell::UnsafeCell::new(State {
                chunk_ptr: 0,
                chunk_used: CHUNK_SIZE,
                free_heads: [0; NCLASSES],
            }),
        }
    }

    fn lock(&self) -> SpinGuard<'_> {
        while self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
        SpinGuard { alloc: self }
    }

    fn state(&self) -> &mut State {
        // SAFETY: quien llama sostiene el spinlock.
        unsafe { &mut *self.state.get() }
    }

    fn carve(&self, class: usize) -> usize {
        let size = class_size(class);
        let st = self.state();
        if st.free_heads[class] != 0 {
            let ptr = st.free_heads[class];
            // SAFETY: el bloque libre guarda el siguiente puntero en sus
            // primeros 8 bytes (clase >= 16).
            st.free_heads[class] = unsafe { *(ptr as *const usize) };
            return ptr;
        }
        if st.chunk_used + size > CHUNK_SIZE {
            self.reserve_chunk(st);
        }
        let ptr = st.chunk_ptr + st.chunk_used;
        st.chunk_used += size;
        ptr
    }

    fn reserve_chunk(&self, st: &mut State) {
        // SAFETY: mmap directo, sin pasar por el malloc interceptado.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                CHUNK_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr as isize == -1 {
            // Sin arena: marcamos chunk agotado; carve devolverá 0 (fallo).
            st.chunk_ptr = 0;
            st.chunk_used = CHUNK_SIZE;
        } else {
            st.chunk_ptr = ptr as usize;
            st.chunk_used = 0;
        }
    }
}

struct SpinGuard<'a> {
    alloc: &'a MmapAllocator,
}

impl Drop for SpinGuard<'_> {
    fn drop(&mut self) {
        self.alloc.locked.store(false, Ordering::Release);
    }
}

impl Default for MmapAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `alloc` devuelve memoria alineada y exclusiva o nulo;
// `dealloc` solo se llama con punteros de `alloc` y el mismo `Layout`.
unsafe impl GlobalAlloc for MmapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            // Puntero dangling alineado, sin acceso de memoria (convención habitual).
            return layout.align() as *mut u8;
        }
        if layout.size() <= MAX_SMALL && layout.align() <= 16 {
            let class = class_index(layout.size().max(16));
            let _guard = self.lock();
            let ptr = self.carve(class);
            return ptr as *mut u8;
        }
        // Ruta grande: un mmap dedicado por asignación.
        let rounded = layout
            .size()
            .max(layout.align())
            .next_multiple_of(LARGE_ROUND);
        // SAFETY: mmap directo, sin malloc interceptado.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                rounded,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr as isize == -1 {
            std::ptr::null_mut()
        } else {
            ptr as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        if layout.size() <= MAX_SMALL && layout.align() <= 16 {
            let class = class_index(layout.size().max(16));
            let _guard = self.lock();
            let st = self.state();
            // SAFETY: bloque de clase >= 16, primeros 8 bytes para la lista.
            unsafe {
                *(ptr as *mut usize) = st.free_heads[class];
            }
            st.free_heads[class] = ptr as usize;
            return;
        }
        let rounded = layout
            .size()
            .max(layout.align())
            .next_multiple_of(LARGE_ROUND);
        // SAFETY: `ptr` vino de un mmap dedicado de este mismo tamaño.
        unsafe {
            munmap(ptr as *mut std::ffi::c_void, rounded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::GlobalAlloc;

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn asigna_pequeno_y_grande() {
        let a = MmapAllocator::new();
        unsafe {
            let p = a.alloc(layout(24, 8));
            assert!(!p.is_null());
            assert_eq!(p as usize % 8, 0);
            std::ptr::write_bytes(p, 0xAB, 24);
            a.dealloc(p, layout(24, 8));

            let big = a.alloc(layout(8192, 16));
            assert!(!big.is_null());
            std::ptr::write_bytes(big, 0xCD, 8192);
            assert_eq!(*big.add(8191), 0xCD);
            a.dealloc(big, layout(8192, 16));

            let huge = a.alloc(layout(1 << 20, 4096));
            assert!(!huge.is_null());
            assert_eq!(huge as usize % 4096, 0);
            *huge.add((1 << 20) - 1) = 7;
            a.dealloc(huge, layout(1 << 20, 4096));
        }
    }

    #[test]
    fn reutiliza_bloque_liberado_de_la_misma_clase() {
        let a = MmapAllocator::new();
        unsafe {
            let p1 = a.alloc(layout(48, 16));
            a.dealloc(p1, layout(48, 16));
            let p2 = a.alloc(layout(48, 16));
            assert_eq!(p1, p2, "la free-list debería reutilizar el bloque");
            a.dealloc(p2, layout(48, 16));
            // Otra clase no debe recibir el mismo bloque.
            let p3 = a.alloc(layout(4096, 16));
            assert_ne!(p3, p1);
            a.dealloc(p3, layout(4096, 16));
        }
    }

    #[test]
    fn muchas_asignaciones_y_liberaciones() {
        let a = MmapAllocator::new();
        unsafe {
            let mut ptrs = Vec::new();
            for i in 0..10000usize {
                let size = 16 + (i * 37) % 4000;
                let lay = layout(size, 16);
                let p = a.alloc(lay);
                assert!(!p.is_null(), "fallo en la asignación {i}");
                std::ptr::write_bytes(p, (i & 0xff) as u8, size);
                ptrs.push((p, lay));
            }
            for (p, lay) in ptrs {
                a.dealloc(p, lay);
            }
        }
    }

    #[test]
    fn uso_concurrente_desde_varios_hilos() {
        use std::sync::Arc;
        let a = Arc::new(MmapAllocator::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let a = Arc::clone(&a);
            handles.push(std::thread::spawn(move || unsafe {
                for i in 0..2000usize {
                    let lay = layout(16 + (i * 13) % 512, 16);
                    let p = a.alloc(lay);
                    assert!(!p.is_null());
                    std::ptr::write_bytes(p, 0x5A, lay.size());
                    a.dealloc(p, lay);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn tamano_cero_no_revienta() {
        let a = MmapAllocator::new();
        unsafe {
            let p = a.alloc(layout(0, 1));
            assert!(!p.is_null());
            a.dealloc(p, layout(0, 1));
        }
    }
}
