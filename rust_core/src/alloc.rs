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

// Auditoría ARM64/Android (Fase 3.5): PROT_* y MAP_PRIVATE/MAP_ANONYMOUS
// son constantes UAPI genéricas de Linux (asm-generic/mman-common.h),
// idénticas en x86_64 y aarch64. Se tipan como `c_int` (su tipo en libc)
// y se verifican en compilación, en vez de depender de la crate `libc`
// solo para constantes. Los únicos valores que difieren por arquitectura
// son los números de syscall, aislados abajo por `cfg`.
const PROT_READ: std::ffi::c_int = 0x1;
const PROT_WRITE: std::ffi::c_int = 0x2;
const MAP_PRIVATE: std::ffi::c_int = 0x02;
const MAP_ANONYMOUS: std::ffi::c_int = 0x20;
const FD_NONE: i64 = -1;
const _: () = {
    assert!(PROT_READ == 0x1 && PROT_WRITE == 0x2);
    assert!(MAP_PRIVATE == 0x02 && MAP_ANONYMOUS == 0x20);
    assert!(FD_NONE == -1);
};

#[cfg(target_arch = "x86_64")]
const SYS_MMAP: i64 = 9;
#[cfg(target_arch = "x86_64")]
const SYS_MUNMAP: i64 = 11;
#[cfg(target_arch = "aarch64")]
const SYS_MMAP: i64 = 222;
#[cfg(target_arch = "aarch64")]
const SYS_MUNMAP: i64 = 215;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_MMAP: i64 = -1;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_MUNMAP: i64 = -1;

/// `mmap`/`munmap` vía syscall *directa* (inline asm), a propósito NO a
/// través de los símbolos de libc: dentro del proceso Box64, `mmap` es el
/// wrapper de Box64 (`custommmap.c`), que rastrea protecciones con
/// `setProtection` → `Box64ProtMap` → este mismo allocator. Llamarlo con
/// el spinlock cogido era un autodeadlock (visto en gdb en la Fase 3.4).
/// Devuelve -1 (estilo MAP_FAILED) en error.
pub(crate) fn syscall_mmap(length: usize, prot: u64, flags: u64, fd: i64) -> *mut std::ffi::c_void {
    #[cfg(target_arch = "x86_64")]
    {
        let mut ret: i64;
        // SAFETY: syscall 9 = mmap(addr=NULL, len, PROT_READ|PROT_WRITE,
        // MAP_PRIVATE|MAP_ANONYMOUS, fd=-1, offset=0).
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") SYS_MMAP => ret,
                in("rdi") 0usize,
                in("rsi") length,
                in("rdx") prot,
                in("r10") flags,
                in("r8") fd,
                in("r9") 0i64,
                out("rcx") _,
                out("r11") _,
            );
        }
        if (-4095..0).contains(&ret) {
            (-1isize) as *mut std::ffi::c_void
        } else {
            ret as *mut std::ffi::c_void
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut ret: i64;
        // SAFETY: 222 = mmap en aarch64 (args x0..x5, svc 0).
        unsafe {
            core::arch::asm!(
                "svc 0",
                inlateout("x0") 0usize => ret,
                in("x1") length,
                in("x2") prot,
                in("x3") flags,
                in("x4") fd,
                in("x5") 0i64,
                in("x8") SYS_MMAP,
            );
        }
        if (-4095..0).contains(&ret) {
            (-1isize) as *mut std::ffi::c_void
        } else {
            ret as *mut std::ffi::c_void
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        extern "C" {
            fn mmap(
                addr: *mut std::ffi::c_void,
                length: usize,
                prot: std::ffi::c_int,
                flags: std::ffi::c_int,
                fd: std::ffi::c_int,
                offset: i64,
            ) -> *mut std::ffi::c_void;
        }
        // SAFETY: fallback fuera de x86_64/aarch64 (solo desarrollo).
        unsafe {
            mmap(
                std::ptr::null_mut(),
                length,
                prot as std::ffi::c_int,
                flags as std::ffi::c_int,
                fd as std::ffi::c_int,
                0,
            )
        }
    }
}

pub(crate) fn syscall_munmap(addr: *mut std::ffi::c_void, length: usize) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut ret: i64;
        // SAFETY: syscall 11 = munmap.
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => ret,
            in("rdi") addr,
            in("rsi") length,
            out("rcx") _,
            out("r11") _,
        );
        let _ = ret;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut ret: i64;
        // SAFETY: 215 = munmap en aarch64.
        core::arch::asm!(
            "svc 0",
            inlateout("x0") addr as usize => ret,
            in("x1") length,
            in("x8") SYS_MUNMAP,
        );
        let _ = ret;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        extern "C" {
            fn munmap(addr: *mut std::ffi::c_void, length: usize) -> std::ffi::c_int;
        }
        // SAFETY: fallback fuera de x86_64/aarch64 (solo desarrollo).
        unsafe {
            munmap(addr, length);
        }
    }
}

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

    /// Tamaño redondeado del mapping dedicado para `layout` (path grande):
    /// payload + alineación extra + 8 B de header con el puntero base.
    /// Determinista desde `layout` para poder hacer `munmap` al liberar.
    fn large_round(layout: Layout) -> Option<usize> {
        let need = layout
            .size()
            .checked_add(layout.align())?
            .checked_add(8)?;
        need.checked_add(LARGE_ROUND - 1)
            .map(|n| n / LARGE_ROUND * LARGE_ROUND)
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
        let ptr = syscall_mmap(CHUNK_SIZE, (PROT_READ | PROT_WRITE) as u64, (MAP_PRIVATE | MAP_ANONYMOUS) as u64, FD_NONE);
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
        // Ruta grande: un mmap dedicado por asignación, con header de 8 B
        // (puntero base) inmediatamente antes del bloque alineado. Así
        // soportamos cualquier alineación (32/64 B de SIMD o nodos,
        // 4096/65536 de páginas) aunque el kernel solo garantice su página.
        let rounded = match Self::large_round(layout) {
            Some(r) => r,
            None => return std::ptr::null_mut(),
        };
        // SAFETY: mmap directo, sin malloc interceptado.
        let base = syscall_mmap(rounded, (PROT_READ | PROT_WRITE) as u64, (MAP_PRIVATE | MAP_ANONYMOUS) as u64, FD_NONE);
        if base as isize == -1 {
            return std::ptr::null_mut();
        }
        let aligned = (base as usize + 8 + layout.align() - 1) & !(layout.align() - 1);
        // SAFETY: caben `rounded` bytes desde `base`; el header está dentro.
        unsafe {
            *((aligned - 8) as *mut usize) = base as usize;
        }
        aligned as *mut u8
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
        let rounded = match Self::large_round(layout) {
            Some(r) => r,
            None => return,
        };
        // SAFETY: `ptr` vino de `alloc` (path grande): 8 B antes está la base.
        let base = unsafe { *((ptr as usize - 8) as *const usize) };
        // Mapping dedicado de exactamente `rounded` bytes (syscall directa).
        syscall_munmap(base as *mut std::ffi::c_void, rounded);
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
    fn alineaciones_arbitrarias() {
        let a = MmapAllocator::new();
        unsafe {
            // Alineaciones tipo SIMD / nodos (32/64) y de página (4K/64K),
            // tanto en la ruta pequeña como en la grande.
            for (size, align) in [(24usize, 32usize), (100, 64), (4096, 4096), (128, 65536), (8192, 64)] {
                let lay = layout(size, align);
                let p = a.alloc(lay);
                assert!(!p.is_null(), "size {size} align {align}");
                assert_eq!(p as usize % align, 0, "sin alinear: size {size} align {align}");
                std::ptr::write_bytes(p, 0x99, size);
                assert_eq!(*p.add(size - 1), 0x99);
                a.dealloc(p, lay);
            }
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
