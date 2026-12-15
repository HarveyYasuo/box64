// SPDX-License-Identifier: MIT
//! Fase 4.1 — parser ELF64 zero-copy y cálculo de huella de carga.
//!
//! Trabaja sobre slices `&[u8]` (el buffer ya mapeado/ya leído por C):
//! nunca copia tablas enteras ni hace `strdup` de nombres — las cadenas se
//! devuelven como slices dentro del buffer del llamante. Todos los campos
//! multibyte se leen con `from_ne_bytes` sobre offsets comprobados, sin
//! asumir alineación del buffer (un fichero corrupto no debe poder
//! provocar UB ni panic: todo índice se valida antes de leer).
//!
//! Integración actual en C (quirúrgica):
//! - `ParseElfHeader64` valida la cabecera también aquí antes de seguir.
//! - `CalcLoadAddr` (rama 64 bits) calcula vaddr/memsz/align/stack/TLS
//!   desde el arreglo de `Elf64_Phdr` ya cargado por C.
//! La sustitución completa de los `calloc`+`fread` de tablas por acceso
//! zero-copy sobre el fichero exige cambiar la propiedad de los buffers en
//! `elfheader_t` (Fase 4.2, junto a la relocalización).

use core::ffi::{c_int, c_void};

// ---------------------------------------------------------------------------
// Constantes ELF64 (UAPI genérica de Linux)
// ---------------------------------------------------------------------------

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u32 = 1;
const ELFOSABI_NONE: u8 = 0;
const ELFOSABI_SYSV: u8 = 0;
const ELFOSABI_LINUX: u8 = 3;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PN_XNUM: u16 = 0xffff;
#[allow(dead_code)]
const SHN_UNDEF: u16 = 0;
const SHN_XINDEX: u16 = 0xffff;

/// Códigos de error del parser (0 = ok, negativos = causa).
pub const ELF_OK: c_int = 0;
pub const ELF_ERR_NULL: c_int = -1;
pub const ELF_ERR_TOO_SMALL: c_int = -2;
pub const ELF_ERR_MAGIC: c_int = -3;
pub const ELF_ERR_CLASS: c_int = -4;
pub const ELF_ERR_DATA: c_int = -5;
pub const ELF_ERR_VERSION: c_int = -6;
pub const ELF_ERR_OSABI: c_int = -7;
pub const ELF_ERR_TYPE: c_int = -8;
pub const ELF_ERR_MACHINE: c_int = -9;
pub const ELF_ERR_ENTRY: c_int = -10;
pub const ELF_ERR_PHENTSIZE: c_int = -11;
pub const ELF_ERR_SHENTSIZE: c_int = -12;
pub const ELF_ERR_BOUNDS: c_int = -13;
pub const ELF_ERR_NO_LOAD: c_int = -14;

pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
pub const SHDR_SIZE: usize = 64;
pub const SYM_SIZE: usize = 24;

// ---------------------------------------------------------------------------
// Vistas (valores ya leídos, sin referencias al buffer)
// ---------------------------------------------------------------------------

/// Campos de `Elf64_Ehdr` que consume Box64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Ehdr {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// Campos de `Elf64_Phdr` que consume Box64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// Campos de `Elf64_Shdr` que consume Box64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
}

/// Entrada de `Elf64_Sym` en vistas (valor e índice de nombre útiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_value: u64,
    pub st_size: u64,
}

/// Huella de carga estilo `CalcLoadAddr` (rama 64 bits).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Box64LoadFootprint {
    pub vaddr: u64,
    pub memsz: u64,
    pub align: u64,
    pub stacksz: u64,
    pub stackalign: u64,
    pub tlsaddr: u64,
    pub tlssize: u64,
    pub tlsfilesize: u64,
    pub tlsalign: u64,
}

// ---------------------------------------------------------------------------
// Lecturas seguras por offsets (nunca fuera de límites, nunca desalineadas)
// ---------------------------------------------------------------------------

fn dish<'a>(bytes: &'a [u8], off: usize, len: usize) -> Result<&'a [u8], c_int> {
    bytes
        .get(off..off.checked_add(len).ok_or(ELF_ERR_BOUNDS)?)
        .ok_or(ELF_ERR_BOUNDS)
}

fn rd_u16(bytes: &[u8], off: usize) -> Result<u16, c_int> {
    Ok(u16::from_ne_bytes(dish(bytes, off, 2)?.try_into().unwrap()))
}
fn rd_u32(bytes: &[u8], off: usize) -> Result<u32, c_int> {
    Ok(u32::from_ne_bytes(dish(bytes, off, 4)?.try_into().unwrap()))
}
fn rd_u64(bytes: &[u8], off: usize) -> Result<u64, c_int> {
    Ok(u64::from_ne_bytes(dish(bytes, off, 8)?.try_into().unwrap()))
}

/// `offset + index * entsize` con comprobación de desbordamiento y límites.
fn entry_off(base: u64, index: u64, entsize: usize, file_len: usize) -> Result<usize, c_int> {
    let off = base
        .checked_add(index.checked_mul(entsize as u64).ok_or(ELF_ERR_BOUNDS)?)
        .ok_or(ELF_ERR_BOUNDS)?;
    if off > file_len as u64 {
        return Err(ELF_ERR_BOUNDS);
    }
    Ok(off as usize)
}

// ---------------------------------------------------------------------------
// Parser sobre un buffer de fichero completo
// ---------------------------------------------------------------------------

pub struct Elf64File<'a> {
    bytes: &'a [u8],
}

impl<'a> Elf64File<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Elf64File { bytes }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Lee y valida la cabecera (equivalente a los checks de
    /// `ParseElfHeader64` en C, incluidos OSABI y entry≠0 si `exec`).
    pub fn header(&self, exec: bool) -> Result<Elf64Ehdr, c_int> {
        let b = self.bytes;
        if b.len() < EHDR_SIZE {
            return Err(ELF_ERR_TOO_SMALL);
        }
        if b[0..4] != ELF_MAGIC {
            return Err(ELF_ERR_MAGIC);
        }
        if b[4] != ELFCLASS64 {
            return Err(ELF_ERR_CLASS);
        }
        if b[5] != ELFDATA2LSB {
            return Err(ELF_ERR_DATA);
        }
        let e_version = rd_u32(b, 0x14)?;
        if e_version != EV_CURRENT {
            return Err(ELF_ERR_VERSION);
        }
        let osabi = b[7];
        if osabi != ELFOSABI_LINUX && osabi != ELFOSABI_NONE && osabi != ELFOSABI_SYSV {
            return Err(ELF_ERR_OSABI);
        }
        let e_type = rd_u16(b, 0x10)?;
        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(ELF_ERR_TYPE);
        }
        let e_machine = rd_u16(b, 0x12)?;
        if e_machine != EM_X86_64 {
            return Err(ELF_ERR_MACHINE);
        }
        let e_entry = rd_u64(b, 0x18)?;
        if e_entry == 0 && exec {
            return Err(ELF_ERR_ENTRY);
        }
        let e_phentsize = rd_u16(b, 0x36)?;
        if e_phentsize as usize != PHDR_SIZE {
            return Err(ELF_ERR_PHENTSIZE);
        }
        let e_shentsize = rd_u16(b, 0x3a)?;
        if e_shentsize as usize != SHDR_SIZE && e_shentsize != 0 {
            return Err(ELF_ERR_SHENTSIZE);
        }
        Ok(Elf64Ehdr {
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff: rd_u64(b, 0x20)?,
            e_shoff: rd_u64(b, 0x28)?,
            e_flags: rd_u32(b, 0x30)?,
            e_phentsize,
            e_phnum: rd_u16(b, 0x38)?,
            e_shentsize,
            e_shnum: rd_u16(b, 0x3c)?,
            e_shstrndx: rd_u16(b, 0x3e)?,
        })
    }

    /// Nº real de program headers (resuelve PN_XNUM vía sh_info de la
    /// sección 0, acotado por el tamaño del buffer).
    pub fn phnum(&self, h: &Elf64Ehdr) -> Result<u64, c_int> {
        if h.e_phnum != PN_XNUM {
            return Ok(h.e_phnum as u64);
        }
        let sh0 = self.shdr_at(h, 0)?;
        Ok(sh0.sh_info as u64)
    }

    pub fn phdr_at(&self, h: &Elf64Ehdr, index: u64) -> Result<Elf64Phdr, c_int> {
        let off = entry_off(h.e_phoff, index, PHDR_SIZE, self.bytes.len())?;
        let b = self.bytes;
        Ok(Elf64Phdr {
            p_type: rd_u32(b, off)?,
            p_flags: rd_u32(b, off + 4)?,
            p_offset: rd_u64(b, off + 8)?,
            p_vaddr: rd_u64(b, off + 0x10)?,
            p_paddr: rd_u64(b, off + 0x18)?,
            p_filesz: rd_u64(b, off + 0x20)?,
            p_memsz: rd_u64(b, off + 0x28)?,
            p_align: rd_u64(b, off + 0x30)?,
        })
    }

    pub fn shdr_at(&self, h: &Elf64Ehdr, index: u64) -> Result<Elf64Shdr, c_int> {
        let off = entry_off(h.e_shoff, index, SHDR_SIZE, self.bytes.len())?;
        let b = self.bytes;
        Ok(Elf64Shdr {
            sh_name: rd_u32(b, off)?,
            sh_type: rd_u32(b, off + 4)?,
            sh_addr: rd_u64(b, off + 0x10)?,
            sh_offset: rd_u64(b, off + 0x18)?,
            sh_size: rd_u64(b, off + 0x20)?,
            sh_link: rd_u32(b, off + 0x28)?,
            sh_info: rd_u32(b, off + 0x2c)?,
        })
    }

    /// Índice real de `.shstrtab` (resuelve SHN_XINDEX vía sh_link de la 0).
    pub fn shstrndx(&self, h: &Elf64Ehdr) -> Result<u64, c_int> {
        if h.e_shstrndx != SHN_XINDEX {
            return Ok(h.e_shstrndx as u64);
        }
        Ok(self.shdr_at(h, 0)?.sh_link as u64)
    }

    /// Bytes de `.shstrtab` validados contra el tamaño del fichero,
    /// o `None` si no hay secciones.
    pub fn shstrtab(&self, h: &Elf64Ehdr) -> Result<Option<&'a [u8]>, c_int> {
        if h.e_shentsize == 0 || h.e_shoff == 0 {
            return Ok(None);
        }
        let idx = self.shstrndx(h)?;
        let sh = self.shdr_at(h, idx)?;
        let start = usize::try_from(sh.sh_offset).map_err(|_| ELF_ERR_BOUNDS)?;
        let size = usize::try_from(sh.sh_size).map_err(|_| ELF_ERR_BOUNDS)?;
        Ok(Some(dish(self.bytes, start, size)?))
    }

    /// Nombre de sección como slice de `.shstrtab` (sin copiar):
    /// hasta el primer `\0` o el fin de la tabla, lo que llegue antes.
    pub fn section_name(&self, h: &Elf64Ehdr, sh_name: u32) -> Result<Option<&'a [u8]>, c_int> {
        let Some(tab) = self.shstrtab(h)? else {
            return Ok(None);
        };
        Ok(Some(string_at(tab, sh_name as usize)))
    }

    /// Nombre del símbolo `index` de una tabla SHT_SYMTAB/DYNSYM en
    /// `(symtab_offset, strtab)` sin copiar nada.
    pub fn symbol_name(
        &self,
        symtab_offset: u64,
        index: u64,
        strtab: &'a [u8],
    ) -> Result<Option<&'a [u8]>, c_int> {
        let off = entry_off(symtab_offset, index, SYM_SIZE, self.bytes.len())?;
        let st_name = rd_u32(self.bytes, off)?;
        Ok(Some(string_at(strtab, st_name as usize)))
    }
}

/// Slice de `tab` desde `offset` hasta el primer NUL (o el fin de `tab`).
/// Si `offset` está fuera de la tabla devuelve la tabla vacía.
pub fn string_at(tab: &[u8], offset: usize) -> &[u8] {
    match tab.get(offset..) {
        None => &[],
        Some(rest) => {
            let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
            &rest[..end]
        }
    }
}

/// Huella de carga (equivalente a la rama 64 bits de `CalcLoadAddr`).
/// `get(i)` devuelve el program header `i` ya leído por el llamante.
pub fn footprint(
    count: u64,
    get: &dyn Fn(u64) -> Result<Elf64Phdr, c_int>,
    page_size: u64,
) -> Result<Box64LoadFootprint, c_int> {
    let mut fp = Box64LoadFootprint {
        vaddr: u64::MAX,
        align: page_size,
        stacksz: 1024 * 1024,
        stackalign: 16,
        ..Default::default()
    };
    for i in 0..count {
        let ph = get(i)?;
        if ph.p_type == PT_LOAD && ph.p_vaddr < fp.vaddr {
            fp.vaddr = ph.p_vaddr;
        }
    }
    if fp.vaddr == u64::MAX {
        return Err(ELF_ERR_NO_LOAD);
    }
    for i in 0..count {
        let ph = get(i)?;
        match ph.p_type {
            PT_LOAD => {
                let phend = ph
                    .p_vaddr
                    .saturating_sub(fp.vaddr)
                    .saturating_add(ph.p_memsz);
                if phend > fp.memsz {
                    fp.memsz = phend;
                }
                if ph.p_align > fp.align {
                    fp.align = ph.p_align;
                }
            }
            PT_GNU_STACK => {
                if ph.p_memsz > fp.stacksz {
                    fp.stacksz = ph.p_memsz;
                }
                if ph.p_align > fp.stackalign {
                    fp.stackalign = ph.p_align;
                }
            }
            PT_TLS => {
                fp.tlsaddr = ph.p_vaddr;
                fp.tlssize = ph.p_memsz;
                fp.tlsfilesize = ph.p_filesz;
                fp.tlsalign = ph.p_align;
                if fp.tlsalign > 1 {
                    // Equivalente al bucle de C para alineaciones potencia
                    // de dos, sin riesgo de bucle largo con valores corruptos.
                    let a = fp.tlsalign;
                    fp.tlssize = fp.tlssize.saturating_add(a - 1) & !(a - 1);
                }
            }
            _ => {}
        }
    }
    Ok(fp)
}

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

fn slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], c_int> {
    if ptr.is_null() {
        return Err(ELF_ERR_NULL);
    }
    // SAFETY: el contrato C garantiza `len` bytes legibles en `ptr`.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Valida una cabecera ELF64 en `ptr[..len]`. 0 = ok, negativo = causa.
///
/// # Safety (C side)
/// `ptr` debe apuntar a `len` bytes legibles (o ser nulo).
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_validate_header(
    ptr: *const u8,
    len: usize,
    exec: c_int,
) -> c_int {
    let bytes = match slice(ptr, len) {
        Ok(b) => b,
        Err(e) => return e,
    };
    match Elf64File::new(bytes).header(exec != 0) {
        Ok(_) => ELF_OK,
        Err(e) => e,
    }
}

/// Huella de carga desde un arreglo de `Elf64_Phdr` ya cargado por C
/// (lectura desalineada por entrada; `count` phdrs de 56 B).
///
/// # Safety (C side)
/// `phdrs` debe apuntar a `count` entradas válidas; `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_calc_footprint_from_phdrs(
    phdrs: *const c_void,
    count: u64,
    page_size: u64,
    out: *mut Box64LoadFootprint,
) -> c_int {
    if phdrs.is_null() || out.is_null() {
        return ELF_ERR_NULL;
    }
    let total = match count.checked_mul(PHDR_SIZE as u64) {
        Some(t) => t,
        None => return ELF_ERR_BOUNDS,
    };
    let bytes = match slice(phdrs.cast::<u8>(), total as usize) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let get = |i: u64| -> Result<Elf64Phdr, c_int> {
        let off = (i as usize).checked_mul(PHDR_SIZE).ok_or(ELF_ERR_BOUNDS)?;
        Ok(Elf64Phdr {
            p_type: rd_u32(bytes, off)?,
            p_flags: rd_u32(bytes, off + 4)?,
            p_offset: rd_u64(bytes, off + 8)?,
            p_vaddr: rd_u64(bytes, off + 0x10)?,
            p_paddr: rd_u64(bytes, off + 0x18)?,
            p_filesz: rd_u64(bytes, off + 0x20)?,
            p_memsz: rd_u64(bytes, off + 0x28)?,
            p_align: rd_u64(bytes, off + 0x30)?,
        })
    };
    match footprint(count, &get, page_size) {
        Ok(fp) => {
            // SAFETY: `out` válido por contrato.
            unsafe { *out = fp };
            ELF_OK
        }
        Err(e) => e,
    }
}

/// Huella de carga parseando los program headers de un buffer de fichero
/// completo (zero-copy, con validación de límites en cada acceso).
///
/// # Safety (C side)
/// `data` debe apuntar a `len` bytes legibles (o ser nulo); `out` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_calc_footprint(
    data: *const u8,
    len: usize,
    page_size: u64,
    out: *mut Box64LoadFootprint,
) -> c_int {
    if out.is_null() {
        return ELF_ERR_NULL;
    }
    let bytes = match slice(data, len) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let file = Elf64File::new(bytes);
    let header = match file.header(false) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let count = match file.phnum(&header) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let get = |i: u64| file.phdr_at(&header, i);
    match footprint(count, &get, page_size) {
        Ok(fp) => {
            // SAFETY: `out` válido por contrato.
            unsafe { *out = fp };
            ELF_OK
        }
        Err(e) => e,
    }
}

/// Nombre de sección zero-copy: devuelve puntero/longitud dentro del
/// buffer del fichero (sin malloc). 0 = ok.
///
/// # Safety (C side)
/// `data` válido con `len` bytes; `out_ptr`/`out_len` válidos o nulos.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_section_name(
    data: *const u8,
    len: usize,
    sh_name: u32,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> c_int {
    let bytes = match slice(data, len) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let file = Elf64File::new(bytes);
    let header = match file.header(false) {
        Ok(h) => h,
        Err(e) => return e,
    };
    match file.section_name(&header, sh_name) {
        Ok(Some(name)) => {
            // SAFETY: salidas válidas o nulas por contrato.
            unsafe {
                if !out_ptr.is_null() {
                    *out_ptr = name.as_ptr();
                }
                if !out_len.is_null() {
                    *out_len = name.len();
                }
            }
            ELF_OK
        }
        Ok(None) => ELF_ERR_BOUNDS,
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// Fase 4.2: mapeo del fichero completo (solo lectura) y relocalizaciones
// ---------------------------------------------------------------------------

#[allow(dead_code)]
const DT_SYMTAB: i64 = 6;

/// Syscalls directos para abrir/medir/cerrar sin pasar por los símbolos
/// de libc (interceptados por Box64 dentro de su propio proceso).
fn raw_openat(path: *const core::ffi::c_char) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut ret: i64;
        // SAFETY: 257 = openat(AT_FDCWD=-100, path, O_RDONLY=0, 0).
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 257i64 => ret,
                in("rdi") -100i64,
                in("rsi") path,
                in("rdx") 0i64,
                in("r10") 0i64,
                out("rcx") _,
                out("r11") _,
            );
        }
        ret
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut ret: i64;
        // SAFETY: 56 = openat en aarch64.
        unsafe {
            core::arch::asm!(
                "svc 0",
                inlateout("x0") -100i64 => ret,
                in("x1") path,
                in("x2") 0i64,
                in("x3") 0i64,
                in("x8") 56i64,
            );
        }
        ret
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        extern "C" {
            fn open(path: *const core::ffi::c_char, flags: std::ffi::c_int) -> std::ffi::c_int;
        }
        // SAFETY: fallback solo desarrollo fuera de x86_64/aarch64.
        unsafe { open(path, 0) as i64 }
    }
}

fn raw_lseek(fd: i64, offset: i64, whence: i64) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut ret: i64;
        // SAFETY: 8 = lseek.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 8i64 => ret,
                in("rdi") fd,
                in("rsi") offset,
                in("rdx") whence,
                out("rcx") _,
                out("r11") _,
            );
        }
        ret
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut ret: i64;
        // SAFETY: 62 = lseek en aarch64.
        unsafe {
            core::arch::asm!(
                "svc 0",
                inlateout("x0") fd => ret,
                in("x1") offset,
                in("x2") whence,
                in("x8") 62i64,
            );
        }
        ret
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        extern "C" {
            fn lseek(fd: std::ffi::c_int, offset: i64, whence: std::ffi::c_int) -> i64;
        }
        // SAFETY: fallback solo desarrollo.
        unsafe { lseek(fd as std::ffi::c_int, offset, whence as std::ffi::c_int) }
    }
}

fn raw_close(fd: i64) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut ret: i64;
        // SAFETY: 3 = close.
        core::arch::asm!(
            "syscall",
            inlateout("rax") 3i64 => ret,
            in("rdi") fd,
            out("rcx") _,
            out("r11") _,
        );
        let _ = ret;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut ret: i64;
        // SAFETY: 57 = close en aarch64.
        core::arch::asm!(
            "svc 0",
            inlateout("x0") fd => ret,
            in("x8") 57i64,
        );
        let _ = ret;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        extern "C" {
            fn close(fd: std::ffi::c_int) -> std::ffi::c_int;
        }
        // SAFETY: fallback solo desarrollo.
        unsafe {
            close(fd as std::ffi::c_int);
        }
    }
}

/// Handle opaco de un ELF mapeado en solo lectura (`MAP_PRIVATE`).
/// Las páginas se cargan bajo demanda y el kernel puede descartarlas
/// limpiamente bajo presión de memoria: a diferencia de las copias
/// `calloc` de C, no ocupan RSS anónimo permanente.
pub struct Box64ElfFile {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: el mapeo en solo lectura puede compartirse entre hilos para
// lecturas; las escrituras no existen (PROT_READ).
unsafe impl Sync for Box64ElfFile {}
unsafe impl Send for Box64ElfFile {}

impl Box64ElfFile {
    /// Abre `path` (C string) y lo mapea entero. `None` si cualquier
    /// paso falla (open/lseek/mmap) o el fichero está vacío.
    fn open_path(path: *const core::ffi::c_char) -> Option<Self> {
        if path.is_null() {
            return None;
        }
        let fd = raw_openat(path);
        if fd < 0 {
            return None;
        }
        let size = raw_lseek(fd, 0, 2 /* SEEK_END */);
        if size <= 0 {
            raw_close(fd);
            return None;
        }
        let ptr = crate::alloc::syscall_mmap(
            size as usize,
            0x1, // PROT_READ
            0x02, // MAP_PRIVATE
            fd,
        );
        if ptr as isize == -1 {
            raw_close(fd);
            return None;
        }
        raw_close(fd); // el mapeo mantiene viva la referencia al fichero
        Some(Box64ElfFile {
            ptr: ptr as *mut u8,
            len: size as usize,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: mapeo válido de `len` bytes mientras vive el handle.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn file(&self) -> Elf64File<'_> {
        Elf64File::new(self.bytes())
    }

    /// Puntero a `len` bytes en `offset` del mapeo, o nulo si fuera de rango.
    pub fn slice_at(&self, offset: u64, len: u64) -> *const u8 {
        let off = match usize::try_from(offset) {
            Ok(o) => o,
            Err(_) => return std::ptr::null(),
        };
        let l = match usize::try_from(len) {
            Ok(l) => l,
            Err(_) => return std::ptr::null(),
        };
        match self.bytes().get(off..off.checked_add(l).unwrap_or(usize::MAX)) {
            Some(s) => s.as_ptr(),
            None => std::ptr::null(),
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for Box64ElfFile {
    fn drop(&mut self) {
        crate::alloc::syscall_munmap(self.ptr as *mut c_void, self.len);
    }
}

impl Elf64File<'_> {
    /// Sección por nombre: `(ptr, len)` dentro del buffer, sin copiar.
    pub fn find_section(&self, wanted: &[u8]) -> Result<Option<(*const u8, usize)>, c_int> {
        let h = self.header(false)?;
        let Some(tab) = self.shstrtab(&h)? else {
            return Ok(None);
        };
        let count = self.shnum(&h)?;
        for i in 0..count {
            let sh = self.shdr_at(&h, i)?;
            if sh.sh_type == 0 {
                continue;
            }
            if string_at(tab, sh.sh_name as usize) == wanted {
                let start = usize::try_from(sh.sh_offset).map_err(|_| ELF_ERR_BOUNDS)?;
                let size = usize::try_from(sh.sh_size).map_err(|_| ELF_ERR_BOUNDS)?;
                let slice = dish(self.bytes, start, size)?;
                return Ok(Some((slice.as_ptr(), slice.len())));
            }
        }
        Ok(None)
    }

    /// Nº real de secciones (resuelve el caso 0 vía sh_size de la 0).
    pub fn shnum(&self, h: &Elf64Ehdr) -> Result<u64, c_int> {
        if h.e_shnum != 0 {
            return Ok(h.e_shnum as u64);
        }
        if h.e_shoff == 0 {
            return Ok(0);
        }
        Ok(self.shdr_at(h, 0)?.sh_size)
    }

    /// Datos de un segmento por tipo (primer `p_type` que coincida).
    pub fn segment_slice(&self, p_type: u32) -> Result<Option<(*const u8, usize)>, c_int> {
        let h = self.header(false)?;
        let count = self.phnum(&h)?;
        for i in 0..count {
            let ph = self.phdr_at(&h, i)?;
            if ph.p_type == p_type {
                let off = usize::try_from(ph.p_offset).map_err(|_| ELF_ERR_BOUNDS)?;
                let size = usize::try_from(ph.p_filesz).map_err(|_| ELF_ERR_BOUNDS)?;
                let slice = dish(self.bytes, off, size)?;
                return Ok(Some((slice.as_ptr(), slice.len())));
            }
        }
        Ok(None)
    }

    /// Traduce una dirección virtual a puntero del mapeo, validando que
    /// `[vaddr, vaddr+len)` quede dentro del `p_filesz` de su PT_LOAD.
    pub fn vaddr_slice(&self, vaddr: u64, len: u64) -> Result<Option<*const u8>, c_int> {
        let h = self.header(false)?;
        let count = self.phnum(&h)?;
        for i in 0..count {
            let ph = self.phdr_at(&h, i)?;
            if ph.p_type != PT_LOAD {
                continue;
            }
            let Some(delta) = vaddr.checked_sub(ph.p_vaddr) else {
                continue;
            };
            if delta < ph.p_filesz && len <= ph.p_filesz - delta {
                let fileoff = ph
                    .p_offset
                    .checked_add(delta)
                    .ok_or(ELF_ERR_BOUNDS)?;
                let off = usize::try_from(fileoff).map_err(|_| ELF_ERR_BOUNDS)?;
                let l = usize::try_from(len).map_err(|_| ELF_ERR_BOUNDS)?;
                return Ok(Some(dish(self.bytes, off, l)?.as_ptr()));
            }
        }
        Ok(None)
    }

    /// Valor de una etiqueta `DT_*` de la sección PT_DYNAMIC mapeada.
    pub fn dynamic_value(&self, tag: i64) -> Result<Option<u64>, c_int> {
        let Some((ptr, len)) = self.segment_slice(2 /* PT_DYNAMIC */)? else {
            return Ok(None);
        };
        // SAFETY: `ptr/len` vienen validados de `segment_slice`.
        let seg = unsafe { core::slice::from_raw_parts(ptr, len) };
        let mut off = 0usize;
        while off + 16 <= seg.len() {
            let d_tag = i64::from_ne_bytes(seg[off..off + 8].try_into().unwrap());
            let d_val = u64::from_ne_bytes(seg[off + 8..off + 16].try_into().unwrap());
            if d_tag == 0 {
                break;
            }
            if d_tag == tag {
                return Ok(Some(d_val));
            }
            off += 16;
        }
        Ok(None)
    }

    /// Valida una tabla de relocalizaciones: cada `ELF64_R_SYM(r_info)`
    /// debe ser 0 o < `sym_count`. Devuelve el índice de la entrada mala
    /// en el error. No aplica nada: solo valida (la aplicación sigue en C).
    pub fn validate_reloc_table(
        &self,
        rela_vaddr: u64,
        rela_size: u64,
        rela_ent: u64,
        sym_count: u64,
        is_rela: bool,
    ) -> Result<(), (c_int, u64)> {
        let expect_ent: u64 = if is_rela { 24 } else { 16 };
        if rela_ent != expect_ent {
            return Err((ELF_ERR_BOUNDS, 0));
        }
        let count = rela_size / expect_ent;
        let Some(table_ptr) = self
            .vaddr_slice(rela_vaddr, rela_size)
            .map_err(|e| (e, 0))?
        else {
            return Err((ELF_ERR_BOUNDS, 0));
        };
        // SAFETY: `table_ptr` validado contra el PT_LOAD; longitud = rela_size.
        let table = unsafe {
            core::slice::from_raw_parts(table_ptr, rela_size as usize)
        };
        for i in 0..count {
            let off = (i * expect_ent) as usize;
            let r_info = u64::from_ne_bytes(table[off + 8..off + 16].try_into().unwrap());
            let sym = r_info >> 32;
            if sym != 0 && sym >= sym_count {
                return Err((ELF_ERR_BOUNDS, i));
            }
        }
        Ok(())
    }
}

/// Abre y mapea un ELF en solo lectura. Handle opaco para `elfheader_t`
/// (vive hasta `box64_rust_elf_close`).
///
/// # Safety (C side)
/// `path` debe ser una C string válida o nula.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_open_path(path: *const core::ffi::c_char) -> *mut Box64ElfFile {
    match Box64ElfFile::open_path(path) {
        Some(f) => Box::into_raw(Box::new(f)),
        None => std::ptr::null_mut(),
    }
}

/// Libera el mapeo (munmap). Nulo = no-op.
///
/// # Safety (C side)
/// `handle` debe ser de `box64_rust_elf_open_path` sin cerrar aún.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_close(handle: *mut Box64ElfFile) {
    if !handle.is_null() {
        // SAFETY: único `Box` vivo por handle, según contrato.
        unsafe { drop(Box::from_raw(handle)) };
    }
}

/// Puntero a `len` bytes en `offset` del mapeo (nulo si fuera de rango).
///
/// # Safety (C side)
/// `handle` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_slice_at(
    handle: *mut Box64ElfFile,
    offset: u64,
    len: u64,
) -> *const u8 {
    if handle.is_null() {
        return std::ptr::null();
    }
    // SAFETY: handle válido según contrato.
    unsafe { &*handle }.slice_at(offset, len)
}

/// `e_shoff` del ELF mapeado (0 si no se puede leer).
///
/// # Safety (C side)
/// `handle` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_e_shoff(handle: *mut Box64ElfFile) -> u64 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.header(false) {
        Ok(h) => h.e_shoff,
        Err(_) => 0,
    }
}

/// Sección por nombre: 1 si existe (`*out_ptr`/`*out_len` dentro del
/// mapeo), 0 si no, negativo si el fichero no es un ELF64 válido.
///
/// # Safety (C side)
/// `handle` válido o nulo; `name` C string válida; salidas válidas o nulas.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_find_section(
    handle: *mut Box64ElfFile,
    name: *const core::ffi::c_char,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> c_int {
    if handle.is_null() || name.is_null() {
        return ELF_ERR_NULL;
    }
    // SAFETY: `name` es una C string válida por contrato.
    let wanted = unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes();
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.find_section(wanted) {
        Ok(Some((ptr, len))) => {
            // SAFETY: salidas válidas o nulas por contrato.
            unsafe {
                if !out_ptr.is_null() {
                    *out_ptr = ptr;
                }
                if !out_len.is_null() {
                    *out_len = len;
                }
            }
            1
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

/// Datos de un segmento `p_type`: 1 si existe, 0 si no, negativo si error.
///
/// # Safety (C side)
/// `handle` válido o nulo; salidas válidas o nulas.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_segment_slice(
    handle: *mut Box64ElfFile,
    p_type: u32,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> c_int {
    if handle.is_null() {
        return ELF_ERR_NULL;
    }
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.segment_slice(p_type) {
        Ok(Some((ptr, len))) => {
            // SAFETY: salidas válidas o nulas por contrato.
            unsafe {
                if !out_ptr.is_null() {
                    *out_ptr = ptr;
                }
                if !out_len.is_null() {
                    *out_len = len;
                }
            }
            1
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

/// Traduce `vaddr[..len]` a puntero del mapeo (validado contra PT_LOAD).
/// Devuelve nulo si no cabe en ningún segmento.
///
/// # Safety (C side)
/// `handle` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_vaddr_slice(
    handle: *mut Box64ElfFile,
    vaddr: u64,
    len: u64,
) -> *const u8 {
    if handle.is_null() {
        return std::ptr::null();
    }
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.vaddr_slice(vaddr, len) {
        Ok(Some(ptr)) => ptr,
        _ => std::ptr::null(),
    }
}

/// Valor de una etiqueta dinámica (`DT_SYMTAB`=6, …) del segmento
/// PT_DYNAMIC mapeado: 1 si presente (`*out_value`), 0 si no.
///
/// # Safety (C side)
/// `handle` válido o nulo; `out_value` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_dynamic_value(
    handle: *mut Box64ElfFile,
    tag: i64,
    out_value: *mut u64,
) -> c_int {
    if handle.is_null() {
        return ELF_ERR_NULL;
    }
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.dynamic_value(tag) {
        Ok(Some(v)) => {
            // SAFETY: salida válida o nula por contrato.
            unsafe {
                if !out_value.is_null() {
                    *out_value = v;
                }
            }
            1
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

/// ¿Es `bytes` un ELF64 AArch64 cuyas `DT_NEEDED` enlazan contra glibc
/// (`libc.so.6` o el propio `ld-linux-aarch64.so.1`)? Parseo manual
/// mínimo (sin reutilizar `header()`, que exige x86_64): cualquier
/// desviación ⇒ `false` (no es una librería glibc-linked que debamos
/// bloquear; `dlopen` decidirá).
fn elf_is_glibc_linked(bytes: &[u8]) -> bool {
    const EM_AARCH64: u16 = 183;
    const DT_NEEDED: i64 = 1;
    const DT_STRTAB: i64 = 5;
    fn u16_at(b: &[u8], off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
    }
    fn u32_at(b: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
    }
    fn u64_at(b: &[u8], off: usize) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
    }
    if bytes.len() < 64 || bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return false;
    }
    if u16_at(bytes, 0x12) != Some(EM_AARCH64) {
        return false;
    }
    let Some(phoff) = u64_at(bytes, 0x20) else { return false };
    if u16_at(bytes, 0x36) != Some(56) {
        return false; // e_phentsize != sizeof(Elf64_Phdr)
    }
    let phnum = u16_at(bytes, 0x38).unwrap_or(0) as usize;
    if phnum == 0 || phnum == 0xffff {
        return false;
    }
    // Localiza PT_DYNAMIC.
    let (mut dyn_off, mut dyn_size) = (0usize, 0usize);
    for i in 0..phnum {
        let base = match phoff.checked_add((i as u64) * 56).and_then(|o| usize::try_from(o).ok()) {
            Some(b) => b,
            None => return false,
        };
        if u32_at(bytes, base) == Some(2 /* PT_DYNAMIC */) {
            dyn_off = match u64_at(bytes, base + 8).and_then(|o| usize::try_from(o).ok()) {
                Some(o) => o,
                None => return false,
            };
            dyn_size = match u64_at(bytes, base + 32).and_then(|o| usize::try_from(o).ok()) {
                Some(s) => s,
                None => return false,
            };
            break;
        }
    }
    if dyn_size == 0 || dyn_off.checked_add(dyn_size).map_or(true, |end| end > bytes.len()) {
        return false;
    }
    // Primera pasada: DT_STRTAB (vaddr) + offsets DT_NEEDED (acotados).
    let mut strtab_vaddr: Option<u64> = None;
    let mut needed_offs = [0u64; 64];
    let mut n_needed = 0usize;
    let mut off = dyn_off;
    let dyn_end = dyn_off + dyn_size;
    while off + 16 <= dyn_end {
        let tag = i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let val = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap());
        if tag == 0 {
            break;
        }
        if tag == DT_STRTAB {
            strtab_vaddr = Some(val);
        } else if tag == DT_NEEDED && n_needed < needed_offs.len() {
            needed_offs[n_needed] = val;
            n_needed += 1;
        }
        off += 16;
    }
    let Some(strtab_vaddr) = strtab_vaddr else { return false };
    // Resuelve la vaddr de la strtab contra los PT_LOAD.
    let mut strtab: &[u8] = &[];
    for i in 0..phnum {
        let base = match phoff.checked_add((i as u64) * 56).and_then(|o| usize::try_from(o).ok()) {
            Some(b) => b,
            None => break,
        };
        if u32_at(bytes, base) != Some(PT_LOAD) {
            continue;
        }
        let (p_off, p_vaddr, p_filesz) = (
            u64_at(bytes, base + 8).unwrap_or(0),
            u64_at(bytes, base + 16).unwrap_or(0),
            u64_at(bytes, base + 32).unwrap_or(0),
        );
        if let Some(delta) = strtab_vaddr.checked_sub(p_vaddr) {
            if delta < p_filesz {
                let start = (p_off + delta) as usize;
                let end = ((p_off + p_filesz) as usize).min(bytes.len());
                if start <= end {
                    strtab = &bytes[start..end];
                }
                break;
            }
        }
    }
    if strtab.is_empty() {
        return false;
    }
    for &noff in &needed_offs[..n_needed] {
        let Ok(noff) = usize::try_from(noff) else { continue };
        let Some(rest) = strtab.get(noff..) else { continue };
        let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        let name = &rest[..end];
        if name == b"libc.so.6" || name == b"ld-linux-aarch64.so.1" {
            return true;
        }
    }
    false
}

/// FFI (Fase 9.2): 1 si el `.so` en `path` es un ELF64 AArch64 enlazado
/// contra glibc (`DT_NEEDED` con `libc.so.6`/`ld-linux-aarch64.so.1`),
/// 0 en cualquier otro caso (Bionic, ausente, no-ELF, no-AArch64). Lo
/// usa el cargador de wrapped libs en Android para no `dlopen()` `.so`
/// glibc dentro del proceso Bionic (crash inmediato por ABI).
///
/// # Safety (C side)
/// `path` debe ser una C string válida o nula.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_is_glibc_linked(path: *const core::ffi::c_char) -> c_int {
    match Box64ElfFile::open_path(path) {
        Some(f) => {
            if elf_is_glibc_linked(f.bytes()) {
                1
            } else {
                0
            }
        }
        None => 0,
    }
}

/// Valida los índices de símbolo de una tabla RELA/REL del mapeo antes
/// de que C la aplique. 0 = ok; `ELF_ERR_BOUNDS` con `*out_bad` =
/// índice de la primera entrada mala.
///
/// # Safety (C side)
/// `handle` válido o nulo; `out_bad_index` válido o nulo.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_elf_validate_relocs(
    handle: *mut Box64ElfFile,
    vaddr: u64,
    size: u64,
    ent: u64,
    sym_count: u64,
    is_rela: c_int,
    out_bad_index: *mut u64,
) -> c_int {
    if handle.is_null() {
        return ELF_ERR_NULL;
    }
    // SAFETY: handle válido según contrato.
    let f = unsafe { &*handle }.file();
    match f.validate_reloc_table(vaddr, size, ent, sym_count, is_rela != 0) {
        Ok(()) => ELF_OK,
        Err((code, bad)) => {
            // SAFETY: salida válida o nula por contrato.
            unsafe {
                if !out_bad_index.is_null() {
                    *out_bad_index = bad;
                }
            }
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_ne_bytes());
    }
    fn w32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
    }
    fn w64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_ne_bytes());
    }

    /// Mini ELF64: cabecera (64) + 4 phdrs (224) + 3 shdrs (192) + shstrtab.
    /// Layout: ehdr@0, phdrs@64, shdrs@288, shstrtab@480 ("\0.text\0.shstrtab\0").
    fn mini_elf() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[6] = 1; // EI_VERSION
        b[7] = ELFOSABI_LINUX;
        w16(&mut b, 0x10, ET_DYN);
        w16(&mut b, 0x12, EM_X86_64);
        w32(&mut b, 0x14, EV_CURRENT);
        w64(&mut b, 0x18, 0x1000); // e_entry
        w64(&mut b, 0x20, 64); // e_phoff
        w64(&mut b, 0x28, 288); // e_shoff
        w16(&mut b, 0x34, 64); // e_ehsize
        w16(&mut b, 0x36, PHDR_SIZE as u16);
        w16(&mut b, 0x38, 4); // e_phnum
        w16(&mut b, 0x3a, SHDR_SIZE as u16);
        w16(&mut b, 0x3c, 3); // e_shnum
        w16(&mut b, 0x3e, 2); // e_shstrndx
        // phdr helper: (índice, type, flags, offset, vaddr, filesz, memsz, align)
        let ph = |b: &mut Vec<u8>, i: usize, ty: u32, flags: u32, off: u64, va: u64, fs: u64, ms: u64, al: u64| {
            let o = 64 + i * PHDR_SIZE;
            w32(b, o, ty);
            w32(b, o + 4, flags);
            w64(b, o + 8, off);
            w64(b, o + 0x10, va);
            w64(b, o + 0x18, va);
            w64(b, o + 0x20, fs);
            w64(b, o + 0x28, ms);
            w64(b, o + 0x30, al);
        };
        ph(&mut b, 0, PT_LOAD, 5, 0, 0x0, 0x100, 0x100, 0x1000);
        ph(&mut b, 1, PT_LOAD, 6, 0x1000, 0x2000, 0x80, 0x3000, 0x1000);
        ph(&mut b, 2, PT_GNU_STACK, 6, 0, 0, 0, 0x200000, 16);
        ph(&mut b, 3, PT_TLS, 4, 0x1080, 0x2080, 0x40, 0x41, 0x10);
        // shdrs: 0=null, 1=.text (name@1), 2=.shstrtab (name@7, SHT_STRTAB=3)
        let sh = |b: &mut Vec<u8>, i: usize, name: u32, ty: u32, addr: u64, off: u64, size: u64| {
            let o = 288 + i * SHDR_SIZE;
            w32(b, o, name);
            w32(b, o + 4, ty);
            w64(b, o + 0x10, addr);
            w64(b, o + 0x18, off);
            w64(b, o + 0x20, size);
        };
        sh(&mut b, 1, 1, 1, 0x1000, 0x100, 0x20);
        sh(&mut b, 2, 7, 3, 0, 480, 17);
        b[480..497].copy_from_slice(b"\0.text\0.shstrtab\0");
        b
    }

    /// ELF64 AArch64 sintético con PT_DYNAMIC: `needed` son los
    /// DT_NEEDED de la strtab. vaddr == offset (un solo PT_LOAD @0).
    fn mini_elf_aarch64(needed: &[&str]) -> Vec<u8> {
        let mut strtab: Vec<u8> = vec![0];
        let mut offs: Vec<u64> = Vec::new();
        for n in needed {
            offs.push(strtab.len() as u64);
            strtab.extend_from_slice(n.as_bytes());
            strtab.push(0);
        }
        let ph_off = 64usize;
        let dyn_off = ph_off + 2 * PHDR_SIZE;
        let dyn_len = (offs.len() + 2) * 16;
        let str_off = dyn_off + dyn_len;
        let total = str_off + strtab.len();
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[6] = 1;
        b[7] = ELFOSABI_LINUX;
        w16(&mut b, 0x10, ET_DYN);
        w16(&mut b, 0x12, 183); // EM_AARCH64
        w32(&mut b, 0x14, EV_CURRENT);
        w64(&mut b, 0x20, ph_off as u64);
        w16(&mut b, 0x34, 64);
        w16(&mut b, 0x36, PHDR_SIZE as u16);
        w16(&mut b, 0x38, 2); // e_phnum
        // PT_LOAD: todo el fichero, vaddr 0.
        let o = ph_off;
        w32(&mut b, o, PT_LOAD);
        w32(&mut b, o + 4, 5);
        w64(&mut b, o + 8, 0);
        w64(&mut b, o + 0x10, 0);
        w64(&mut b, o + 0x20, total as u64);
        w64(&mut b, o + 0x28, total as u64);
        // PT_DYNAMIC.
        let o = ph_off + PHDR_SIZE;
        w32(&mut b, o, 2);
        w64(&mut b, o + 8, dyn_off as u64);
        w64(&mut b, o + 0x10, dyn_off as u64);
        w64(&mut b, o + 0x20, dyn_len as u64);
        w64(&mut b, o + 0x28, dyn_len as u64);
        // Entradas dinámicas: DT_NEEDED..., DT_STRTAB, DT_NULL.
        let mut d = dyn_off;
        for noff in &offs {
            w64(&mut b, d, 1); // DT_NEEDED
            w64(&mut b, d + 8, *noff);
            d += 16;
        }
        w64(&mut b, d, 5); // DT_STRTAB
        w64(&mut b, d + 8, str_off as u64);
        d += 16;
        w64(&mut b, d, 0); // DT_NULL
        b[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
        b
    }

    #[test]
    fn elf_es_glibc_linked() {
        // glibc: libc.so.6 / ld-linux-aarch64.so.1 => 1
        assert!(elf_is_glibc_linked(&mini_elf_aarch64(&["libc.so.6", "libm.so.6"])));
        assert!(elf_is_glibc_linked(&mini_elf_aarch64(&["ld-linux-aarch64.so.1"])));
        assert!(elf_is_glibc_linked(&mini_elf_aarch64(&["libX11.so.6", "libc.so.6"])));
        // Bionic / sistema Android: libc.so sin .6 => 0
        assert!(!elf_is_glibc_linked(&mini_elf_aarch64(&["libc.so", "libm.so", "libdl.so"])));
        assert!(!elf_is_glibc_linked(&mini_elf_aarch64(&["libvulkan.so", "libEGL.so"])));
        assert!(!elf_is_glibc_linked(&mini_elf_aarch64(&[])));
        // Basura / truncado / máquina equivocada => 0
        assert!(!elf_is_glibc_linked(b"not an elf at all, nope nope nope nope nope nope"));
        let mut x86 = mini_elf_aarch64(&["libc.so.6"]);
        w16(&mut x86, 0x12, EM_X86_64);
        assert!(!elf_is_glibc_linked(&x86));
        let mut trunc = mini_elf_aarch64(&["libc.so.6"]);
        trunc.truncate(120);
        assert!(!elf_is_glibc_linked(&trunc));
    }

    #[test]
    fn mini_elf_valido_y_huella() {
        let b = mini_elf();
        let f = Elf64File::new(&b);
        let h = f.header(true).unwrap();
        assert_eq!(h.e_machine, EM_X86_64);
        assert_eq!(f.phnum(&h).unwrap(), 4);
        let mut out = Box64LoadFootprint::default();
        let rc = unsafe {
            box64_rust_elf_calc_footprint(b.as_ptr(), b.len(), 4096, &mut out)
        };
        assert_eq!(rc, ELF_OK);
        assert_eq!(out.vaddr, 0);
        assert_eq!(out.memsz, 0x5000); // seg2: 0x2000-0 + 0x3000
        assert_eq!(out.align, 0x1000);
        assert_eq!(out.stacksz, 0x200000);
        assert_eq!(out.tlsaddr, 0x2080);
        assert_eq!(out.tlssize, 0x50); // 0x41 alineado a 16
        assert_eq!(out.tlsfilesize, 0x40);
        // Nombre de sección zero-copy
        let name = f.section_name(&h, 1).unwrap().unwrap();
        assert_eq!(name, b".text");
        let name2 = f.section_name(&h, 7).unwrap().unwrap();
        assert_eq!(name2, b".shstrtab");
    }

    #[test]
    fn validacion_rechaza_cada_campo() {
        let check = |mut b: Vec<u8>, code: c_int, exec: bool| {
            let f = Elf64File::new(&b);
            assert_eq!(f.header(exec).unwrap_err(), code);
            let _ = &mut b;
        };
        let mut b = mini_elf();
        b[1] = b'X';
        check(b, ELF_ERR_MAGIC, true);
        let mut b = mini_elf();
        b[4] = 1;
        check(b, ELF_ERR_CLASS, true);
        let mut b = mini_elf();
        b[5] = 2;
        check(b, ELF_ERR_DATA, true);
        let mut b = mini_elf();
        w32(&mut b, 0x14, 99);
        check(b, ELF_ERR_VERSION, true);
        let mut b = mini_elf();
        b[7] = 0xff;
        check(b, ELF_ERR_OSABI, true);
        let mut b = mini_elf();
        w16(&mut b, 0x10, 1); // ET_REL
        check(b, ELF_ERR_TYPE, true);
        let mut b = mini_elf();
        w16(&mut b, 0x12, 183); // EM_AARCH64
        check(b, ELF_ERR_MACHINE, true);
        let mut b = mini_elf();
        w64(&mut b, 0x18, 0);
        // Sin exec, entry=0 es aceptable (bibliotecas); con exec se rechaza.
        assert!(Elf64File::new(&b).header(false).is_ok());
        check(b, ELF_ERR_ENTRY, true);
        let mut b = mini_elf();
        w16(&mut b, 0x36, 32);
        check(b, ELF_ERR_PHENTSIZE, true);
        let mut b = mini_elf();
        w16(&mut b, 0x3a, 32);
        check(b, ELF_ERR_SHENTSIZE, true);
        // Buffer demasiado corto
        assert_eq!(Elf64File::new(&mini_elf()[..32]).header(true).unwrap_err(), ELF_ERR_TOO_SMALL);
    }

    #[test]
    fn limites_y_desbordamientos_sin_panic() {
        // e_phoff fuera del buffer
        let mut b = mini_elf();
        w64(&mut b, 0x20, 10_000);
        let f = Elf64File::new(&b);
        let h = f.header(true).unwrap();
        assert!(f.phdr_at(&h, 0).is_err());
        // e_phoff desbordante
        let mut b = mini_elf();
        w64(&mut b, 0x20, u64::MAX - 8);
        let f = Elf64File::new(&b);
        let h = f.header(true).unwrap();
        assert!(f.phdr_at(&h, 0).is_err());
        assert!(f.phdr_at(&h, u64::MAX / 56).is_err());
        // e_phnum enorme con tabla truncada -> huella falla, no lee fuera
        let mut b = mini_elf();
        w16(&mut b, 0x38, 0xfff0);
        let mut out = Box64LoadFootprint::default();
        let rc = unsafe { box64_rust_elf_calc_footprint(b.as_ptr(), b.len(), 4096, &mut out) };
        assert_eq!(rc, ELF_ERR_BOUNDS);
        // shstrtab truncada / sin terminador: nombre hasta el fin de tabla
        let mut b = mini_elf();
        w64(&mut b, 288 + 2 * SHDR_SIZE + 0x20, 5); // sh_size de .shstrtab = 5 ("\0.tex")
        let f = Elf64File::new(&b);
        let h = f.header(true).unwrap();
        assert_eq!(f.section_name(&h, 1).unwrap().unwrap(), b".tex");
        // sh_name fuera de la tabla -> vacío, sin panic
        assert_eq!(f.section_name(&h, 9999).unwrap().unwrap(), b"");
        // Sin PT_LOAD -> NO_LOAD
        let mut b = mini_elf();
        w32(&mut b, 64, 2); // phdr0 PT_DYNAMIC
        w32(&mut b, 64 + PHDR_SIZE, 2);
        let mut out = Box64LoadFootprint::default();
        let rc = unsafe { box64_rust_elf_calc_footprint(b.as_ptr(), b.len(), 4096, &mut out) };
        assert_eq!(rc, ELF_ERR_NO_LOAD);
    }

    #[test]
    fn simbolo_por_nombre_sin_copiar() {
        // Añade symtab (1 entrada) + strtab "\0foo\0" al final del buffer.
        let mut b = mini_elf();
        b.resize(600, 0);
        // symtab en 512: st_name=1 ("foo"), st_value=0x1000
        w32(&mut b, 512, 1);
        w64(&mut b, 512 + 8, 0x1000);
        w64(&mut b, 512 + 16, 0x42);
        b[536..541].copy_from_slice(b"\0foo\0");
        let f = Elf64File::new(&b);
        let strtab = &b[536..541];
        assert_eq!(f.symbol_name(512, 0, strtab).unwrap().unwrap(), b"foo");
        // Índice fuera de la symtab -> error acotado
        assert!(f.symbol_name(512, 100, strtab).is_err());
    }

    #[test]
    fn corrupcion_determinista_nunca_panica() {
        let base = mini_elf();
        let n = base.len();
        for i in 0..512usize {
            let mut b = base.clone();
            b[i % n] ^= 0xff;
            let mut out = Box64LoadFootprint::default();
            let _ = unsafe { box64_rust_elf_validate_header(b.as_ptr(), b.len(), 1) };
            let _ = unsafe { box64_rust_elf_calc_footprint(b.as_ptr(), b.len(), 4096, &mut out) };
            let mut p: *const u8 = std::ptr::null();
            let mut l: usize = 0;
            let _ = unsafe { box64_rust_elf_section_name(b.as_ptr(), b.len(), (i % 20) as u32, &mut p, &mut l) };
        }
        // Truncados a todas las longitudes
        for len in 0..base.len() {
            let mut out = Box64LoadFootprint::default();
            let _ = unsafe { box64_rust_elf_calc_footprint(base.as_ptr(), len, 4096, &mut out) };
        }
    }

    #[test]
    fn estructuras_repr_c_tamanos() {
        assert_eq!(std::mem::size_of::<Box64LoadFootprint>(), 72);
    }

    #[test]
    fn mapeo_open_inspect_close() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("box64_elftest_{}.elf", std::process::id()));
        std::fs::write(&path, mini_elf()).unwrap();
        let cpath = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let handle = unsafe { box64_rust_elf_open_path(cpath.as_ptr()) };
        assert!(!handle.is_null());
        // Magic en offset 0 del mapeo
        let magic = unsafe { box64_rust_elf_slice_at(handle, 0, 4) };
        assert_eq!(unsafe { std::slice::from_raw_parts(magic, 4) }, &ELF_MAGIC);
        // e_shoff leído del mapeo
        assert_eq!(unsafe { box64_rust_elf_e_shoff(handle) }, 288);
        // Sección ".text" zero-copy: mismo puntero que slice_at(0x100)
        let mut p: *const u8 = std::ptr::null();
        let mut l: usize = 0;
        let rc = unsafe { box64_rust_elf_find_section(handle, b".text\0".as_ptr().cast(), &mut p, &mut l) };
        assert_eq!(rc, 1);
        assert_eq!(p, unsafe { box64_rust_elf_slice_at(handle, 0x100, 0x20) });
        assert_eq!(l, 0x20);
        // phdr0: PT_LOAD vaddr 0, filesz 0x100, offset 0 -> [0x80, +0x80) cabe;
        // [0x80, +0x100) excede el filesz aunque el fichero tenga 512 B.
        assert!(!unsafe { box64_rust_elf_vaddr_slice(handle, 0x80, 0x80) }.is_null());
        assert!(unsafe { box64_rust_elf_vaddr_slice(handle, 0x80, 0x100) }.is_null());
        // Cerrar libera el mapeo; cerrar nulo es no-op.
        unsafe { box64_rust_elf_close(handle) };
        unsafe { box64_rust_elf_close(std::ptr::null_mut()) };
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn validacion_relocs_indices() {
        // Buffer con PT_LOAD0 cubriendo todo (vaddr 0 == offset 0) y tabla
        // RELA en 0x400: sym0 ok, sym5 ok (count 6), sym99 malo en idx 2.
        let mut b = mini_elf();
        b.resize(0x800, 0);
        w64(&mut b, 64 + 0x20, 0x800); // p_filesz[0]
        w64(&mut b, 64 + 0x28, 0x800); // p_memsz[0]
        // entrada 0: sym 0 (STN_UNDEF permitido siempre)
        w64(&mut b, 0x400 + 8, (0u64 << 32) | 7);
        // entrada 1: sym 5 < 6 ok
        w64(&mut b, 0x400 + 24 + 8, (5u64 << 32) | 7);
        // entrada 2: sym 99 fuera de rango
        w64(&mut b, 0x400 + 48 + 8, (99u64 << 32) | 7);
        {
            let f = Elf64File::new(&b);
            assert_eq!(
                f.validate_reloc_table(0x400, 72, 24, 6, true),
                Err((ELF_ERR_BOUNDS, 2))
            );
            assert!(f.validate_reloc_table(0x400, 72, 24, 100, true).is_ok());
        }
        // REL (ent=16) con sym malo en la primera entrada
        w64(&mut b, 0x400 + 8, (42u64 << 32) | 1);
        let f = Elf64File::new(&b);
        assert_eq!(
            f.validate_reloc_table(0x400, 16, 16, 6, false),
            Err((ELF_ERR_BOUNDS, 0))
        );
        // Tamaño de entrada incorrecto
        assert!(f.validate_reloc_table(0x400, 48, 99, 6, true).is_err());
        // vaddr fuera de todo PT_LOAD
        assert!(f.validate_reloc_table(0xdead000, 48, 24, 6, true).is_err());
    }

    #[test]
    fn ffi_nulos() {
        assert_eq!(unsafe { box64_rust_elf_validate_header(std::ptr::null(), 0, 1) }, ELF_ERR_NULL);
        let mut out = Box64LoadFootprint::default();
        assert_eq!(
            unsafe { box64_rust_elf_calc_footprint(std::ptr::null(), 0, 4096, &mut out) },
            ELF_ERR_NULL
        );
        assert_eq!(
            unsafe { box64_rust_elf_calc_footprint_from_phdrs(std::ptr::null(), 0, 4096, &mut out) },
            ELF_ERR_NULL
        );
    }
}
