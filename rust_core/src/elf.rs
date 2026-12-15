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

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u32 = 1;
pub const ELFOSABI_NONE: u8 = 0;
pub const ELFOSABI_SYSV: u8 = 0;
pub const ELFOSABI_LINUX: u8 = 3;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const PT_LOAD: u32 = 1;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PN_XNUM: u16 = 0xffff;
pub const SHN_UNDEF: u16 = 0;
pub const SHN_XINDEX: u16 = 0xffff;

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
