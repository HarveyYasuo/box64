// SPDX-License-Identifier: MIT
//! Fase 2.1 — carga de variables de entorno simples de Box64 (`BOX64_*`).
//!
//! C sigue siendo dueño de los *defaults* (la macro `ENVSUPER()` de
//! `src/include/env.h` los rellena en `box64env_t`, y de ahí C copia un
//! snapshot a este struct). Rust solo sobrescribe los campos presentes en
//! el entorno, replicando exactamente la semántica histórica de C:
//!
//! - BOOLEAN: `value[0] != '0'` (por tanto `"false"` y `""` también son
//!   *true*; es un quirk legacy de Box64 que no cambiamos en esta fase).
//! - INTEGER: como `atoi()` + `validateInteger()` (fuera de rango vuelve
//!   al default y no marca el campo como *overridden*; `BOX64_DYNAREC_FORWARD`
//!   solo acepta {0, 128, 256, 512, 1024}).
//! - INTEGER64 (`BOX64_TRACE_START`): como `atoll()`.
//!
//! Cero asignaciones en el heap: `getenv()` devuelve un puntero al bloque
//! `environ` del proceso y todo el parseo se hace sobre slices `&[u8]`.
//! Las variables BOOLEAN/INTEGER/INTEGER64 de `ENVSUPER()` se migran aquí;
//! STRING y ADDRESS permanecen en C por ahora (Fase 2.2+).

use core::ffi::{c_char, c_int};

/// Valores enteros/booleanos de las variables `BOX64_*` simples, espejo de
/// los campos `int`/`int64_t` de `box64env_t`. Los flags `is_*_overridden`
/// reproducen los bitfields de C campo a campo.
#[repr(C)]
#[derive(Debug, Default, PartialEq)]
pub struct Box64EnvConfig {
    pub aes: i32,
    pub allow_missing_libs: i32,
    pub cputype: i32,
    pub dlsym_error: i32,
    pub dump: i32,
    pub dynarec_aligned_atomics: i32,
    pub dynarec_alignment: i32,
    pub dynarec_bigblock: i32,
    pub dynarec_bleeding_edge: i32,
    pub dynarec_df: i32,
    pub dynarec_dirty: i32,
    pub dynarec_nohotpage: i32,
    pub dynarec_div0: i32,
    pub dynarec_dump: i32,
    pub dynarec_disasm: i32,
    pub dynarec_fastnan: i32,
    pub dynarec_fastround: i32,
    pub dynarec_forward: i32,
    pub dynarec_log: i32,
    pub dynarec_missing: i32,
    pub dynarec_nativeflags: i32,
    pub dynarec_pause: i32,
    pub dynarec_perf_map: i32,
    pub dynarec_safeflags: i32,
    pub dynarec_strongmem: i32,
    pub dynarec_tbb: i32,
    pub dynarec_test_nodup: i32,
    pub dynarec_test_nodump: i32,
    pub dynarec_trace: i32,
    pub dynarec_wait: i32,
    pub dynarec_x87double: i32,
    pub dynarec_interp_signal: i32,
    pub nodynarec_delay: i32,
    pub dynarec_noarch: i32,
    pub exit: i32,
    pub fix_64bit_inodes: i32,
    pub force_ld_preload: i32,
    pub ignoreint3: i32,
    pub inprocessgpu: i32,
    pub jitgdb: i32,
    pub jvm: i32,
    pub log: i32,
    pub new_maxcpu: i32,
    pub new_skipcpu: i32,
    pub mmap32: i32,
    pub nobanner: i32,
    pub nogtk: i32,
    pub nopulse: i32,
    pub noenvfiles: i32,
    pub nosandbox: i32,
    pub nosigsegv: i32,
    pub nosigill: i32,
    pub novulkan: i32,
    pub ondemand_steamui: i32,
    pub pclmulqdq: i32,
    pub prefer_emulated: i32,
    pub prefer_wrapped: i32,
    pub rdtsc_1ghz: i32,
    pub rdtsc_inv: i32,
    pub reserve_high: i32,
    pub cycle_log: i32,
    pub sdl2_jguid: i32,
    pub shaext: i32,
    pub showbt: i32,
    pub showsegv: i32,
    pub sse_flushto0: i32,
    pub sse42: i32,
    pub steam_vulkan: i32,
    pub sync_rounding: i32,
    pub trace_regsdiff: i32,
    pub trace_emm: i32,
    pub start_cnt: i64,
    pub trace_xmm: i32,
    pub unity: i32,
    pub unityplayer: i32,
    pub wrap_egl: i32,
    pub x11glx: i32,
    pub x11sync: i32,
    pub x11threads: i32,
    pub x87_no80bits: i32,
    pub nopersona32bits: i32,
    pub novulkanoverlay: i32,
    pub dynacache_compress: i32,
    pub dynacache_limit: i32,
    pub dynacache_min: i32,
    pub avx: i32,
    pub dynarec: i32,
    pub dynacache: i32,
    pub dynarec_callret: i32,

    pub is_aes_overridden: u8,
    pub is_allow_missing_libs_overridden: u8,
    pub is_cputype_overridden: u8,
    pub is_dlsym_error_overridden: u8,
    pub is_dump_overridden: u8,
    pub is_dynarec_aligned_atomics_overridden: u8,
    pub is_dynarec_alignment_overridden: u8,
    pub is_dynarec_bigblock_overridden: u8,
    pub is_dynarec_bleeding_edge_overridden: u8,
    pub is_dynarec_df_overridden: u8,
    pub is_dynarec_dirty_overridden: u8,
    pub is_dynarec_nohotpage_overridden: u8,
    pub is_dynarec_div0_overridden: u8,
    pub is_dynarec_dump_overridden: u8,
    pub is_dynarec_disasm_overridden: u8,
    pub is_dynarec_fastnan_overridden: u8,
    pub is_dynarec_fastround_overridden: u8,
    pub is_dynarec_forward_overridden: u8,
    pub is_dynarec_log_overridden: u8,
    pub is_dynarec_missing_overridden: u8,
    pub is_dynarec_nativeflags_overridden: u8,
    pub is_dynarec_pause_overridden: u8,
    pub is_dynarec_perf_map_overridden: u8,
    pub is_dynarec_safeflags_overridden: u8,
    pub is_dynarec_strongmem_overridden: u8,
    pub is_dynarec_tbb_overridden: u8,
    pub is_dynarec_test_nodup_overridden: u8,
    pub is_dynarec_test_nodump_overridden: u8,
    pub is_dynarec_trace_overridden: u8,
    pub is_dynarec_wait_overridden: u8,
    pub is_dynarec_x87double_overridden: u8,
    pub is_dynarec_interp_signal_overridden: u8,
    pub is_nodynarec_delay_overridden: u8,
    pub is_dynarec_noarch_overridden: u8,
    pub is_exit_overridden: u8,
    pub is_fix_64bit_inodes_overridden: u8,
    pub is_force_ld_preload_overridden: u8,
    pub is_ignoreint3_overridden: u8,
    pub is_inprocessgpu_overridden: u8,
    pub is_jitgdb_overridden: u8,
    pub is_jvm_overridden: u8,
    pub is_log_overridden: u8,
    pub is_new_maxcpu_overridden: u8,
    pub is_new_skipcpu_overridden: u8,
    pub is_mmap32_overridden: u8,
    pub is_nobanner_overridden: u8,
    pub is_nogtk_overridden: u8,
    pub is_nopulse_overridden: u8,
    pub is_noenvfiles_overridden: u8,
    pub is_nosandbox_overridden: u8,
    pub is_nosigsegv_overridden: u8,
    pub is_nosigill_overridden: u8,
    pub is_novulkan_overridden: u8,
    pub is_ondemand_steamui_overridden: u8,
    pub is_pclmulqdq_overridden: u8,
    pub is_prefer_emulated_overridden: u8,
    pub is_prefer_wrapped_overridden: u8,
    pub is_rdtsc_1ghz_overridden: u8,
    pub is_rdtsc_inv_overridden: u8,
    pub is_reserve_high_overridden: u8,
    pub is_cycle_log_overridden: u8,
    pub is_sdl2_jguid_overridden: u8,
    pub is_shaext_overridden: u8,
    pub is_showbt_overridden: u8,
    pub is_showsegv_overridden: u8,
    pub is_sse_flushto0_overridden: u8,
    pub is_sse42_overridden: u8,
    pub is_steam_vulkan_overridden: u8,
    pub is_sync_rounding_overridden: u8,
    pub is_trace_regsdiff_overridden: u8,
    pub is_trace_emm_overridden: u8,
    pub is_start_cnt_overridden: u8,
    pub is_trace_xmm_overridden: u8,
    pub is_unity_overridden: u8,
    pub is_unityplayer_overridden: u8,
    pub is_wrap_egl_overridden: u8,
    pub is_x11glx_overridden: u8,
    pub is_x11sync_overridden: u8,
    pub is_x11threads_overridden: u8,
    pub is_x87_no80bits_overridden: u8,
    pub is_nopersona32bits_overridden: u8,
    pub is_novulkanoverlay_overridden: u8,
    pub is_dynacache_compress_overridden: u8,
    pub is_dynacache_limit_overridden: u8,
    pub is_dynacache_min_overridden: u8,
    pub is_avx_overridden: u8,
    pub is_dynarec_overridden: u8,
    pub is_dynacache_overridden: u8,
    pub is_dynarec_callret_overridden: u8,

    /// 1 si algún campo simple fue sobrescrito desde el entorno
    /// (equivalente a `box64env.is_any_overridden` para esta familia).
    pub any_overridden: u8,
}

/// Tabla única de variables simples migradas, en el orden de `ENVSUPER()`
/// en `src/include/env.h`. Formato:
/// `(campo, flag, clase, variable, min, max)`; `clase` es `"bool"`,
/// `"int"` o `"int_forward"` (validación especial de DYNAREC_FORWARD).
/// `BOX64_TRACE_START` (INTEGER64) va aparte por su tipo `i64`.
macro_rules! box64_env_entries {
    ($m:ident $($args:tt)*) => {
        $m! { $($args)*;
            (aes, is_aes_overridden, "bool", "BOX64_AES", 0, 1),
            (allow_missing_libs, is_allow_missing_libs_overridden, "bool", "BOX64_ALLOWMISSINGLIBS", 0, 1),
            (cputype, is_cputype_overridden, "int", "BOX64_CPUTYPE", 0, 1),
            (dlsym_error, is_dlsym_error_overridden, "bool", "BOX64_DLSYM_ERROR", 0, 1),
            (dump, is_dump_overridden, "bool", "BOX64_DUMP", 0, 1),
            (dynarec_aligned_atomics, is_dynarec_aligned_atomics_overridden, "bool", "BOX64_DYNAREC_ALIGNED_ATOMICS", 0, 1),
            (dynarec_alignment, is_dynarec_alignment_overridden, "bool", "BOX64_DYNAREC_ALIGNMENT", 0, 1),
            (dynarec_bigblock, is_dynarec_bigblock_overridden, "int", "BOX64_DYNAREC_BIGBLOCK", 0, 3),
            (dynarec_bleeding_edge, is_dynarec_bleeding_edge_overridden, "bool", "BOX64_DYNAREC_BLEEDING_EDGE", 0, 1),
            (dynarec_df, is_dynarec_df_overridden, "bool", "BOX64_DYNAREC_DF", 0, 1),
            (dynarec_dirty, is_dynarec_dirty_overridden, "int", "BOX64_DYNAREC_DIRTY", 0, 2),
            (dynarec_nohotpage, is_dynarec_nohotpage_overridden, "bool", "BOX64_DYNAREC_NOHOTPAGE", 0, 1),
            (dynarec_div0, is_dynarec_div0_overridden, "bool", "BOX64_DYNAREC_DIV0", 0, 1),
            (dynarec_dump, is_dynarec_dump_overridden, "int", "BOX64_DYNAREC_DUMP", 0, 3),
            (dynarec_disasm, is_dynarec_disasm_overridden, "bool", "BOX64_DYNAREC_DISASM", 0, 1),
            (dynarec_fastnan, is_dynarec_fastnan_overridden, "bool", "BOX64_DYNAREC_FASTNAN", 0, 1),
            (dynarec_fastround, is_dynarec_fastround_overridden, "int", "BOX64_DYNAREC_FASTROUND", 0, 2),
            (dynarec_forward, is_dynarec_forward_overridden, "int_forward", "BOX64_DYNAREC_FORWARD", 0, 1024),
            (dynarec_log, is_dynarec_log_overridden, "int", "BOX64_DYNAREC_LOG", 0, 3),
            (dynarec_missing, is_dynarec_missing_overridden, "int", "BOX64_DYNAREC_MISSING", 0, 2),
            (dynarec_nativeflags, is_dynarec_nativeflags_overridden, "bool", "BOX64_DYNAREC_NATIVEFLAGS", 0, 1),
            (dynarec_pause, is_dynarec_pause_overridden, "int", "BOX64_DYNAREC_PAUSE", 0, 3),
            (dynarec_perf_map, is_dynarec_perf_map_overridden, "bool", "BOX64_DYNAREC_PERFMAP", 0, 1),
            (dynarec_safeflags, is_dynarec_safeflags_overridden, "int", "BOX64_DYNAREC_SAFEFLAGS", 0, 2),
            (dynarec_strongmem, is_dynarec_strongmem_overridden, "int", "BOX64_DYNAREC_STRONGMEM", 0, 4),
            (dynarec_tbb, is_dynarec_tbb_overridden, "bool", "BOX64_DYNAREC_TBB", 0, 1),
            (dynarec_test_nodup, is_dynarec_test_nodup_overridden, "bool", "BOX64_DYNAREC_TEST_NODUP", 0, 1),
            (dynarec_test_nodump, is_dynarec_test_nodump_overridden, "bool", "BOX64_DYNAREC_TEST_NODUMP", 0, 1),
            (dynarec_trace, is_dynarec_trace_overridden, "bool", "BOX64_DYNAREC_TRACE", 0, 1),
            (dynarec_wait, is_dynarec_wait_overridden, "bool", "BOX64_DYNAREC_WAIT", 0, 1),
            (dynarec_x87double, is_dynarec_x87double_overridden, "int", "BOX64_DYNAREC_X87DOUBLE", 0, 2),
            (dynarec_interp_signal, is_dynarec_interp_signal_overridden, "bool", "BOX64_DYNAREC_INTERP_SIGNAL", 0, 1),
            (nodynarec_delay, is_nodynarec_delay_overridden, "bool", "BOX64_NODYNAREC_DELAY", 0, 1),
            (dynarec_noarch, is_dynarec_noarch_overridden, "int", "BOX64_DYNAREC_NOARCH", 0, 2),
            (exit, is_exit_overridden, "bool", "BOX64_EXIT", 0, 1),
            (fix_64bit_inodes, is_fix_64bit_inodes_overridden, "bool", "BOX64_FIX_64BIT_INODES", 0, 1),
            (force_ld_preload, is_force_ld_preload_overridden, "bool", "BOX64_FORCE_LD_PRELOAD", 0, 1),
            (ignoreint3, is_ignoreint3_overridden, "bool", "BOX64_IGNOREINT3", 0, 1),
            (inprocessgpu, is_inprocessgpu_overridden, "bool", "BOX64_INPROCESSGPU", 0, 1),
            (jitgdb, is_jitgdb_overridden, "int", "BOX64_JITGDB", 0, 3),
            (jvm, is_jvm_overridden, "bool", "BOX64_JVM", 0, 1),
            (log, is_log_overridden, "int", "BOX64_LOG", 0, 3),
            (new_maxcpu, is_new_maxcpu_overridden, "int", "BOX64_MAXCPU", 0, 100),
            (new_skipcpu, is_new_skipcpu_overridden, "int", "BOX64_SKIPCPU", 0, 100),
            (mmap32, is_mmap32_overridden, "bool", "BOX64_MMAP32", 0, 1),
            (nobanner, is_nobanner_overridden, "bool", "BOX64_NOBANNER", 0, 1),
            (nogtk, is_nogtk_overridden, "bool", "BOX64_NOGTK", 0, 1),
            (nopulse, is_nopulse_overridden, "bool", "BOX64_NOPULSE", 0, 1),
            (noenvfiles, is_noenvfiles_overridden, "bool", "BOX64_NORCFILES", 0, 1),
            (nosandbox, is_nosandbox_overridden, "bool", "BOX64_NOSANDBOX", 0, 1),
            (nosigsegv, is_nosigsegv_overridden, "bool", "BOX64_NOSIGSEGV", 0, 1),
            (nosigill, is_nosigill_overridden, "bool", "BOX64_NOSIGILL", 0, 1),
            (novulkan, is_novulkan_overridden, "bool", "BOX64_NOVULKAN", 0, 1),
            (ondemand_steamui, is_ondemand_steamui_overridden, "bool", "BOX64_ONDEMAND_STEAMUI", 0, 1),
            (pclmulqdq, is_pclmulqdq_overridden, "bool", "BOX64_PCLMULQDQ", 0, 1),
            (prefer_emulated, is_prefer_emulated_overridden, "bool", "BOX64_PREFER_EMULATED", 0, 1),
            (prefer_wrapped, is_prefer_wrapped_overridden, "bool", "BOX64_PREFER_WRAPPED", 0, 1),
            (rdtsc_1ghz, is_rdtsc_1ghz_overridden, "bool", "BOX64_RDTSC_1GHZ", 0, 1),
            (rdtsc_inv, is_rdtsc_inv_overridden, "bool", "BOX64_RDTSC_INV", 0, 1),
            (reserve_high, is_reserve_high_overridden, "bool", "BOX64_RESERVE_HIGH", 0, 1),
            (cycle_log, is_cycle_log_overridden, "int", "BOX64_ROLLING_LOG", 0, 2048),
            (sdl2_jguid, is_sdl2_jguid_overridden, "bool", "BOX64_SDL2_JGUID", 0, 1),
            (shaext, is_shaext_overridden, "bool", "BOX64_SHAEXT", 0, 1),
            (showbt, is_showbt_overridden, "bool", "BOX64_SHOWBT", 0, 1),
            (showsegv, is_showsegv_overridden, "bool", "BOX64_SHOWSEGV", 0, 1),
            (sse_flushto0, is_sse_flushto0_overridden, "bool", "BOX64_SSE_FLUSHTO0", 0, 1),
            (sse42, is_sse42_overridden, "bool", "BOX64_SSE42", 0, 1),
            (steam_vulkan, is_steam_vulkan_overridden, "bool", "BOX64_STEAM_VULKAN", 0, 1),
            (sync_rounding, is_sync_rounding_overridden, "bool", "BOX64_SYNC_ROUNDING", 0, 1),
            (trace_regsdiff, is_trace_regsdiff_overridden, "bool", "BOX64_TRACE_COLOR", 0, 1),
            (trace_emm, is_trace_emm_overridden, "bool", "BOX64_TRACE_EMM", 0, 1),
            (trace_xmm, is_trace_xmm_overridden, "bool", "BOX64_TRACE_XMM", 0, 1),
            (unity, is_unity_overridden, "bool", "BOX64_UNITY", 0, 1),
            (unityplayer, is_unityplayer_overridden, "bool", "BOX64_UNITYPLAYER", 0, 1),
            (wrap_egl, is_wrap_egl_overridden, "bool", "BOX64_WRAP_EGL", 0, 1),
            (x11glx, is_x11glx_overridden, "bool", "BOX64_X11GLX", 0, 1),
            (x11sync, is_x11sync_overridden, "bool", "BOX64_X11SYNC", 0, 1),
            (x11threads, is_x11threads_overridden, "bool", "BOX64_X11THREADS", 0, 1),
            (x87_no80bits, is_x87_no80bits_overridden, "bool", "BOX64_X87_NO80BITS", 0, 1),
            (nopersona32bits, is_nopersona32bits_overridden, "bool", "BOX64_NOPERSONA32BITS", 0, 1),
            (novulkanoverlay, is_novulkanoverlay_overridden, "bool", "BOX64_NOVULKANOVERLAY", 0, 1),
            (dynacache_compress, is_dynacache_compress_overridden, "int", "BOX64_DYNACACHE_COMPRESS", 0, 2),
            (dynacache_limit, is_dynacache_limit_overridden, "int", "BOX64_DYNACACHE_LIMIT", 0, 1048576),
            (dynacache_min, is_dynacache_min_overridden, "int", "BOX64_DYNACACHE_MIN", 0, 10240),
            (avx, is_avx_overridden, "int", "BOX64_AVX", 0, 2),
            (dynarec, is_dynarec_overridden, "bool", "BOX64_DYNAREC", 0, 1),
            (dynacache, is_dynacache_overridden, "int", "BOX64_DYNACACHE", 0, 2),
            (dynarec_callret, is_dynarec_callret_overridden, "int", "BOX64_DYNAREC_CALLRET", 0, 3)
        }
    };
}

/// Semántica BOOLEAN de C: `p[0] != '0'` (incluido el caso vacío).
fn parse_bool_env(bytes: &[u8]) -> i32 {
    if bytes.first() == Some(&b'0') {
        0
    } else {
        1
    }
}

/// Como `atoi()`: salta espacios ASCII, signo y dígitos; sin dígitos da 0.
/// Satura en vez de desbordar (donde C tendría comportamiento indefinido).
fn parse_int_c(bytes: &[u8]) -> i32 {
    parse_int64_c(bytes).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Como `atoll()` (ver `parse_int_c`).
fn parse_int64_c(bytes: &[u8]) -> i64 {
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let negative = matches!(bytes.get(i), Some(b'-'));
    if matches!(bytes.get(i), Some(b'+') | Some(b'-')) {
        i += 1;
    }
    let mut value: i64 = 0;
    let mut any_digit = false;
    while let Some(&digit) = bytes.get(i) {
        if !digit.is_ascii_digit() {
            break;
        }
        any_digit = true;
        value = value
            .saturating_mul(10)
            .saturating_add((digit - b'0') as i64);
        i += 1;
    }
    if !any_digit {
        0
    } else if negative {
        -value
    } else {
        value
    }
}

/// Réplica de `validateInteger()` + de la condición de *overridden* de C.
/// Devuelve `(valor_final, overridden)`.
fn validate_int(value: i32, default: i32, min: i32, max: i32, forward: bool) -> (i32, bool) {
    let validated = if value < min || value > max {
        default
    } else if forward && !matches!(value, 0 | 128 | 256 | 512 | 1024) {
        default
    } else {
        value
    };
    let overridden = !(validated == default && value != default);
    (validated, overridden)
}

#[allow(clippy::too_many_arguments)]
fn apply_bool(field: &mut i32, flag: &mut u8, value: Option<&[u8]>) {
    if let Some(bytes) = value {
        *field = parse_bool_env(bytes);
        *flag = 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_int(field: &mut i32, flag: &mut u8, value: Option<&[u8]>, default: i32, min: i32, max: i32, forward: bool) {
    if let Some(bytes) = value {
        let (validated, overridden) = validate_int(parse_int_c(bytes), default, min, max, forward);
        *field = validated;
        *flag = overridden as u8;
    }
}

fn apply_int64(field: &mut i64, flag: &mut u8, value: Option<&[u8]>) {
    if let Some(bytes) = value {
        *field = parse_int64_c(bytes);
        *flag = 1;
    }
}

macro_rules! apply_entries {
    ($cfg:ident, $lookup:ident; $(($field:ident, $flag:ident, $kind:literal, $name:literal, $min:literal, $max:literal)),+) => {
        $(
            match $kind {
                "bool" => apply_bool(&mut $cfg.$field, &mut $cfg.$flag, $lookup($name)),
                "int" => {
                    let default = $cfg.$field;
                    apply_int(&mut $cfg.$field, &mut $cfg.$flag, $lookup($name), default, $min, $max, false)
                }
                "int_forward" => {
                    let default = $cfg.$field;
                    apply_int(&mut $cfg.$field, &mut $cfg.$flag, $lookup($name), default, $min, $max, true)
                }
                _ => {}
            }
        );+
    };
}

macro_rules! reset_flags {
    ($cfg:ident; $(($field:ident, $flag:ident, $kind:literal, $name:literal, $min:literal, $max:literal)),+) => {
        $( $cfg.$flag = 0; )+
    };
}

macro_rules! any_flag {
    ($cfg:ident; $(($field:ident, $flag:ident, $kind:literal, $name:literal, $min:literal, $max:literal)),+) => {
        $( $cfg.$flag != 0 )||+
    };
}

/// Núcleo puro (testeable sin tocar el entorno real): parte de los
/// defaults ya presentes en `cfg` y sobrescribe según `lookup`.
pub fn load_env_config_with(
    cfg: &mut Box64EnvConfig,
    // `'static`: el bloque `environ` vive durante todo el proceso.
    lookup: &dyn Fn(&str) -> Option<&'static [u8]>,
) {
    box64_env_entries!(reset_flags cfg);
    cfg.is_start_cnt_overridden = 0;
    cfg.any_overridden = 0;

    box64_env_entries!(apply_entries cfg, lookup);
    apply_int64(&mut cfg.start_cnt, &mut cfg.is_start_cnt_overridden, lookup("BOX64_TRACE_START"));

    let any = box64_env_entries!(any_flag cfg) || cfg.is_start_cnt_overridden != 0;
    cfg.any_overridden = any as u8;
}

/// Lee una variable del entorno del proceso sin copiarla (slice directo
/// sobre el bloque `environ`). Nombre acotado a un buffer de pila.
fn getenv_bytes(name: &str) -> Option<&'static [u8]> {
    extern "C" {
        fn getenv(name: *const c_char) -> *mut c_char;
    }
    let mut buf = [0u8; 48];
    let name_bytes = name.as_bytes();
    if name_bytes.len() >= buf.len() {
        return None;
    }
    buf[..name_bytes.len()].copy_from_slice(name_bytes);
    // SAFETY: `buf` contiene el nombre seguido de un NUL; `getenv` solo lee.
    let ptr = unsafe { getenv(buf.as_ptr().cast::<c_char>()) };
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    // SAFETY: la cadena de `getenv` está terminada en NUL por contrato POSIX.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `ptr[..len]` es la cadena válida devuelta por `getenv`.
    Some(unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

/// Rellena `out_cfg` desde el entorno del proceso. C pasa los defaults ya
/// copiados en el struct; aquí solo se sobrescribe lo presente.
///
/// # Safety (C side)
/// `out_cfg` debe ser un puntero válido a un `Box64EnvConfig` (o nulo, en
/// cuyo caso no se hace nada). No se deben crear dos referencias mutables
/// concurrentes al mismo struct.
#[no_mangle]
pub unsafe extern "C" fn box64_rust_load_env_config(out_cfg: *mut Box64EnvConfig) {
    if out_cfg.is_null() {
        return;
    }
    // SAFETY: el llamante garantiza un puntero válido y exclusivo.
    let cfg = unsafe { &mut *out_cfg };
    load_env_config_with(cfg, &|name: &str| getenv_bytes(name));
}

// `c_int` se reexporta en la firma pública vía los campos `i32`; este
// alias evita un import sin uso en algunos targets.
#[allow(dead_code)]
type _CIntAlias = c_int;

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_name: &str) -> Option<&'static [u8]> {
        None
    }

    #[test]
    fn defaults_se_conservan_sin_entorno() {
        let mut cfg = Box64EnvConfig {
            log: 2,
            dynarec: 1,
            nobanner: 0,
            ..Default::default()
        };
        load_env_config_with(&mut cfg, &no_env);
        assert_eq!(cfg.log, 2);
        assert_eq!(cfg.dynarec, 1);
        assert_eq!(cfg.is_log_overridden, 0);
        assert_eq!(cfg.any_overridden, 0);
    }

    #[test]
    fn booleanos_semantica_c() {
        // (valor, esperado) — ojo al quirk legacy: "", "false" y "true" -> 1.
        for (input, expected) in [
            (b"0" as &[u8], 0),
            (b"0junk", 0),
            (b"1", 1),
            (b"true", 1),
            (b"false", 1),
            (b"", 1),
        ] {
            let mut cfg = Box64EnvConfig {
                showsegv: 0,
                ..Default::default()
            };
            let lookup = |name: &str| -> Option<&[u8]> {
                (name == "BOX64_SHOWSEGV").then_some(input)
            };
            load_env_config_with(&mut cfg, &lookup);
            assert_eq!(cfg.showsegv, expected, "input {:?}", core::str::from_utf8(input));
            assert_eq!(cfg.is_showsegv_overridden, 1);
            assert_eq!(cfg.any_overridden, 1);
        }
    }

    #[test]
    fn enteros_validacion_y_overridden() {
        let mut cfg = Box64EnvConfig {
            log: 2, // default (snapshot)
            ..Default::default()
        };
        // Fuera de rango -> default, sin overridden.
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_LOG").then_some(b"99".as_slice()));
        assert_eq!((cfg.log, cfg.is_log_overridden), (2, 0));
        // atoi("abc") == 0, dentro de rango y != default -> 0 overridden.
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_LOG").then_some(b"abc".as_slice()));
        assert_eq!((cfg.log, cfg.is_log_overridden), (0, 1));
        // Igual al default -> overridden igualmente (semántica C).
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_LOG").then_some(b"2".as_slice()));
        assert_eq!((cfg.log, cfg.is_log_overridden), (2, 1));
        // Prefijos estilo atoi: espacios, signo y sufijo ignorado.
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_LOG").then_some(b"  +3junk".as_slice()));
        assert_eq!((cfg.log, cfg.is_log_overridden), (3, 1));
        // Negativo fuera de rango -> default sin overridden.
        // (Se restaura el snapshot: el valor actual de cfg actúa de default.)
        cfg.log = 2;
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_LOG").then_some(b"-1".as_slice()));
        assert_eq!((cfg.log, cfg.is_log_overridden), (2, 0));
    }

    #[test]
    fn forward_solo_acepta_valores_conocidos() {
        let mut cfg = Box64EnvConfig {
            dynarec_forward: 128,
            ..Default::default()
        };
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_DYNAREC_FORWARD").then_some(b"100".as_slice()));
        assert_eq!((cfg.dynarec_forward, cfg.is_dynarec_forward_overridden), (128, 0));
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_DYNAREC_FORWARD").then_some(b"256".as_slice()));
        assert_eq!((cfg.dynarec_forward, cfg.is_dynarec_forward_overridden), (256, 1));
        load_env_config_with(&mut cfg, &|n: &str| (n == "BOX64_DYNAREC_FORWARD").then_some(b"0".as_slice()));
        assert_eq!((cfg.dynarec_forward, cfg.is_dynarec_forward_overridden), (0, 1));
    }

    #[test]
    fn enteros_simples_bigblock_y_strongmem() {
        let mut cfg = Box64EnvConfig {
            dynarec_bigblock: 2,
            dynarec_strongmem: 0,
            ..Default::default()
        };
        load_env_config_with(&mut cfg, &|n: &str| match n {
            "BOX64_DYNAREC_BIGBLOCK" => Some(b"3".as_slice()),
            "BOX64_DYNAREC_STRONGMEM" => Some(b"7".as_slice()), // > max 4 -> default 0
            _ => None,
        });
        assert_eq!((cfg.dynarec_bigblock, cfg.is_dynarec_bigblock_overridden), (3, 1));
        assert_eq!((cfg.dynarec_strongmem, cfg.is_dynarec_strongmem_overridden), (0, 0));
        assert_eq!(cfg.any_overridden, 1);
    }

    #[test]
    fn entero64_trace_start() {
        let mut cfg = Box64EnvConfig::default();
        load_env_config_with(&mut cfg, &|n: &str| {
            (n == "BOX64_TRACE_START").then_some(b"1234567890123".as_slice())
        });
        assert_eq!(cfg.start_cnt, 1_234_567_890_123);
        assert_eq!(cfg.is_start_cnt_overridden, 1);
    }

    #[test]
    fn parse_int_c_estilo_atoi() {
        assert_eq!(parse_int_c(b""), 0);
        assert_eq!(parse_int_c(b"abc"), 0);
        assert_eq!(parse_int_c(b"  -42xyz"), -42);
        assert_eq!(parse_int_c(b"+7"), 7);
        assert_eq!(parse_int_c(b"99999999999999999999"), i32::MAX);
        assert_eq!(parse_int64_c(b"99999999999999999999"), i64::MAX);
    }

    #[test]
    fn puntero_nulo_es_no_op() {
        // SAFETY: el contrato documenta que null es válido (no-op).
        unsafe { box64_rust_load_env_config(core::ptr::null_mut()) };
    }
}
