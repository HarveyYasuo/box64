<!-- SPDX-License-Identifier: MIT -->
# Box64 Rust core — migración incremental C → Rust

Fork personal de aprendizaje. Este trabajo **no** es un PR a upstream
(`ptitSeb/box64`): su `AGENTS.md`/`CONTRIBUTING.md` no aceptan PRs
generados predominantemente por IA y exigen disclosure explícito. Si algún
día se quisiera contribuir algo a upstream, habría que reescribirlo como
autor humano, declararlo y poder explicar cada línea ante un maintainer.

## Estado

- [x] **Fase 0** — Entorno y baseline: toolchain (`rustup` + targets
  `x86_64`/`aarch64`, `cmake`, `ninja`, `cbindgen`) y script de medición
  de memoria (`measure_baseline.sh` en esta carpeta).
- [x] **Fase 1** — Integración híbrida: crate `box64_rust` (`staticlib`,
  LTO, `panic = "abort"`), enlazado desde CMake tras el flag
  `BOX64_RUST_CORE` (OFF por defecto), cabecera C generada con `cbindgen`
  (`src/include/box64_rust.h`) y primera llamada C→Rust visible en
  `box64 --version` (`src/build_info.c`).
- [x] **Fase 2.1** — Variables simples `BOX64_*` (89 BOOLEAN/INTEGER/INTEGER64)
  parseadas en Rust sin asignaciones; STRING/ADDRESS siguen en C.
- [ ] **Fase 2.2** — Resto de env, tablas hash, lector ELF.
- [x] **Fase 3.1** — `memprot` migrado a un mapa de intervalos Rust
  (`BTreeMap`, handle opaco, ABI 3). Perfil release: `opt-level = "z"`,
  `lto = "fat"`.
- [x] **Fase 3.2** — Generalizado a `RangeMap<V>`; `mapallmem` migrado al
  mismo núcleo (ABI 4, `Box64AllMemMap` con mutex interno por las lecturas
  C sin lock), incluidos `leftmost` y `find_free_range`. La familia
  `memprot_guest*` (guest 4K sobre host 16K) queda preparada y testeada
  con subdivisión 16K→4K, pero enchufada en C todavía.
- [x] **Fase 3.3** — `memprot_guest`/`memprot_guest_dyn` y `blockstree`
  enchufados al mismo `RangeMap` (no-ops de coste cero en hosts de 4K);
  `MmapAllocator` privado vía `mmap` directo listo y testeado (aún no es
  el `#[global_allocator]`).
- [x] **Fase 3.4** — `MmapAllocator` activado como `#[global_allocator]`
  (con syscall `mmap`/`munmap` directa vía inline asm: el símbolo `mmap`
  de libc dentro de Box64 es su wrapper de tracking y reentraba en el
  allocator). `RangeMap` de vuelta a `BTreeMap` (split_at + extract_if
  acotado). `opt-level = 3` en vez de `"z"`: medido, `"z"` costaba
  0,21–0,23 s de CPU user frente a 0,16–0,18 s (≈ plain) con `3`.
- [x] **Fase 3.5** — Últimos árboles migrados: `rbt_dynmem` y `envmap`
  sobre `RangeMap<u64>` (ABI 5), `db_sizes` sobre su handle con
  inc/dec/rightmost/walk, y el storage de `p_blocks[]` en un `Vec` de Rust
  con crecimiento exponencial (fuera el `realloc` de +8; `_Static_assert`
  de layout). Constantes de `alloc.rs` auditadas (UAPI genéricas tipadas,
  números de syscall por `cfg`). **Subsistema de memoria cerrado.**
- [x] **Fase 4.1** — Parser ELF64 zero-copy (`src/elf.rs`, ABI 6):
  validación de cabecera enchufada en `ParseElfHeader64` y huella de carga
  (`CalcLoadAddr`, rama 64 bits) calculada en Rust desde los `PHEntries`.
  Lecturas por offsets con `from_ne_bytes` (sin asumir alineación ni
  transmutar referencias), todo acotado: corrupciones y truncados no
  panican (tests byte a byte). Las tablas `calloc`+`fread` y la
  relocalización siguen en C (Fase 4.2).
- [x] **Fase 4.2** — Zero-copy real de tablas ELF (ABI 7): `Box64ElfFile`
  mapea el fichero entero en solo lectura (syscalls directas, sin pasar por
  el `mmap` interceptado) y vive en `elfheader_t::rust_elf_file`;
  `PHEntries/SHEntries/SHStrTab/StrTab/SymTab/DynStr/DynSym/Dynamic`
  apuntan al mapeo tras una redirección atómica (si algo no resuelve, se
  conservan las copias C). `FreeElfHeader` no libera buffers del mapeo y
  cierra con `munmap` al final. Auditoría previa: ningún código muta esas
  tablas tras la carga (`PatchLoadedDynamicSection` parchea la copia ya
  cargada en memoria guest). Validación de índices de símbolo de
  RELA/REL en Rust antes de que C aplique relocalizaciones. Las lecturas
  `calloc`+`fread` iniciales de `ParseElfHeader64` se mantienen como paso
  transitorio (se liberan al redirigir); el ahorro es que las tablas ya
  no ocupan heap anónimo retenido, sino páginas de fichero descartables.
- [x] **Fase 6.1** — Espejo prefijo `#[repr(C)]` de `x64emu_t` hasta `res`
  (`Box64X64Emu`, declarado a mano en `src/include/box64emu_rust.h` por el
  tamaño dependiente de `HAVE_LD80BITS` de `fpu_ld_t`) con
  `_Static_assert` de `sizeof`/`offsetof` en C, y `UpdateFlags` (motor de
  flags diferidas completo, casos 8/16/32/64 bits con ramas `cputype`)
  portado a Rust ejecutando directamente sobre el `x64emu_t*` de C (ABI 9).
  Verificado también con `BOX64_DYNAREC=0` (intérprete puro): `ctest`
  60/60 en ambas builds y ambos modos.
- [x] **Fase 6.2** — Primitivas ALU de `x64primop.c` en Rust (`alu.rs`,
  ABI 10): adc/cmp/sbb, rcl/rcr/rol/ror, shld/shrd, test, daa/das/aaa/aas/
  aad/aam y div/idiv con `#DE` limpio (`error |= ERR_DIVBY0`, sin panic ni
  señal desde Rust; la prelación de flags y el retorno anticipado por
  `cnt=0` replican el orden de C). `CHECK_FLAGS` se resuelve con el
  `update_flags` interno (sin cruzar FFI). El prefijo de `x64emu_t` se
  extendió hasta `error` (con asserts de offset). Los setters inline de
  `x64primop.h` (add/sub/and/…) se quedan en C: solo escriben
  `op1/op2/res/df`, que consume el `UpdateFlags` ya migrado.
- [x] **Fase 6.3** — Decodificación ModR/M + SIB y direcciones efectivas
  (`modrm.rs`, ABI 11): núcleo `GetECommon{,_32,_16,_64,32O}` portado con
  lectura del cursor por `read_unaligned` y avance idéntico a C (SIB,
  disp8/32 sign-extended, RIP-relativo, REX.B/X, offset de segmento
  `segs_offs` ya en el prefijo con assert nuevo). Los wrappers
  `GetEA{,32,32_16}` y los selectores de registro `GetE*/GetG*` quedan en
  C (delegan en el núcleo migrado). Verificado con `BOX64_DYNAREC=0`:
  `ctest` 60/60 en ambas builds y ambos modos.
- [x] **Fase 6.4** — Núcleo SIMD SSE2/SSSE3/SSE4.1 (`simd_sse2.rs`, ABI 12):
  118 casos de `x64run660f.c`/`x64run0f.c` (aritmética entera y saturada,
  multiplicaciones, pack/unpack, shuffles, shifts por XMM, PSHUFB, PABS,
  PMOVSX/ZX, PHADD/PHSUB, float PD y PS) más `PSHUFHW`/`PSHUFLW` de los
  ficheros F2/F3, vía un único despachador FFI por instrucción (el llamante
  C resuelve operandos y redondeo MXCSR; en SSE puro solo se escriben los
  128 bits bajos, preservando el resto de YMM). FP con la canonización NaN
  exacta de C y MIN/MAX devolviendo el segundo operando ante NaN. Los
  shortcuts `GX==EX` de PHADD/PHSUB/PACK de C se replican por paridad.
- [x] **Fase 6.5** — Cierre SIMD: shifts por inmediato (grupos `0x71–73`
  con `PSRLDQ/PSLLDQ` en bytes), `MOVMSKPS/PD` y `PMOVMSKB` (máscara como
  retorno, zero-extend en el destino GPR como en C), `PTEST` (ZF/CF sobre
  `eflags` en Rust), horizontales `HADDPD/HSUBPD`, conversiones
  `CVTPD2PS/CVTPS2PD/CVTDQ2PS/CVTPS2DQ/CVTTPD2DQ/CVTTPS2DQ` (con la
  máscara de flags MXCSR devuelta a C para `mxcsr_raise_*`) y AES-NI puro
  en Rust (`AESENC{,LAST}`, `AESDEC{,LAST}`, `AESIMC`, `AESKEYGENASSIST`)
  sin tablas transcritas a mano (S-box extraída de las constantes de C).
  Verificado con la suite `aes` de `ctest` (salida byte a byte idéntica a
  plain) y AES-128 completo contra el vector FIPS-197 en `cargo test`.
- [x] **Fase 7.1** — Núcleo del emisor ARM64 en Rust (`dynarec_arm64.rs`,
  ABI 13), compilado siempre (sin `cfg(target_arch)`) para poder testearlo
  en x86_64: encoders puros con rangos validados (MOVZ/MOVN/MOVK, ADD/SUB
  reg/imm, CMP, LDR/STR unsigned escalado y unscaled imm9, ADR/ADRP,
  B/BL/B.cond/CBZ/TBZ con rechazo explícito fuera de rango en vez de
  truncar, CSEL/CSINC/CSINV/CSNEG/CSET, BR/BLR/RET, AND/ORR/EOR reg),
  parches de salto sobre palabras ya emitidas, `Arm64Emitter` acotado a un
  buffer (nunca escribe fuera) y tabla compacta de instrucciones
  (`Box64InstTrack` 24 B + `InstTable` para mapeo x64→nativo). Sin cablear
  aún en las pasadas del DynaRec (solo compila en ARM64; siguiente fase).
- [x] **Fase 7.2** — Rastreador de bridges en Rust (`bridge.rs`, ABI 14):
  `kh_bridgemap` (clave empaquetada w32/fnc48/fnc2-48) sustituido por
  `Box64BridgeMap`; bricks, emisión del stub x86 y lecturas inversas
  (firma `CC/S/C` en el propio stub) siguen en C. Análisis previo:
  `onebridge_t`=32 B empaquetado (128 puentes/página de 4K, 512 en 16K,
  sin desperdicio intra-brick; el desperdicio real es un brick mínimo por
  librería). La jumptable multinivel del DynaRec (shifts 16/12/12/10,
  tablas bajo demanda en `custommem.c`) queda analizada pero sin migrar
  en esta fase (requiere host ARM64 para verificar).
- [x] **Fase 8.1** — Pipeline cruzado ARM64 + cableado piloto del emisor:
  toolchains CMake (`cmake/aarch64-linux-gnu-toolchain.cmake` y
  `cmake/android-aarch64-toolchain.cmake`), build completo
  `-DARM_DYNAREC=ON -DBOX64_RUST_CORE=ON` con el toolchain oficial ARM
  13.3 enlazando OK, y `arm64_move32/move64` emitiendo vía
  `box64_rust_arm64_move{32,64}_seq` + `EMIT(word)` por pasada. Verificado
  en vivo bajo `qemu-aarch64-static -L <sysroot>`: `--version` (ABI 14),
  `test18` (AES) y `test38` con salidas idénticas a plain, y el estrés
  sintético x86_64 completado. Bug cazado por el enlazador cruzado:
  llamadas `inc/dec` a secas en `dynablock.c` heredadas de un regex de la
  Fase 5.2 (en x86_64 ese fichero ni se compila).
- [x] **Fase 8.2** — Planificador ALU-inmediato del emisor ARM64\n  (`alu_imm_seq`, ABI 15): ADD/SUB imm12 o materializar+reg, AND/ORR/EOR\n  por bitmask (MVN para XOR todo-unos) o materializar+reg, SHL/SHR/SAR\n  por UBFM/SBFM. Cableado tras `BOX64_WITH_RUST_CORE` en el núcleo de\n  `emit_or32c/xor32c/and32c` (SET_DF y postlude de flags siguen en C;\n  AND usa setflags solo si `IFX(X_ZF|X_SF|X_CF|X_OF)`), en el caso\n  especial RSP de `emit_add32c/sub32c`, y en la palabra de shift de\n  `emit_shl32c/shr32c/sar32c`. La misma función pura genera la secuencia\n  en pass0/2 (cuenta) y pass3 (escribe vía `EMIT(word)`): imposible que\n  el conteo diverja entre pasadas. Verificado bajo QEMU ARM64 con\n  `BOX64_DYNAREC=1`: test01–09, 11–15, 18–20 y test38 byte-idénticos a\n  x86_64 plain; test10 vacío/rc255 en ambos; test16/test17 difieren solo\n  en líneas FP con NaN/overflow (saturación FCVTZS y signo de QNaN en\n  las rutas FP de C, no tocadas — el intérprete ARM sí es byte-idéntico\n  a x86); `stress_mmap` OK. `ctest` 60/60 en ambas builds y modos.\n- [x] **Fase 8.3** — CMP/TST inmediatos y validación de saltos (ABI 16):\n  planificadores `cmp_imm_seq`/`tst_imm_seq` (SUBS/ANDS con dst\n  parametrizable — scratch de `res` en Box64 o XZR/WZR clásico — imm12 o\n  bitmask directos, o materializar+registro) y FFI de parcheo\n  `patch_b/bcond/cbz` que valida rango (imm19 ±1 MiB, imm26 ±128 MiB)\n  antes de escribir (palabra intacta en error). Cableado: núcleo de\n  `emit_test32c`, nuevo `emit_cmp32c` (no existía; el inmediato se\n  materializaba en el call site) usado por `CMP EAX,Id` y `CMP Ed,Id`,\n  y macros `Bcond/B/BL/CBZx/CBNZx(+w/y)` de `arm64_emitter.h` que bajo\n  Rust parchean con validación y emiten UDF fuera de rango en vez del\n  truncado `&0x7FFFF` de C (en plain quedan los macros originales).\n  La primera versión de `emit_cmp32c` no materializaba `scratch` cuando\n  no había PEND ni AF (SUBS contra registro basura): cazado por\n  test13/estrés bajo QEMU y corregido siguiendo el patrón de\n  `emit_sub32c`. Verificado: test01–15, 18–20 y test38 byte-idénticos\n  (16/17 solo diffs FP conocidos), estrés OK, `ctest` 60/60 en ambas\n  builds y modos, y cross-build ARM64 *plain* también enlaza.\n- [x] **Fase 8.4** — Cierre del núcleo aritmético ARM64 (ABI 17) y\n  preparación Android: núcleo de `emit_add32c/sub32c` vía `alu_imm_seq`\n  con el patrón de materialización de `emit_cmp32c` (PEND/AF ya\n  materializan `s5`; si el núcleo es por registro y nadie lo hizo, MOV\n  previo); núcleos 8-bit de `emit_add8c` (ADDw_U12) y `emit_sub8c`\n  (SUBw_U12); `emit_or8c/and8c` unificados como en 8.2 (AND8 con\n  setflags solo si ZF) y palabra de máscara de `emit_xor8c` (la vía\n  materializada delega en `emit_xor8`/`EORx_REG`, quirk preservado);\n  nuevo `emit_cmp8c` para `CMP AL,Ib`/`CMP Eb,Ib`; y palabras\n  LSL#16/#24 de `emit_cmp16/test16/cmp8/test8` (+ ramas LSL de\n  `test16c/test8c`) vía helpers `tw_emit_*` con FFI `addsub_reg_word`/\n  `logic_reg_word` y fallback a macros C en plain. Auditoría Android:\n  sin dependencias glibc (syscalls genéricas aarch64 en alloc/elf,\n  `getenv` compatible con Bionic), `cargo check --target\n  aarch64-linux-android` limpio y sin advertencias (se limpiaron los\n  18 warnings preexistentes), y comandos de cross-build NDK + flags de\n  baja RAM documentados en la sección ARM64/Android. Verificado:\n  test01–15, 18–20, 38 y estrés byte-idénticos bajo QEMU (16/17 solo\n  diffs FP conocidos), `ctest` 60/60 en ambas builds y modos, y\n  cross-builds ARM64 Rust y plain enlazando.\n- [x] **Fase 9** — Builds de producción para Android (arm64-v8a, NDK r26d):\n  cableado CMake `BOX64_RUST_CORE`+ANDROID (antes `FATAL_ERROR`:\n  target `aarch64-linux-android` por defecto, linker clang del NDK,\n  enlace a `log/dl/m`), toolchain corregido (detección del NDK,\n  `CMAKE_SYSTEM_VERSION=1`, `--target` en ASM, sysroot correcto,\n  `-Wl,-z,max-page-size=16384` para PT_LOAD a 16 KiB) y nivel de API\n  por defecto 28 (Bionic: `glob` en API 27, `pthread_*inheritsched/\n  protocol` en API 28; `threads.c` stubea esas 4 funciones por debajo\n  de 28 como en Termux). Artefactos verificados con readelf:\n  ejecutable `box64` (29 MB → 22 MB stripped) y `libbox64.so`\n  (`-DLIBBOX64=ON`, 29 MB → 23 MB stripped), ambos con NEEDED solo\n  `libc/libm/libdl/liblog`, PT_LOAD alineado a 0x4000 e intérprete\n  `/system/bin/linker64` (ejecutable). En el enlace de `libbox64` en\n  Android solo van `c m dl` (Bionic pliega pthread/resolv/util/rt en\n  libc). Script de telemetría `scripts/android_bench.sh` (POSIX sh\n  para `adb shell`): compara `BOX64_DYNAREC=1` vs `0` muestreando\n  VmRSS/RssAnon/RssFile de `/proc/<pid>/status`; probado en local\n  (≈88 MB VmRSS en el estrés). Pendiente solo la ejecución en\n  dispositivo real (sin adb/dispositivo en el host de desarrollo).\n- [ ] **Fase 4** — DynaRec / memoria ejecutable (arena, emisores ARM64).
- [ ] **Fase 5** — Señales, hilos, wrapped libs (macro de thunks).

## Baseline Fase 0 (2026-12-14, host x86_64, `sleep 5` bajo Box64)

Medido con `measure_baseline.sh` (RSS máximo del árbol de procesos,
mismo comando en ambas builds):

| Build | RSS máx | Tamaño del binario |
|---|---|---|
| Sin Rust (`build-plain`) | 9 180 KiB | 62 MB |
| Con Rust core (`build-rust`, ABI 1) | 9 404 KiB | 63 MB |

El delta (+224 KiB, ~2,4 %) es el coste fijo de enlazar la std de Rust
como staticlib, todavía sin ningún módulo migrado de verdad. La
hipótesis de la Fase 2+ es que al sustituir asignaciones C en rutas
calientes ese sobrecoste se compense y se invierta en sesiones largas,
que es justo lo que hay que seguir midiendo con cargas reales
(juegos/benchmarks), no solo con `sleep`.

Tras la **Fase 2.1** (mismo método, 4 corridas con Rust): RSS máx entre
9 380 y 9 664 KiB (media ≈9 513 KiB, +1,2 % sobre la medida única de
Fase 1). Los rangos se solapan con los del build plain (9 028–9 348 KiB)
y el ruido entre corridas es de ±150 KiB: el parseo de entorno en Rust
no añade una subida significativa, pero con esta carga mínima tampoco se
puede afirmar que se mantenga ≤9 404 KiB en cada corrida.

### Estrés sintético (Fase 3.1)

`stress_mmap.c` (20 000 `mmap`, 50 000 `malloc`, `mprotect` y `munmap`,
reteniendo memoria 3 s) compilado con `gcc -O2` y medido con
`measure_baseline.sh` en ambas builds (corridas interleaved):

| Ejecutable | RSS máx observado |
|---|---|
| Nativo (sin Box64) | 95 140 KiB |
| Box64 plain (C) | 102 448 – 123 408 KiB |
| Box64 + Rust core | 110 968 – 128 348 KiB |

Los rangos se solapan: con esta metodología (muestreo cada 100 ms) no se
puede atribuir un delta de RSS fiable a la migración del rastreador. Lo
que sí mejoró de forma clara es el tiempo de CPU bajo estrés (0,11 s
frente a 0,16 s del rbtree C en la misma carga; una primera versión con
`retain()` sobre todo el mapa tardaba 3,2 s y se descartó).

Lección de diseño: lo que contaba no era la estructura (`BTreeMap` vs
rbtree) sino el algoritmo de borrado por rangos — `split_at` acotado +
extracción sobre `[start, end)` en vez de recorrer el mapa entero.

**Fase 3.2 (generalización + `mapallmem`):** el núcleo pasó a
`RangeMap<V>` sobre `Vec` plano ordenado. Motivo: con `BTreeMap`, al
desalojar un nodo durante `allmem_set` se disparaba el `free` interceptado
de Box64 (`guestalloc`), que consulta `isGuestHeap` → `allmem_get` →
mismo `Mutex` en el mismo hilo: **deadlock** (reproducido con gdb y con el
test 38 de `ctest` colgado). El `Vec` no asigna por operación y su buffer
sigue válido durante un `realloc`, así que la relectura reentrante es
segura; `mapallmem` usa además un mutex reentrante propio. Precio: en el
estrés sintético (20 000 intervalos, el peor caso para un `Vec`) la CPU
sube a 0,45 s user frente a 0,07 s del rbtree C (RSS solapado en corridas
interleaved: plain 115 884 / 117 708 KiB, Rust 128 356 / 113 928 KiB).
Alternativa futura si se quiere recuperar el ritmo del `BTreeMap`:
allocator propio que no pase por el `malloc` interceptado.

**Fase 3.3:** con `memprot_guest*` y `blockstree` también en Rust (y el
`MmapAllocator` de `src/alloc.rs` ya testeado, aunque aún no activado como
`#[global_allocator]`), corridas interleaved del mismo estrés:
`ctest` 60/60 en ambas builds; RSS máx plain 117 384 / 115 336 KiB frente
a Rust 127 512 / 119 952 KiB (rangos solapados, sin delta concluyente);
CPU user plain 0,08 / 0,16 s frente a Rust 0,44 / 0,46 s — el coste del
`Vec` plano con 20 000 intervalos sigue presente en esta carga sintética
adversarial y es el trabajo pendiente conocido (allocator mmap + volver a
una estructura con nodos sin pasar por el `malloc` interceptado).

**Fase 3.4 (cierre):** ese trabajo pendiente quedó hecho — `MmapAllocator`
es el `#[global_allocator]` y `RangeMap` volvió a `BTreeMap`. Dos sorpresas
del camino, ambas con gdb de por medio: (1) el `mmap` de libc dentro de
Box64 es su propio wrapper de tracking, así que el allocator usa la
syscall directa por inline asm (x86_64 y aarch64); (2) `opt-level = "z"`
costaba ~0,05 s de CPU user medidos — se queda en `3`. Medidas finales
bajo el mismo estrés: `ctest` 60/60 en ambas builds (test38 incluido);
CPU user plain 0,15–0,16 s vs Rust 0,16–0,18 s (paridad dentro del ruido;
con `"z"` eran 0,21–0,23 s); RSS interleaved plain 113 260 / 116 828 KiB
vs Rust 123 960 / 114 112 KiB (solapados); binario final 65 898 328 B
(plain: 64 066 280 B).

**Fase 3.5 (cierre de Fase 3):** con `rbt_dynmem`, `envmap`, `db_sizes` y
el storage de `p_blocks[]` ya en Rust, `ctest` 60/60 en ambas builds y
estrés interleaved: CPU user plain 0,08/0,15/0,17 s vs Rust
0,17/0,16/0,18 s (paridad dentro del ruido, criterio ≤0,18 s cumplido en
todas las muestras); RSS máx plain 118 128 / 119 812 KiB vs Rust
113 312 / 104 844 KiB (solapados). Binario: 65 928 304 B (plain:
64 066 632 B). Cross-compile aarch64 limpio.

**Fase 4.1 (ELF):** `ctest` 60/60 en ambas builds. Paridad observable
ejecutando `/usr/bin/true` con `BOX64_LOG=2`: `Memsize=0x1000` idéntico en
plain y Rust. Ojo: el campo `align=` de ese mensaje difiere entre builds
(0x0 vs 0xd) porque el `printf_log` upstream tiene un argumento de menos
y lee basura de varargs en ambas — no es el valor calculado (que en Rust
se asigna desde la huella `fp.align` con la misma lógica de siempre).

**Fase 4.2:** `ctest` 60/60 en ambas builds; redirect verificado en vivo
(`ELF tables redirected to Rust zero-copy mapping` con `/usr/bin/true` a
`BOX64_LOG=2`, más `ls` del sistema y el estrés sintético bajo la build
Rust sin fallos). Sin valgrind/ASan disponibles en este host: la
verificación de `FreeElfHeader` es por revisión del código (guarda
`rust_elf_file` antes de cualquier `actual_free` de tablas + `close` al
final) más la suite `ctest`, que ejercita carga/descarga de librerías.

**Fase 5 (símbolos):** `ctest` 60/60 en ambas builds (el poblado de
`mysymbolmap` de todas las librerías envueltas y su resolución vía
`getSymbolInSymbolMaps` quedan ejercitados por la suite). Estrés
interleaved: CPU user plain 0,08/0,16 s vs Rust 0,16/0,18 s (paridad);
RSS máx plain 115 756 / 117 444 KiB vs Rust 101 480 / 125 112 KiB
(solapados). Vectores de hash verificados contra la especificación ELF:
`main` sysv=473086/gnu=2090499946, `printf` sysv=125371814/gnu=359345080,
`_ZdlPv` sysv=105951606/gnu=3960365556, `GLIBC_2.2.5` sysv=157882997/gnu=1114838458.

**Fase 5.2:** `ctest` 60/60 en ambas builds. Estrés interleaved: CPU user
plain 0,08/0,14 s vs Rust 0,16/0,09 s (paridad); RSS máx plain
109 384 / 116 352 KiB vs Rust 121 440 / 126 924 KiB (solapados con las
semanas anteriores de mediciones). La condición de rango de
`GetSymbolName` se porta tal cual de C (`offs >= addr && offs+sz < addr`,
insatisfactible en la práctica) para no cambiar comportamiento en esta
fase; corregirla sería un cambio de comportamiento aparte.

**Fase 6.4:** `ctest` 60/60 en ambas builds y ambos modos (`DYNAREC=0`
incluido). Estrés: CPU user plain 0,08 s vs Rust 0,17 s en la muestra
(alternando se solapan con las tandas previas); RSS máx plain 116 764 KiB
vs Rust 130 088 KiB en esta pasada (los rangos históricos se solapan).

**Fase 6.5:** `ctest` 60/60 en ambas builds y ambos modos (`DYNAREC=0`
incluido), con la suite `aes` byte a byte idéntica a plain. Estrés: CPU
user plain 0,09 s vs Rust 0,18 s en la última muestra; RSS máx plain
113 676 KiB vs Rust 125 620 KiB (solapados con el histórico).
`ctest` 60/60 en ambas builds y ambos modos (`DYNAREC=0` incluido);
CPU user estrés plain 0,08 s vs Rust 0,18 s en la última muestra; RSS
plain 114 652 / 97 460 KiB vs Rust 129 964 / 130 136 KiB en esta tanda
(los rangos históricos de ambas builds se solapan entre 97–130 MB).

## Compilar

### Desarrollo en x86_64 (este host)

```sh
cargo test --manifest-path rust_core/Cargo.toml

mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLD80BITS=1 -DNOALIGN=1 \
         -DBOX64_RUST_CORE=ON
cmake --build . -j"$(nproc)"
./box64 --version   # debe imprimir también "Rust core: ..."
ctest -j"$(nproc)"  # la suite upstream debe seguir al 100%
```

Sin Rust (build upstream intacta): omite `-DBOX64_RUST_CORE=ON`.

### ARM64 (objetivo final, Linux)

En una máquina ARM64 nativa:

```sh
cmake .. -DARM64=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBOX64_RUST_CORE=ON
```

Migración cruzada desde x86_64 (pipeline completo de la Fase 8.1:
toolchain oficial de ARM + QEMU user-mode):

```sh
export PATH="$HOME/.cargo/bin:/home/linuxbrew/.linuxbrew/bin:$PATH"
TC=/ruta/a/arm-gnu-toolchain-13.3.rel1-x86_64-aarch64-none-linux-gnu
export PATH="$TC/bin:$PATH"
cmake -S . -B build-aarch64 -G Ninja \
      -DCMAKE_MAKE_PROGRAM=/home/linuxbrew/.linuxbrew/bin/ninja \
      "-DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/aarch64-linux-gnu-toolchain.cmake" \
      "-DCROSS_PREFIX=$TC/bin/aarch64-none-linux-gnu-" \
      -DARM_DYNAREC=ON -DBOX64_RUST_CORE=ON \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-aarch64 -j"$(nproc)"
qemu-aarch64-static -L $TC/aarch64-none-linux-gnu/libc \
      ./build-aarch64/box64 --version
```

(Ojo: entrecomilla las rutas si el workspace contiene espacios.)

### Android (NDK, aarch64-linux-android)

El crate Rust no tiene dependencias de glibc: `Cargo.toml` no declara
ningún crate externo, el allocator y el mapeo de ELFs usan syscalls
directas con los números genéricos de kernel para aarch64 (mmap 222,
munmap 215, openat 56, close 57, lseek 62 — los mismos en Android) y
`cargo check --target aarch64-linux-android` compila sin advertencias.
El `getenv` de `env.rs` existe en Bionic sin cambios de semántica.

```sh
export ANDROID_NDK=/opt/android-ndk-r26
rustup target add aarch64-linux-android
cmake -S . -B build-android -G Ninja \
      -DCMAKE_MAKE_PROGRAM=/home/linuxbrew/.linuxbrew/bin/ninja \
      "-DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/android-aarch64-toolchain.cmake" \
      -DANDROID=ON -DARM_DYNAREC=ON -DBOX64_RUST_CORE=ON \
      -DBOX64_RUST_TARGET=aarch64-linux-android \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-android -j"$(nproc)"
```

El fichero toolchain Android falla con un error claro si no encuentra
el NDK (`$ANDROID_NDK`, `-DANDROID_NDK=` o `$ANDROID_HOME/ndk/*`).
`BOX64_RUST_TARGET` selecciona el triple de Rust acorde al nivel de API
(28 por defecto en el toolchain; API 28 porque `glob` y los
`pthread_*inheritsched/protocol` entraron en Bionic en API 27/28).

Entornos con poca RAM (Android/Termux): compila bloques dynarec más
pequeños y sin fences fuertes de memoria salvo necesidad:

```sh
BOX64_DYNAREC_BIGBLOCK=0 BOX64_DYNAREC_STRONGMEM=0 ./box64 ...
```

`BOX64_DYNAREC_BIGBLOCK=0` evita extender bloques a través de
instrucciones siguientes (menos memoria de código JIT retenida);
`BOX64_DYNAREC_STRONGMEM=0` usa el nivel de fence más débil (más
rápido y con menos presión, a costa de posibles races en invitados
multihilo con memoria compartida — déjalo activo en cuanto haya duda).

## Cómo añadir una función Rust llamada desde C

1. Escríbela en `rust_core/src/lib.rs` como
   `#[no_mangle] pub extern "C" fn ...`, sin panics, sin asignaciones en
   rutas calientes (slices, arrays de pila, `Cow`).
2. Si su firma cambia de forma incompatible, sube `BOX64_RUST_ABI_VERSION`.
3. Regenera la cabecera (automático al compilar con `cbindgen` en PATH):
   `cbindgen --config rust_core/cbindgen.toml --output src/include/box64_rust.h rust_core`
4. Añade tests unitarios en el propio `lib.rs` y llámala desde C tras
   `#ifdef BOX64_WITH_RUST_CORE`.
5. Verifica: `cargo test`, build x86_64 completa y `ctest` al 100%.

## Reglas de oro de RAM (de la hoja de ruta)

- Nada de `String`/`Vec` innecesarios en rutas calientes.
- Cuidado con los genéricos: la monomorfización duplica código y crece la
  presión sobre la caché de instrucciones; despacho dinámico fuera de bucles.
- Árbol de dependencias mínimo: hoy el crate no tiene ninguna dependencia.
