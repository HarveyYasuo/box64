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
- [ ] **Fase 2** — Periferia: variables `BOX64_*`, tablas hash, lector ELF.
- [ ] **Fase 3** — Intérprete x86_64 (`#[repr(C)] x64emu_t`, match de opcodes).
- [ ] **Fase 4** — DynaRec / memoria ejecutable (arena, emisores ARM64).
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
`extract_if` sobre `[start, end)` en vez de recorrer el mapa entero.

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

Migración cruzada desde x86_64, solo para verificar que el crate Rust
compila para ARM64 (aún falta toolchain C cruzado + QEMU):

```sh
cargo build --release --target aarch64-unknown-linux-gnu \
      --manifest-path rust_core/Cargo.toml
```

Android/Termux: todavía no soportado (haría falta el target
`aarch64-linux-android` con el NDK); el flag lo bloquea con un error claro.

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
