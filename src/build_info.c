// SPDX-License-Identifier: MIT
#include <stdio.h>
#include "debug.h"
#include "box64version.h"
#include "build_info.h"

#if defined(DYNAREC)
#define WITH_DYNAREC_STR " with Dynarec"
#else
#define WITH_DYNAREC_STR ""
#endif

#ifdef HAVE_TRACE
#define WITH_TRACE_STR " with trace"
#else
#define WITH_TRACE_STR ""
#endif

#ifdef BOX64_WITH_RUST_CORE
#include "box64_rust.h"
#endif

void PrintBox64Version(int prefix)
{
    PrintfFtrace(prefix, BOX64_BUILD_INFO_STRING WITH_DYNAREC_STR WITH_TRACE_STR " built on %s %s\n",
        __DATE__, __TIME__);
#ifdef BOX64_WITH_RUST_CORE
    // Fase 1 (migración a Rust): prueba de enlace C -> Rust ya visible
    // con `box64 --version`. El buffer vive en la pila, sin asignaciones.
    char rust_version[64];
    int rust_len = box64_rust_core_version(rust_version, sizeof(rust_version));
    if(rust_len > 0) {
        PrintfFtrace(prefix, "Rust core: %s (ABI %u)\n", rust_version, box64_rust_core_abi_version());
    } else {
        PrintfFtrace(prefix, "Rust core: present but version query failed (%d)\n", rust_len);
    }
#endif
}

#undef WITH_TRACE
#undef WITH_DYNAREC
