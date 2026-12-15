# SPDX-License-Identifier: MIT
# Box64RustCore.cmake — incremental C -> Rust migration glue (Fase 1).
#
# When BOX64_RUST_CORE is ON, the Rust crate in rust_core/ is built with
# Cargo as a static library (libbox64_rust.a) and linked into the box64
# executable and libbox64. Default is OFF: a normal upstream build is
# completely unaffected.
#
# Usage:
#   cmake .. -DBOX64_RUST_CORE=ON [-DBOX64_RUST_TARGET=aarch64-unknown-linux-gnu]
#
# Requirements: cargo in PATH (rustup recommended). If cbindgen is in PATH,
# src/include/box64_rust.h is regenerated from rust_core/src/lib.rs whenever
# the Rust sources change; otherwise the checked-in header is used as-is.

option(BOX64_RUST_CORE "Build the Rust core (rust_core/) and link it into box64" OFF)
set(BOX64_RUST_TARGET "" CACHE STRING "Rust target triple (default: inferred from CMAKE_SYSTEM_PROCESSOR)")

if(BOX64_RUST_CORE)
    # Fase 9: Android support. The Rust target defaults to
    # aarch64-linux-android (explicit -DBOX64_RUST_TARGET wins), cargo
    # links through the NDK clang selected by the toolchain file, and
    # the imported staticlib pulls in Bionic's log/dl/m.
    if(ANDROID AND NOT BOX64_RUST_TARGET)
        set(BOX64_RUST_TARGET "aarch64-linux-android")
    endif()

    find_program(CARGO_EXECUTABLE cargo REQUIRED)
    find_program(CBINDGEN_EXECUTABLE cbindgen)

    # --- Resolve the Rust target triple -------------------------------------
    # NOTE: this module is included before project(), so CMAKE_SYSTEM_PROCESSOR
    # may still be empty; CMAKE_HOST_SYSTEM_PROCESSOR is available earlier.
    # For a cross build, pass -DBOX64_RUST_TARGET explicitly.
    set(_rust_processor "${CMAKE_SYSTEM_PROCESSOR}")
    if(NOT _rust_processor)
        set(_rust_processor "${CMAKE_HOST_SYSTEM_PROCESSOR}")
    endif()
    if(NOT BOX64_RUST_TARGET)
        if(_rust_processor MATCHES "^(aarch64|arm64)$")
            set(BOX64_RUST_TARGET "aarch64-unknown-linux-gnu")
        elseif(_rust_processor MATCHES "^(x86_64|AMD64)$")
            set(BOX64_RUST_TARGET "x86_64-unknown-linux-gnu")
        else()
            message(FATAL_ERROR
                "Cannot infer a Rust target for processor "
                "'${_rust_processor}'. Set -DBOX64_RUST_TARGET=<triple>.")
        endif()
    endif()
    unset(_rust_processor)
    message(STATUS "Box64 Rust core: target ${BOX64_RUST_TARGET} (cargo: ${CARGO_EXECUTABLE})")

    # --- Build the staticlib with Cargo -------------------------------------
    set(RUST_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/rust_core")
    set(RUST_CORE_TARGET_DIR "${CMAKE_BINARY_DIR}/rust_core_target")
    set(RUST_CORE_LIB "${RUST_CORE_TARGET_DIR}/${BOX64_RUST_TARGET}/release/libbox64_rust.a")

    file(GLOB_RECURSE RUST_CORE_SOURCES CONFIGURE_DEPENDS
        "${RUST_CORE_DIR}/src/*.rs" "${RUST_CORE_DIR}/Cargo.toml")

    if(ANDROID AND CMAKE_C_COMPILER)
        # rustc needs the NDK clang as linker driver for Android targets.
        add_custom_command(
            OUTPUT "${RUST_CORE_LIB}"
            COMMAND "${CMAKE_COMMAND}" -E env "CARGO_TARGET_DIR=${RUST_CORE_TARGET_DIR}"
                "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=${CMAKE_C_COMPILER}"
                "${CARGO_EXECUTABLE}" build --release --target "${BOX64_RUST_TARGET}"
                --manifest-path "${RUST_CORE_DIR}/Cargo.toml"
            DEPENDS ${RUST_CORE_SOURCES}
            COMMENT "Building Box64 Rust core (${BOX64_RUST_TARGET})"
            VERBATIM)
    else()
        add_custom_command(
            OUTPUT "${RUST_CORE_LIB}"
            COMMAND "${CMAKE_COMMAND}" -E env "CARGO_TARGET_DIR=${RUST_CORE_TARGET_DIR}"
                "${CARGO_EXECUTABLE}" build --release --target "${BOX64_RUST_TARGET}"
                --manifest-path "${RUST_CORE_DIR}/Cargo.toml"
            DEPENDS ${RUST_CORE_SOURCES}
            COMMENT "Building Box64 Rust core (${BOX64_RUST_TARGET})"
            VERBATIM)
    endif()

    add_custom_target(box64_rust_core_build DEPENDS "${RUST_CORE_LIB}")

    add_library(box64_rust STATIC IMPORTED GLOBAL)
    set_target_properties(box64_rust PROPERTIES IMPORTED_LOCATION "${RUST_CORE_LIB}")
    add_dependencies(box64_rust box64_rust_core_build)
    if(ANDROID)
        # std for aarch64-linux-android references Bionic's log/dl/m.
        target_link_libraries(box64_rust INTERFACE log dl m)
    endif()

    # Every C file compiled with the flag can include "box64_rust.h" and call
    # the #[no_mangle] extern "C" functions of the crate.
    add_compile_definitions(BOX64_WITH_RUST_CORE=1)

    # --- Regenerate the C header when cbindgen is available ------------------
    if(CBINDGEN_EXECUTABLE)
        add_custom_command(
            OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/src/include/box64_rust.h"
            COMMAND "${CBINDGEN_EXECUTABLE}"
                --config "${RUST_CORE_DIR}/cbindgen.toml"
                --output "${CMAKE_CURRENT_SOURCE_DIR}/src/include/box64_rust.h"
                "${RUST_CORE_DIR}"
            DEPENDS ${RUST_CORE_SOURCES} "${RUST_CORE_DIR}/cbindgen.toml"
            COMMENT "Regenerating src/include/box64_rust.h with cbindgen"
            VERBATIM)
        add_custom_target(box64_rust_header
            DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/include/box64_rust.h")
    endif()
endif()
