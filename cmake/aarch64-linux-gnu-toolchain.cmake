# SPDX-License-Identifier: MIT
# Toolchain de cross-compilación para ARM64 Linux (glibc).
#
# Uso:
#   cmake -S . -B build-aarch64 \
#         -DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/aarch64-linux-gnu-toolchain.cmake \
#         -DARM_DYNAREC=ON -DBOX64_RUST_CORE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
#   cmake --build build-aarch64 -j$(nproc)
#   qemu-aarch64-static -L <sysroot> build-aarch64/box64 --version
#
# El compilador se busca (prioritario) en:
#   1. $CROSS_PREFIX (p. ej. /opt/arm-gnu-toolchain/bin/aarch64-none-linux-gnu-)
#   2. aarch64-linux-gnu-gcc / aarch64-none-linux-gnu-gcc en PATH
#   3. /usr/bin/aarch64-linux-gnu-gcc (paquetes de distro)

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

if(DEFINED CROSS_PREFIX AND CROSS_PREFIX)
    set(_cross_prefix "${CROSS_PREFIX}")
elseif(DEFINED ENV{CROSS_PREFIX} AND "$ENV{CROSS_PREFIX}")
    set(_cross_prefix "$ENV{CROSS_PREFIX}")
else()
    set(_cross_prefix "")
endif()

if(_cross_prefix)
    set(CMAKE_C_COMPILER   "${_cross_prefix}gcc")
    set(CMAKE_CXX_COMPILER "${_cross_prefix}g++")
    set(CMAKE_AR           "${_cross_prefix}ar")
    set(CMAKE_RANLIB       "${_cross_prefix}ranlib")
else()
    find_program(_aarch64_gcc NAMES aarch64-none-linux-gnu-gcc aarch64-linux-gnu-gcc)
    if(NOT _aarch64_gcc)
        message(FATAL_ERROR
            "No se encuentra compilador aarch64. Instala gcc-aarch64-linux-gnu "
            "o descarga el toolchain oficial de ARM y pasa "
            "-DCROSS_PREFIX=/ruta/al/toolchain/bin/aarch64-none-linux-gnu- "
            "o la variable de entorno CROSS_PREFIX.")
    endif()
    string(REGEX REPLACE "gcc$" "" _cross_prefix "${_aarch64_gcc}")
    set(CMAKE_C_COMPILER   "${_aarch64_gcc}")
    set(CMAKE_CXX_COMPILER "${_cross_prefix}g++")
    set(CMAKE_AR           "${_cross_prefix}ar")
    set(CMAKE_RANLIB       "${_cross_prefix}ranlib")
endif()

# Raíz de búsqueda para la sysroot glibc del toolchain (vacía en distros).
if(DEFINED CROSS_SYSROOT AND CROSS_SYSROOT)
    set(CMAKE_SYSROOT "${CROSS_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH "${CROSS_SYSROOT}")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
