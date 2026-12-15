# SPDX-License-Identifier: MIT
# Toolchain de cross-compilación para Android ARM64 (API 28+ por defecto)
# usando el NDK oficial. Pensado para builds con -DANDROID=ON (no Termux).
#
# Uso:
#   export ANDROID_NDK=/opt/android-ndk-r26
#   cmake -S . -B build-android \
#         -DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/android-aarch64-toolchain.cmake \
#         -DARM_DYNAREC=ON -DBOX64_RUST_CORE=ON -DBOX64_RUST_TARGET=aarch64-linux-android \
#         -DCMAKE_BUILD_TYPE=RelWithDebInfo
#
# Notas:
# - El NDK se localiza en $ANDROID_NDK, -DANDROID_NDK=... o
#   $ANDROID_HOME/ndk/<última versión> / $ANDROID_SDK_ROOT/ndk/*.
# - BOX64_RUST_TARGET debe ser aarch64-linux-android<API> acorde a
#   ANDROID_PLATFORM (ver Box64RustCore.cmake). Sin NDK este fichero
#   falla con un error claro en tiempo de configuración.

set(CMAKE_SYSTEM_NAME Android)
# Escape hatch documented by CMake's Platform/Android-Determine: custom
# toolchain files set CMAKE_SYSTEM_VERSION to 1 so CMake does not apply
# its own Android NDK detection (we select compilers/sysroot below).
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(ANDROID_PLATFORM_LEVEL 28 CACHE STRING "Nivel de API de Android (28 por defecto: glob/pthread API28)")

if(DEFINED ANDROID_NDK AND ANDROID_NDK)
    set(_ndk "${ANDROID_NDK}")
elseif(NOT "$ENV{ANDROID_NDK}" STREQUAL "")
    set(_ndk "$ENV{ANDROID_NDK}")
else()
    foreach(_base "$ENV{ANDROID_HOME}" "$ENV{ANDROID_SDK_ROOT}" "$ENV{ANDROID_SDK_HOME}")
        if(_base AND EXISTS "${_base}/ndk")
            file(GLOB _ndk_candidates "${_base}/ndk/*")
            if(_ndk_candidates)
                list(SORT _ndk_candidates)
                list(GET _ndk_candidates -1 _ndk)
                break()
            endif()
        endif()
    endforeach()
endif()

if(NOT _ndk OR NOT EXISTS "${_ndk}/toolchains/llvm/prebuilt")
    message(FATAL_ERROR
        "No se encuentra el Android NDK. Define ANDROID_NDK=<ruta>, "
        "-DANDROID_NDK=<ruta> o instala el NDK en $ANDROID_HOME/ndk/*.")
endif()

set(_llvm_bin "${_ndk}/toolchains/llvm/prebuilt/${CMAKE_HOST_SYSTEM_NAME}-${CMAKE_HOST_SYSTEM_PROCESSOR}/bin")
if(NOT EXISTS "${_llvm_bin}/clang")
    # El nombre del host prebuilt varía (linux-x86_64 en Linux).
    file(GLOB _llvm_bins "${_ndk}/toolchains/llvm/prebuilt/*/bin/clang")
    if(NOT _llvm_bins)
        message(FATAL_ERROR "NDK sin clang en ${_ndk}/toolchains/llvm/prebuilt")
    endif()
    list(GET _llvm_bins 0 _clang)
    string(REGEX REPLACE "/clang$" "" _llvm_bin "${_clang}")
endif()

set(CMAKE_C_COMPILER   "${_llvm_bin}/clang" CACHE FILEPATH "Clang del NDK" FORCE)
set(CMAKE_CXX_COMPILER "${_llvm_bin}/clang++" CACHE FILEPATH "Clang++ del NDK" FORCE)
set(CMAKE_ASM_COMPILER "${_llvm_bin}/clang" CACHE FILEPATH "Clang del NDK (ASM)" FORCE)
set(CMAKE_AR           "${_llvm_bin}/llvm-ar" CACHE FILEPATH "llvm-ar del NDK" FORCE)
set(CMAKE_RANLIB       "${_llvm_bin}/llvm-ranlib" CACHE FILEPATH "llvm-ranlib del NDK" FORCE)

string(REGEX REPLACE "/bin$" "" _llvm_host "${_llvm_bin}")
set(CMAKE_SYSROOT "${_llvm_host}/sysroot")
set(_target "aarch64-linux-android${ANDROID_PLATFORM_LEVEL}")
add_compile_definitions(__ANDROID__)
set(CMAKE_C_FLAGS_INIT "--target=${_target}")
set(CMAKE_CXX_FLAGS_INIT "--target=${_target}")
set(CMAKE_ASM_FLAGS_INIT "--target=${_target}")
# Fase 9: 16 KiB page alignment for PT_LOAD segments (Android 15+ /
# Google Play requirement for arm64-v8a). max-page-size also aligns the
# segment virtual addresses to 0x4000.
set(CMAKE_EXE_LINKER_FLAGS_INIT "--target=${_target} -Wl,-z,max-page-size=16384")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "--target=${_target} -Wl,-z,max-page-size=16384")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
