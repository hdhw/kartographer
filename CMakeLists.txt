cmake_minimum_required(VERSION 3.21)

project(kartographer
        VERSION 1.0.0
        DESCRIPTION "Minimal C++ kernel driver mapper for Windows x64"
        LANGUAGES CXX)

# ------------------------------------------------------------------------------
# Language settings: C++17, no compiler extensions, MSVC frontend only.
# ------------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Kartographer only supports x64 targets (memory mapping of AMD64 images).")
endif()

# ------------------------------------------------------------------------------
# The binary. karto.exe is a console application (wmain entry point) so that it
# can be launched from a shell, by double click or by dropping a file onto it.
# ------------------------------------------------------------------------------
add_executable(karto
        src/cli.cpp
        src/kernel.cpp
        src/log.cpp
        src/main.cpp
        src/mapper.cpp
        src/nt_types.hpp
        src/pe.cpp
        src/text.cpp
        src/vuln.cpp)

set_target_properties(karto PROPERTIES
        OUTPUT_NAME "karto"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

target_include_directories(karto PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_compile_definitions(karto PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS)

# /W4 with zero warnings is a hard requirement; nothing suppresses it.
target_compile_options(karto PRIVATE
        /W4
        /permissive-
        /Zc:__cplusplus
        /EHsc)

# Session/memory subsystem: advapi32 for the SCM (bridge driver service),
# shell32 for ShellExecuteEx (auto-elevation).
target_link_libraries(karto PRIVATE advapi32 shell32)

target_link_options(karto PRIVATE
        /SUBSYSTEM:CONSOLE
        /MANIFEST:NO)

# ------------------------------------------------------------------------------
# The vendored signed driver used as the kernel primitive.
# ------------------------------------------------------------------------------
set(KARTO_VENDOR_DRIVER "${CMAKE_CURRENT_SOURCE_DIR}/vendor/iqvw64e.sys" CACHE FILEPATH
        "Path to the vendored signed bridge driver (iqvw64e.sys)")

if(EXISTS "${KARTO_VENDOR_DRIVER}")
    message(STATUS "Kartographer: vendored bridge driver found at ${KARTO_VENDOR_DRIVER}")
else()
    message(WARNING "Kartographer: vendor/iqvw64e.sys was not found; karto.exe will refuse to map images.")
endif()

# ------------------------------------------------------------------------------
# Optional cross-check against a real Windows Driver Kit installation. See
# src/nt_types.hpp for why the WDK is not required to build: WDK km headers
# (ntddk.h and friends) cannot be included from a user-mode translation unit
# at /W4 without mass warning suppression, so the handful of kernel layouts
# the mapper needs are mirrored in-tree with the WDK layout as the source of
# truth. With a WDK present, the check below still validates that the mirror
# stays in sync with the kit.
# ------------------------------------------------------------------------------
option(KARTO_USE_WDK "Compile the WDK ABI conformance check (requires a Windows Driver Kit)" OFF)

if(KARTO_USE_WDK)
    find_path(KARTO_WDK_KM_INCLUDE_DIR
            NAMES ntddk.h wdm.h
            HINTS
            "$ENV{WDKContentRoot}"
            "C:/Program Files (x86)/Windows Kits/10/Include"
            PATH_SUFFIXES km)
    if(KARTO_WDK_KM_INCLUDE_DIR)
        message(STATUS "Kartographer: WDK km headers found at ${KARTO_WDK_KM_INCLUDE_DIR}")
        add_compile_definitions(KARTO_HAVE_WDK=1)
        target_include_directories(karto SYSTEM PRIVATE "${KARTO_WDK_KM_INCLUDE_DIR}")
    else()
        message(WARNING "Kartographer: KARTO_USE_WDK is on but no WDK km headers were found.")
    endif()
endif()

# ------------------------------------------------------------------------------
# Tests: the build never touches the kernel, so the test target only exercises
# argument handling and PE validation.
# ------------------------------------------------------------------------------
option(KARTO_BUILD_TESTS "Build the offline validation tests" ON)
if(KARTO_BUILD_TESTS)
    enable_testing()
    add_test(NAME no_arguments_rejected COMMAND karto)
    set_tests_properties(no_arguments_rejected PROPERTIES
            PASS_REGULAR_EXPRESSION "no path was supplied")
endif()