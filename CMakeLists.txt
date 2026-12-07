cmake_minimum_required(VERSION 3.21)

project(kartographer
        VERSION 1.1.0
        DESCRIPTION "Minimal C++ kernel driver mapper and PE validation suite for Windows x64"
        LANGUAGES CXX)

# ------------------------------------------------------------------------------
# Language settings: C++17, no compiler extensions, MSVC frontend only.
# ------------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Kartographer only supports x64 targets (AMD64 kernel driver images).")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "Kartographer targets MSVC on Windows; configure with the Visual Studio generator.")
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

# ------------------------------------------------------------------------------
# Kartographer sources, grouped by module.
#
#   app/       application flow, configuration, elevation
#   diag/      logging, diagnostics, environment reporting
#   pe/        PE parser and validation (no kernel dependencies)
#   platform/  Windows API layer (bridge driver, kernel bridge)
#   kernel/    the manual map orchestration (the only kernel code path)
#   selftest/  the offline test suite, linked into karto.exe and karto_tests
#   text.*     shared text helpers
# ------------------------------------------------------------------------------
set(KARTO_APP_SOURCES
        src/app/application.cpp
        src/app/config.cpp
        src/app/elevate.cpp
        src/app/main.cpp)

set(KARTO_DIAG_SOURCES
        src/diag/diagnostics.cpp
        src/diag/log.cpp)

set(KARTO_PE_SOURCES
        src/pe/image.cpp
        src/pe/validate.cpp)

set(KARTO_PLATFORM_SOURCES
        src/platform/bridge_driver.cpp
        src/platform/kernel_bridge.cpp)

set(KARTO_KERNEL_SOURCES
        src/kernel/mapper.cpp)

set(KARTO_SELFTEST_SOURCES
        src/selftest/executable_tests.cpp
        src/selftest/pe_fixtures.cpp
        src/selftest/pe_tests.cpp
        src/selftest/platform_tests.cpp
        src/selftest/resource_tests.cpp
        src/selftest/selftest.cpp)

set(KARTO_COMMON_SOURCES
        src/text.cpp)

add_executable(karto
        ${KARTO_APP_SOURCES}
        ${KARTO_DIAG_SOURCES}
        ${KARTO_PE_SOURCES}
        ${KARTO_PLATFORM_SOURCES}
        ${KARTO_KERNEL_SOURCES}
        ${KARTO_SELFTEST_SOURCES}
        ${KARTO_COMMON_SOURCES})

set_target_properties(karto PROPERTIES
        OUTPUT_NAME "karto"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

target_include_directories(karto PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_compile_definitions(karto PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS)

# /W4 with zero warnings is a hard requirement; nothing suppresses it.
# /sdl adds the extra security-relevant CRT and language checks.
target_compile_options(karto PRIVATE
        /W4
        /permissive-
        /Zc:__cplusplus
        /EHsc
        /sdl)

# Hardening: control flow guard, NX compat, no dynamic base tricks.
target_link_options(karto PRIVATE
        /SUBSYSTEM:CONSOLE
        /MANIFEST:NO
        /NXCOMPAT
        /DYNAMICBASE
        /GUARD:CF)

# Advapi32 for the Service Control Manager (bridge driver service), shell32 for
# ShellExecuteEx (auto-elevation).
target_link_libraries(karto PRIVATE advapi32 shell32)

# ------------------------------------------------------------------------------
# The offline test suite as its own executable. It shares the suite sources with
# karto.exe so `--self-test` and `karto_tests` always run the same cases.
# ------------------------------------------------------------------------------
option(KARTO_BUILD_TESTS "Build the karto_tests executable" ON)

if(KARTO_BUILD_TESTS)
    add_executable(karto_tests
            ${KARTO_SELFTEST_SOURCES}
            src/selftest/main.cpp
            ${KARTO_DIAG_SOURCES}
            ${KARTO_PE_SOURCES}
            ${KARTO_PLATFORM_SOURCES}
            src/app/config.cpp
            ${KARTO_COMMON_SOURCES})

    set_target_properties(karto_tests PROPERTIES
            OUTPUT_NAME "karto_tests"
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

    target_include_directories(karto_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

    target_compile_definitions(karto_tests PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
            _CRT_SECURE_NO_WARNINGS)

    target_compile_options(karto_tests PRIVATE
            /W4
            /permissive-
            /Zc:__cplusplus
            /EHsc
            /sdl)

    target_link_options(karto_tests PRIVATE
            /SUBSYSTEM:CONSOLE
            /MANIFEST:NO
            /NXCOMPAT
            /DYNAMICBASE
            /GUARD:CF)

    target_link_libraries(karto_tests PRIVATE advapi32)

    enable_testing()
    add_test(NAME offline_test_suite COMMAND karto_tests)
    add_test(NAME self_test_matches_suite COMMAND karto --self-test)
endif()

# ------------------------------------------------------------------------------
# Install rules: the binary and the vendored bridge driver it needs.
# ------------------------------------------------------------------------------
install(TARGETS karto RUNTIME DESTINATION bin)
if(KARTO_BUILD_TESTS)
    install(TARGETS karto_tests RUNTIME DESTINATION bin)
endif()
install(FILES README.md LICENSE DESTINATION .)
install(DIRECTORY vendor/ DESTINATION vendor FILES_MATCHING PATTERN "*.sys")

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