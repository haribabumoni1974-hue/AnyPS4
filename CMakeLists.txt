cmake_minimum_required(VERSION 3.24)
project(AnyPS4 VERSION 0.2.0 LANGUAGES CXX)

option(ANYPS4_BUILD_QT "Build the optional Qt 6 desktop inspector" ON)
option(ANYPS4_BUILD_TESTS "Build unit tests" ON)
option(ANYPS4_SANITIZE "Build with AddressSanitizer (needs Clang or GCC)" OFF)
option(ANYPS4_BUILD_FUZZERS "Build the libFuzzer harness and the seed corpus generator" OFF)

if(ANYPS4_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR
            "ANYPS4_SANITIZE requires Clang or GCC: the MSVC AddressSanitizer runtime "
            "is not installed on this machine. Configure a separate tree with "
            "clang++ as described in docs/SECURITY.md.")
    endif()
    message(STATUS "AddressSanitizer enabled (${CMAKE_CXX_COMPILER_ID})")
    add_compile_options(-fsanitize=address -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Metadata inspection layer. One translation unit per concern so the standard
# ELF64 decoding, the metadata passes, the PS4 identification and the two report
# writers stay separable (see docs/ARCHITECTURE.md).
add_library(anyps4_core
    src/inspect.cpp
    src/elf/header.cpp
    src/elf/names.cpp
    src/elf/tables.cpp
    src/inspect/symbols.cpp
    src/inspect/dynamic.cpp
    src/inspect/relocs.cpp
    src/inspect/notes.cpp
    src/ps4/identify.cpp
    src/report/text.cpp
    src/report/json.cpp
)
target_include_directories(anyps4_core
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_features(anyps4_core PUBLIC cxx_std_23)

if(MSVC)
    target_compile_options(anyps4_core PRIVATE /W4 /permissive- /EHsc)
    target_compile_definitions(anyps4_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
else()
    target_compile_options(anyps4_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

add_executable(anyps4-inspect apps/cli/main.cpp)
target_link_libraries(anyps4-inspect PRIVATE anyps4_core)

if(ANYPS4_BUILD_QT)
    find_package(Qt6 COMPONENTS Widgets QUIET)
    if(Qt6_FOUND)
        qt_standard_project_setup()
        qt_add_executable(anyps4-qt
            apps/qt/main.cpp
            apps/qt/main_window.cpp
            apps/qt/main_window.hpp
        )
        target_link_libraries(anyps4-qt PRIVATE anyps4_core Qt6::Widgets)
        target_include_directories(anyps4-qt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/apps/qt)

        if(ANYPS4_BUILD_TESTS)
            # Console test binary: drives the real MainWindow on the offscreen platform.
            add_executable(anyps4-gui-tests
                tests/gui_smoke.cpp
                apps/qt/main_window.cpp
                apps/qt/main_window.hpp
            )
            target_link_libraries(anyps4-gui-tests PRIVATE anyps4_core Qt6::Widgets)
            target_include_directories(anyps4-gui-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/apps/qt)
        endif()
    else()
        message(WARNING "Qt 6 Widgets was not found. The CLI will still be built; install Qt 6 to enable anyps4-qt.")
    endif()
endif()

if(ANYPS4_BUILD_TESTS)
    enable_testing()
    add_executable(anyps4-tests tests/test_elf64.cpp)
    target_link_libraries(anyps4-tests PRIVATE anyps4_core)
    add_test(NAME anyps4-tests COMMAND anyps4-tests)

    if(TARGET anyps4-gui-tests)
        add_test(NAME anyps4-gui-tests COMMAND anyps4-gui-tests)
        # The Qt DLLs live outside the build tree; prepend them so the test can
        # start without a globally configured PATH, and run it offscreen.
        set_tests_properties(anyps4-gui-tests PROPERTIES
            ENVIRONMENT_MODIFICATION
                "PATH=path_list_prepend:$<TARGET_FILE_DIR:Qt6::Core>;QT_QPA_PLATFORM=set:offscreen")
    endif()
endif()

# Fuzzing support. The corpus generator builds with any compiler; the harness
# needs libFuzzer, which ships with Clang.
if(ANYPS4_BUILD_FUZZERS)
    add_executable(anyps4-corpus tools/fuzz/make_corpus.cpp)
    target_link_libraries(anyps4-corpus PRIVATE anyps4_core)

    # Deterministic, structure-aware mutation driver. It needs no libFuzzer, so
    # it is the fuzzing fallback available with MSVC alone.
    add_executable(anyps4-mutate tools/fuzz/mutate_driver.cpp)
    target_link_libraries(anyps4-mutate PRIVATE anyps4_core)

    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        add_executable(anyps4-fuzz tools/fuzz/fuzz_inspect.cpp)
        target_link_libraries(anyps4-fuzz PRIVATE anyps4_core)
        target_compile_options(anyps4-fuzz PRIVATE -fsanitize=fuzzer,address -O1 -g)
        target_link_options(anyps4-fuzz PRIVATE -fsanitize=fuzzer,address)
    else()
        message(WARNING
            "anyps4-fuzz needs Clang (libFuzzer); it was not generated. Build it with the "
            "clang++ command documented in docs/SECURITY.md.")
    endif()
endif()

install(TARGETS anyps4-inspect RUNTIME DESTINATION bin)
