cmake_minimum_required(VERSION 3.16)
project(quantelope_pqc LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

set(QUANTELOPE_PQC_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/sp8de_pqc.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/sp8de_mldsa.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/sp8de_wots_ratchet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/pqc_core.cpp
)

# 1. Static archive linked directly into Quantelope `libfc` and `eosio_chain` (`quanteloped`)
add_library(sp8de_pqc_static STATIC ${QUANTELOPE_PQC_SOURCES})
set_target_properties(sp8de_pqc_static PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(sp8de_pqc_static
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(sp8de_pqc_static PUBLIC SP8DE_STATIC_BUILD QUANTELOPE_STATIC_BUILD)
target_link_libraries(sp8de_pqc_static PUBLIC Threads::Threads)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sp8de_pqc_static PRIVATE -O3 -Wall -Wextra -Werror -fno-fast-math)
endif()

# 2. Shared C-ABI library + PQC CLI + CTest suite (both standalone and full Quantelope Spring build)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    enable_testing()
    set(QUANTELOPE_PQC_CLI_TARGET quantelope-util)
else()
    # Inside full `spring/`, `programs/spring-util` defines `quantelope-util`, so expose `quantelope-pqc`
    set(QUANTELOPE_PQC_CLI_TARGET quantelope-pqc)
endif()

add_library(quantelope_core SHARED ${QUANTELOPE_PQC_SOURCES})
target_include_directories(quantelope_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(quantelope_core PRIVATE SP8DE_PQC_BUILDING_DLL QUANTELOPE_CORE_BUILDING_DLL)
target_link_libraries(quantelope_core PUBLIC Threads::Threads)
if(MINGW)
    set_target_properties(quantelope_core PROPERTIES PREFIX "lib")
    target_link_options(quantelope_core PRIVATE -static -static-libgcc -static-libstdc++)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(quantelope_core PRIVATE -O3 -Wall -Wextra -Werror -fno-fast-math)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cli/quantelope_util_main.cpp")
    add_executable(${QUANTELOPE_PQC_CLI_TARGET} ${CMAKE_CURRENT_SOURCE_DIR}/cli/quantelope_util_main.cpp)
    target_link_libraries(${QUANTELOPE_PQC_CLI_TARGET} PRIVATE sp8de_pqc_static)
    if(MINGW)
        target_link_options(${QUANTELOPE_PQC_CLI_TARGET} PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${QUANTELOPE_PQC_CLI_TARGET} PRIVATE -O3 -Wall -Wextra -Werror)
    endif()
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/quantelope_pqc_tests.cpp")
    add_executable(quantelope_pqc_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests/quantelope_pqc_tests.cpp)
    target_link_libraries(quantelope_pqc_tests PRIVATE sp8de_pqc_static)
    if(MINGW)
        target_link_options(quantelope_pqc_tests PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(quantelope_pqc_tests PRIVATE -O3 -Wall -Wextra -Werror)
    endif()
    add_test(NAME quantelope_pqc_tests COMMAND quantelope_pqc_tests)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/quantelope_v2_consensus_tests.cpp")
    add_executable(quantelope_v2_consensus_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests/quantelope_v2_consensus_tests.cpp)
    target_link_libraries(quantelope_v2_consensus_tests PRIVATE sp8de_pqc_static)
    if(MINGW)
        target_link_options(quantelope_v2_consensus_tests PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(quantelope_v2_consensus_tests PRIVATE -O3 -Wall -Wextra -Werror)
    endif()
    add_test(NAME quantelope_v2_consensus_tests COMMAND quantelope_v2_consensus_tests)
endif()
