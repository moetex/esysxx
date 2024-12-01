cmake_minimum_required(VERSION 3.31.0)

project(esysxx CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_link_options(-static-libstdc++ -static-libgcc)

find_package(PkgConfig REQUIRED)
pkg_check_modules(TSS2 REQUIRED IMPORTED_TARGET
    tss2-esys,
    tss2-tctildr
    tss2-rc
)


include(FetchContent)
FetchContent_Declare(
    fmt
    GIT_REPOSITORY https://github.com/fmtlib/fmt
    GIT_TAG 11.0.2
)

FetchContent_MakeAvailable(fmt)


add_executable(esysxx main.cpp device.hpp parser.hpp parser.cpp)
target_link_libraries(esysxx PRIVATE PkgConfig::TSS2 fmt::fmt)


