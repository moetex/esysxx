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
add_executable(esysxx main.cpp parser.hpp parser.cpp)
target_link_libraries(esysxx PRIVATE PkgConfig::TSS2)


