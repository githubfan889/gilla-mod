cmake_minimum_required(VERSION 3.18)
project(modkit_gilla LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Source files
set(SOURCES
    src/main.cpp
    src/il2cpp.cpp
    src/hooks.cpp
)

# Build as shared library — output name: libmodkit_gilla.so
# This matches the existing loadLibrary("modkit_gilla") in the patched APK
add_library(modkit_gilla SHARED ${SOURCES})

# Include directories
target_include_directories(modkit_gilla PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
)

# Link system libraries only (using built-in inline hook, no Dobby needed)
target_link_libraries(modkit_gilla
    log       # Android logging
    dl        # dlopen/dlsym
)

# Strip for release
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -s")
