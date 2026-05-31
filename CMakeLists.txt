cmake_minimum_required(VERSION 3.20)
project(aws_profile_hider_windows C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_compile_definitions(_CRT_SECURE_NO_WARNINGS UNICODE _UNICODE WIN32_LEAN_AND_MEAN)

# Single output dir so aph-hook64.dll lands next to the launcher exe.
set(BIN_DIR ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${BIN_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${BIN_DIR})

include(FetchContent)
FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG        master
)
FetchContent_MakeAvailable(minhook)

# ---- launcher executable ----
add_executable(aws-profile-hider
    src/main.c
    src/config_redact.c
    src/pathutil.c
    src/inject.c
)
target_include_directories(aws-profile-hider PRIVATE src)

# ---- injected hook DLL (x64) ----
add_library(aph-hook64 SHARED
    hook/dllmain.c
    hook/hooks.c
    src/pathutil.c
    src/inject.c
)
target_include_directories(aph-hook64 PRIVATE src hook ${minhook_SOURCE_DIR}/include)
target_link_libraries(aph-hook64 PRIVATE minhook)
set_target_properties(aph-hook64 PROPERTIES PREFIX "" OUTPUT_NAME "aph-hook64")
