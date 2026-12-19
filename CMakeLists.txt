cmake_minimum_required(VERSION 3.20)
project(venice_hwid LANGUAGES CXX)

if (NOT MSVC)
    message(FATAL_ERROR "MSVC فقط")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- إيجاد WDK من كل المسارات المحتملة ---
set(WDK_INC "")
set(WDK_LIB "")

# 1. Include (ntddk.h)
file(GLOB _inc_a "$ENV{ProgramFiles\(x86\)}/Windows Kits/10/Include/*/km")
file(GLOB _inc_b "$ENV{ProgramFiles}/Windows Kits/10/Include/*/km")
file(GLOB_RECURSE _inc_c LIST_DIRECTORIES true "${CMAKE_SOURCE_DIR}/packages/*/c/Include/*/km")
file(GLOB_RECURSE _inc_d LIST_DIRECTORIES true "$ENV{USERPROFILE}/.nuget/packages/*/c/Include/*/km")
foreach(_p IN LISTS _inc_a _inc_b _inc_c _inc_d)
    if (NOT WDK_INC AND EXISTS "${_p}/ntddk.h")
        set(WDK_INC "${_p}")
    endif()
endforeach()

# 2. Lib (BufferOverflowK.lib)
file(GLOB _lib_a "$ENV{ProgramFiles\(x86\)}/Windows Kits/10/Lib/*/km/x64")
file(GLOB _lib_b "$ENV{ProgramFiles}/Windows Kits/10/Lib/*/km/x64")
file(GLOB_RECURSE _lib_c LIST_DIRECTORIES true "${CMAKE_SOURCE_DIR}/packages/*/c/Lib/*/km/x64")
file(GLOB_RECURSE _lib_d LIST_DIRECTORIES true "$ENV{USERPROFILE}/.nuget/packages/*/c/Lib/*/km/x64")
foreach(_p IN LISTS _lib_a _lib_b _lib_c _lib_d)
    if (NOT WDK_LIB AND EXISTS "${_p}/BufferOverflowK.lib")
        set(WDK_LIB "${_p}")
    endif()
endforeach()

if (NOT WDK_INC OR NOT WDK_LIB)
    message(FATAL_ERROR "WDK غير مثبّت — لا يوجد ntddk.h أو BufferOverflowK.lib")
endif()
message(STATUS "WDK include: ${WDK_INC}")
message(STATUS "WDK lib    : ${WDK_LIB}")

# --- الدرايفر ---
add_library(spoofer_drv SHARED main.cpp)
target_compile_definitions(spoofer_drv PRIVATE 
    KERNEL_MODE UNICODE _UNICODE _AMD64_ AMD64
)
target_include_directories(spoofer_drv PRIVATE ${WDK_INC} ${WDK_INC}/crt)
target_compile_options(spoofer_drv PRIVATE /kernel /utf-8)
target_link_directories(spoofer_drv PRIVATE ${WDK_LIB})
target_link_libraries(spoofer_drv PRIVATE ntoskrnl hal BufferOverflowK)
set_target_properties(spoofer_drv PROPERTIES
    PREFIX "" SUFFIX ".sys" OUTPUT_NAME "spoofer_drv"
    LINK_FLAGS "/SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry /NODEFAULTLIB /IGNORE:4078")

# --- الـ exe ---
add_executable(venice main.cpp)
target_compile_definitions(venice PRIVATE UNICODE _UNICODE NOMINMAX)
target_compile_options(venice PRIVATE /utf-8 /W3 $<$<CONFIG:Release>:/O2>)
target_link_libraries(venice PRIVATE ntdll psapi)

add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/drv_blob.h
    COMMAND ${CMAKE_COMMAND} -DIN=$<TARGET_FILE:spoofer_drv>
                              -DOUT=${CMAKE_BINARY_DIR}/drv_blob.h
                              -P ${CMAKE_SOURCE_DIR}/embed.cmake
    DEPENDS spoofer_drv
    COMMENT "تضمين الدرايفر داخل الـ exe")
set_source_files_properties(${CMAKE_BINARY_DIR}/drv_blob.h PROPERTIES GENERATED TRUE)
target_include_directories(venice PRIVATE ${CMAKE_BINARY_DIR})
add_custom_target(blob DEPENDS ${CMAKE_BINARY_DIR}/drv_blob.h)
add_dependencies(venice spoofer_drv blob)

set_target_properties(venice PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
