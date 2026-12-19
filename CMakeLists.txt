cmake_minimum_required(VERSION 3.20)
project(venice_hwid LANGUAGES CXX)

if (NOT MSVC)
    message(FATAL_ERROR "MSVC فقط")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB _km "$ENV{ProgramFiles}/Windows Kits/10/Include/*/km")
file(GLOB _lib "$ENV{ProgramFiles}/Windows Kits/10/Lib/*/km/x64")
if (NOT _km OR NOT _lib)
    message(FATAL_ERROR "WDK غير مثبّت — نصّب Windows Driver Kit")
endif()
list(SORT _km)
list(SORT _lib)
list(GET _km -1 WDK_INC)
list(GET _lib -1 WDK_LIB)

add_library(spoofer_drv SHARED main.cpp)
target_compile_definitions(spoofer_drv PRIVATE KERNEL_MODE UNICODE _UNICODE)
target_include_directories(spoofer_drv PRIVATE ${WDK_INC} ${WDK_INC}/crt)
target_compile_options(spoofer_drv PRIVATE /kernel /utf-8)
target_link_directories(spoofer_drv PRIVATE ${WDK_LIB})
target_link_libraries(spoofer_drv PRIVATE ntoskrnl hal BufferOverflowK ntstrsafe)
target_link_options(spoofer_drv PRIVATE /SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry /NODEFAULTLIB:libcntpr)
set_target_properties(spoofer_drv PROPERTIES PREFIX "" SUFFIX ".sys" OUTPUT_NAME "spoofer_drv")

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