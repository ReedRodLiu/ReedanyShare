cmake_minimum_required(VERSION 3.20)

project(AnyShareNativeWindows LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(anyshare_native_windows_core STATIC src/synthetic_catalog.cpp src/versioned_catalog.cpp src/versioned_bridge.cpp src/versioned_resilience.cpp)
target_include_directories(anyshare_native_windows_core PUBLIC src)
target_compile_features(anyshare_native_windows_core PUBLIC cxx_std_17)

add_executable(anyshare_native_windows_tests tests/native_core_tests.cpp)
target_link_libraries(anyshare_native_windows_tests PRIVATE anyshare_native_windows_core)
target_compile_features(anyshare_native_windows_tests PRIVATE cxx_std_17)

enable_testing()
add_test(NAME synthetic_core COMMAND anyshare_native_windows_tests)

if(WIN32)
    if(NOT DEFINED ENV{WindowsSdkDir})
        message(FATAL_ERROR "WindowsSdkDir is unavailable. Run CMake from a Visual Studio developer shell or scripts/build.ps1")
    endif()
    file(TO_CMAKE_PATH "$ENV{WindowsSdkDir}" ASNW_WINDOWS_SDK_DIR)
    string(REGEX REPLACE "[/\\\\]+$" "" ASNW_WINDOWS_SDK_DIR "${ASNW_WINDOWS_SDK_DIR}")

    set(CPPWINRT_INCLUDE_DIR "")
    if(DEFINED ENV{WindowsSDKVersion})
        set(ASNW_WINDOWS_SDK_VERSION "$ENV{WindowsSDKVersion}")
        string(REGEX REPLACE "[/\\\\]+$" "" ASNW_WINDOWS_SDK_VERSION "${ASNW_WINDOWS_SDK_VERSION}")
        set(CPPWINRT_INCLUDE_DIR
            "${ASNW_WINDOWS_SDK_DIR}/Include/${ASNW_WINDOWS_SDK_VERSION}/cppwinrt")
    endif()

    if(NOT EXISTS "${CPPWINRT_INCLUDE_DIR}")
        file(
            GLOB CPPWINRT_INCLUDE_ROOTS
            LIST_DIRECTORIES true
            "${ASNW_WINDOWS_SDK_DIR}/Include/*/cppwinrt")
        list(SORT CPPWINRT_INCLUDE_ROOTS)
        if(NOT CPPWINRT_INCLUDE_ROOTS)
            message(FATAL_ERROR "The Windows SDK C++/WinRT headers were not found below ${ASNW_WINDOWS_SDK_DIR}")
        endif()
        list(GET CPPWINRT_INCLUDE_ROOTS -1 CPPWINRT_INCLUDE_DIR)
    endif()

    target_link_libraries(anyshare_native_windows_core PUBLIC cldapi)

    add_executable(AnyShareNativeWindows src/main.cpp src/cfapi_provider.cpp)
    target_include_directories(AnyShareNativeWindows PRIVATE "${CPPWINRT_INCLUDE_DIR}")
    target_link_libraries(
        AnyShareNativeWindows
        PRIVATE
            anyshare_native_windows_core
            cldapi
            windowsapp
            shell32
            ole32
            advapi32)
    target_compile_definitions(
        AnyShareNativeWindows
        PRIVATE
            UNICODE
            _UNICODE
            NOMINMAX
            WIN32_LEAN_AND_MEAN
            _SILENCE_EXPERIMENTAL_COROUTINE_DEPRECATION_WARNINGS)
    if(MSVC)
        target_compile_options(
            AnyShareNativeWindows
            PRIVATE /W4 /permissive- /utf-8 /EHsc)
    endif()
endif()

if(MSVC)
    target_compile_options(
        anyshare_native_windows_core
        PRIVATE /W4 /permissive- /utf-8)
    target_compile_options(
        anyshare_native_windows_tests
        PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(
        anyshare_native_windows_core
        PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_compile_options(
        anyshare_native_windows_tests
        PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
