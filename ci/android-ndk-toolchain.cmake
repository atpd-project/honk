# BoringSSL includes its test-only Google Benchmark subtree when CMake's
# BUILD_TESTING default is left enabled. Its feature probes cannot execute
# while cross-compiling, so keep tests out of the production Android build.
set(BUILD_TESTING OFF CACHE BOOL "Disable BoringSSL tests for Android" FORCE)

# Keep the NDK ABI, API floor and C++ runtime aligned with ci/build-android.sh.
set(ANDROID_ABI arm64-v8a CACHE STRING "Android ABI" FORCE)
if(DEFINED ENV{ANDROID_API_LEVEL})
  set(_HONK_ANDROID_PLATFORM "android-$ENV{ANDROID_API_LEVEL}")
else()
  set(_HONK_ANDROID_PLATFORM android-29)
endif()
set(ANDROID_PLATFORM "${_HONK_ANDROID_PLATFORM}" CACHE STRING "Android API level" FORCE)
set(ANDROID_STL c++_static CACHE STRING "Android C++ runtime" FORCE)

if(NOT DEFINED ENV{ANDROID_NDK_HOME})
  message(FATAL_ERROR "ANDROID_NDK_HOME is required")
endif()

include("$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")
