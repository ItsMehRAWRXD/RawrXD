cmake_minimum_required(VERSION 3.20)
project(adaptive_throughput_lock_smoke LANGUAGES CXX)

add_executable(adaptive_throughput_lock_smoke adaptive_throughput_lock_smoke.cpp
    ${CMAKE_SOURCE_DIR}/src/deep2/KVCache.cpp
    ${CMAKE_SOURCE_DIR}/src/deep2/AttnCertProbe.cpp)
target_include_directories(adaptive_throughput_lock_smoke PRIVATE
    ${CMAKE_SOURCE_DIR}/src/deep2)
target_compile_features(adaptive_throughput_lock_smoke PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(adaptive_throughput_lock_smoke PRIVATE /W4 /WX /EHsc
        $<$<CONFIG:Release>:/O2>
        $<$<CONFIG:Debug>:/Od>
        $<$<CONFIG:Debug>:/RTC1>)
else()
    target_compile_options(adaptive_throughput_lock_smoke PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
add_test(NAME adaptive_throughput_lock_smoke_test
    COMMAND adaptive_throughput_lock_smoke)
