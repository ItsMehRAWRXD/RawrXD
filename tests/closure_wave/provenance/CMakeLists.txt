cmake_minimum_required(VERSION 3.20)
project(RawrXDWave14IsolatedContracts LANGUAGES CXX)
enable_testing()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(RAWRXD_REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../..")

add_executable(model_provenance_regression "../model_provenance_regression.cpp")
target_include_directories(model_provenance_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME model_provenance_regression COMMAND model_provenance_regression)

# The source's terminal-state contract already has a portable native fixture
# in the main closure suite; repeat it here to avoid central CMake collisions.
add_executable(deep2_stream_completion_regression
    "../deep2_stream_completion_regression.cpp")
target_include_directories(deep2_stream_completion_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_stream_completion_regression
    COMMAND deep2_stream_completion_regression)
