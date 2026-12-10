# CMake generated Testfile for 
# Source directory: F:/rawrxd/.kilo/worktrees/ce-integration
# Build directory: F:/rawrxd/.kilo/worktrees/ce-integration/.verify/cmake-build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test(Deep2Engine_SmokeTest "F:/rawrxd/.kilo/worktrees/ce-integration/.verify/cmake-build/bin/Deep2Engine_Benchmark.exe" "--help")
set_tests_properties(Deep2Engine_SmokeTest PROPERTIES  WORKING_DIRECTORY "F:/rawrxd/.kilo/worktrees/ce-integration/.verify/cmake-build" _BACKTRACE_TRIPLES "F:/rawrxd/.kilo/worktrees/ce-integration/CMakeLists.txt;182;add_test;F:/rawrxd/.kilo/worktrees/ce-integration/CMakeLists.txt;0;")
add_test(MetadataParity_Phi3 "F:/rawrxd/.kilo/worktrees/ce-integration/.verify/cmake-build/bin/test_metadata_parity.exe" "G:/~dev/rawrxd/models/phi3-mini-Q2_K.gguf")
set_tests_properties(MetadataParity_Phi3 PROPERTIES  WORKING_DIRECTORY "F:/rawrxd/.kilo/worktrees/ce-integration/.verify/cmake-build" _BACKTRACE_TRIPLES "F:/rawrxd/.kilo/worktrees/ce-integration/CMakeLists.txt;187;add_test;F:/rawrxd/.kilo/worktrees/ce-integration/CMakeLists.txt;0;")
