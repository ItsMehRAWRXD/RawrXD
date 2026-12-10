# CMake generated Testfile for 
# Source directory: F:/rawrxd/extensions/rawrxd_extension_runtime
# Build directory: G:/VSC0de/Deep2Engine/build2/rawrxd_extension_runtime
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
if(CTEST_CONFIGURATION_TYPE MATCHES "^([Dd][Ee][Bb][Uu][Gg])$")
  add_test(RAWRXD_EXTENSION_RUNTIME_001 "G:/VSC0de/Deep2Engine/build2/bin/Debug/rawr-extension-cert.exe")
  set_tests_properties(RAWRXD_EXTENSION_RUNTIME_001 PROPERTIES  _BACKTRACE_TRIPLES "F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;196;add_test;F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Rr][Ee][Ll][Ee][Aa][Ss][Ee])$")
  add_test(RAWRXD_EXTENSION_RUNTIME_001 "G:/VSC0de/Deep2Engine/build2/bin/Release/rawr-extension-cert.exe")
  set_tests_properties(RAWRXD_EXTENSION_RUNTIME_001 PROPERTIES  _BACKTRACE_TRIPLES "F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;196;add_test;F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Mm][Ii][Nn][Ss][Ii][Zz][Ee][Rr][Ee][Ll])$")
  add_test(RAWRXD_EXTENSION_RUNTIME_001 "G:/VSC0de/Deep2Engine/build2/bin/MinSizeRel/rawr-extension-cert.exe")
  set_tests_properties(RAWRXD_EXTENSION_RUNTIME_001 PROPERTIES  _BACKTRACE_TRIPLES "F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;196;add_test;F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Rr][Ee][Ll][Ww][Ii][Tt][Hh][Dd][Ee][Bb][Ii][Nn][Ff][Oo])$")
  add_test(RAWRXD_EXTENSION_RUNTIME_001 "G:/VSC0de/Deep2Engine/build2/bin/RelWithDebInfo/rawr-extension-cert.exe")
  set_tests_properties(RAWRXD_EXTENSION_RUNTIME_001 PROPERTIES  _BACKTRACE_TRIPLES "F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;196;add_test;F:/rawrxd/extensions/rawrxd_extension_runtime/CMakeLists.txt;0;")
else()
  add_test(RAWRXD_EXTENSION_RUNTIME_001 NOT_AVAILABLE)
endif()
