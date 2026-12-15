# Batch 259 — CMake target source inventory

Added `cmake-targets` to `tools/native_build_closure.py`.

Usage:
```powershell
python tools/native_build_closure.py cmake-targets CMakeLists.txt cmake/Deep2DirectVulkanLinkage.cmake
```

The report inventories literal source arguments from `add_library` and `add_executable`, including multiline calls and quoted paths. It deliberately does not claim to evaluate the CMake language, generator expressions, conditionals, functions, or included variable values.
