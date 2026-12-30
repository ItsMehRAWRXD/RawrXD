# Out-of-process planning and bounded repair host used by the Win32 IDE.
_agent_exe(rawrxd_repair src/agentic/repair_host_main.cpp src/agentic/AgentOrchestrator.cpp src/agentic/TaskPlanner.cpp
           src/agentic/GenesisAutonomy.cpp)
add_test(NAME repair_host_cli COMMAND rawrxd_repair --self-test ${CMAKE_BINARY_DIR}/repair_host)
set_tests_properties(repair_host_cli PROPERTIES TIMEOUT 180)

# Genesis-native autonomy gates. They carry their own label so the certified
# Genesis suite is unaffected.
if(TARGET rawrxd_genesis_v3_api)
    add_dependencies(rawrxd_repair rawrxd_genesis_v3_api genesis)
    target_compile_definitions(rawrxd_repair PRIVATE "RAWRXD_GENESIS_TOOLCHAIN=\"${_gv3_tools}\"")
    add_test(NAME autonomy_gates COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/agentic/genesis_autonomy_gates.py
        $<TARGET_FILE:rawrxd_repair> $<TARGET_FILE:genesis> $<TARGET_FILE:rawrxd_genesis_v3_api>
        ${_gv3_tools}/ml64.exe ${CMAKE_BINARY_DIR}/autonomy_gates)
    set_tests_properties(autonomy_gates PROPERTIES LABELS autonomy TIMEOUT 900)
endif()
