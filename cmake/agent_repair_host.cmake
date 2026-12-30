# Out-of-process planning and bounded repair host used by the Win32 IDE.
_agent_exe(rawrxd_repair src/agentic/repair_host_main.cpp src/agentic/AgentOrchestrator.cpp src/agentic/TaskPlanner.cpp)
add_test(NAME repair_host_cli COMMAND rawrxd_repair --self-test ${CMAKE_BINARY_DIR}/repair_host)
set_tests_properties(repair_host_cli PROPERTIES TIMEOUT 180)
