# FG116: bounded repair loop with escalation. Checks re-invoke the test binary.
_agent_exe(test_agent_repair_loop
    tests/agentic/test_agent_repair_loop.cpp
    src/agentic/AgentOrchestrator.cpp)
add_test(NAME agent_repair_loop_controller COMMAND test_agent_repair_loop
    controller ${CMAKE_BINARY_DIR}/fg116)
set_tests_properties(agent_repair_loop_controller PROPERTIES TIMEOUT 300)
add_test(NAME agent_repair_loop_live COMMAND test_agent_repair_loop
    live ${CMAKE_BINARY_DIR}/fg116 ${RAWRXD_FG178_ENDPOINT} ${RAWRXD_FG178_MODEL})
set_tests_properties(agent_repair_loop_live PROPERTIES
    SKIP_RETURN_CODE 77 LABELS external_service TIMEOUT 1200
    ENVIRONMENT "RAWRXD_OLLAMA_KEEP_ALIVE=2m")
