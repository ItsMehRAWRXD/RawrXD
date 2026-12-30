# FG111: model-driven task planning. The controller case uses a scripted
# model; the live case needs a real one. Plan JSON goes to fg111/.
_agent_exe(test_agent_planner
    tests/agentic/test_agent_planner.cpp
    src/agentic/TaskPlanner.cpp)
add_test(NAME agent_planner_controller COMMAND test_agent_planner
    controller ${CMAKE_BINARY_DIR}/fg111)
set_tests_properties(agent_planner_controller PROPERTIES TIMEOUT 120)
add_test(NAME agent_planner_live COMMAND test_agent_planner
    live ${CMAKE_BINARY_DIR}/fg111 ${RAWRXD_FG178_ENDPOINT} ${RAWRXD_FG178_MODEL})
set_tests_properties(agent_planner_live PROPERTIES
    SKIP_RETURN_CODE 77 LABELS external_service TIMEOUT 900
    ENVIRONMENT "RAWRXD_OLLAMA_KEEP_ALIVE=2m")
