cmake_minimum_required(VERSION 3.20)
project(reap_reference_oracle LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(REF F:/llama.cpp-ref)
set(BLD ${REF}/build-vulkan)
add_executable(llama_dump_logits_teacher_forced ${CMAKE_CURRENT_LIST_DIR}/../../tools/llama_dump_logits_teacher_forced.cpp)
target_include_directories(llama_dump_logits_teacher_forced PRIVATE
    ${REF}/include ${REF}/ggml/include ${REF}/ggml/src ${REF}/common)
target_link_directories(llama_dump_logits_teacher_forced PRIVATE
    ${BLD}/src ${BLD}/common ${BLD}/ggml/src ${BLD}/ggml/src/ggml-vulkan)
target_link_directories(llama_dump_logits_teacher_forced PRIVATE C:/VulkanSDK/1.4.357.0/Lib)
target_link_libraries(llama_dump_logits_teacher_forced PRIVATE
    llama llama-common ggml ggml-base ggml-cpu ggml-vulkan vulkan-1)
if(MSVC)
    target_compile_options(llama_dump_logits_teacher_forced PRIVATE /EHsc)
endif()
