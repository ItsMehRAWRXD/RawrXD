#include "generic_vulkan_matmul.hpp"

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "ggml-backend.h"

namespace RawrXD::Deep2::GenericVulkan {
namespace {

struct BackendSlot {
    ggml_backend_t backend = nullptr;
};

struct MatVecWorkspace {
    ggml_backend_t backend = nullptr;
    ggml_context* context = nullptr;
    ggml_backend_buffer_t buffer = nullptr;
    ggml_tensor* weight = nullptr;
    ggml_tensor* activation = nullptr;
    ggml_tensor* result = nullptr;
    ggml_cgraph* graph = nullptr;
    // GGUF tensor payloads are memory-mapped and immutable for the lifetime of
    // an executor.  Keep the last source identity so decode does not upload the
    // same weight matrix again on every token.
    const void* resident_source = nullptr;
    size_t resident_bytes = 0;
    uint64_t resident_fingerprint = 0;
    bool resident = false;
    std::mutex mutex;

    ~MatVecWorkspace() {
        if (buffer) ggml_backend_buffer_free(buffer);
        if (context) ggml_free(context);
    }
};

struct BatchWorkspace {
    ggml_backend_t backend = nullptr;
    ggml_context* context = nullptr;
    ggml_backend_buffer_t buffer = nullptr;
    std::vector<ggml_tensor*> weights;
    std::vector<ggml_tensor*> activations;
    std::vector<ggml_tensor*> results;
    std::vector<const void*> resident_sources;
    std::vector<size_t> resident_bytes;
    std::vector<bool> resident;
    ggml_cgraph* graph = nullptr;
    std::mutex mutex;

    ~BatchWorkspace() {
        if (buffer) ggml_backend_buffer_free(buffer);
        if (context) ggml_free(context);
    }
};

std::mutex g_mutex;
std::unordered_map<int32_t, BackendSlot> g_backends;
std::unordered_map<std::string, std::shared_ptr<MatVecWorkspace>> g_workspaces;
std::unordered_map<std::string, std::shared_ptr<BatchWorkspace>> g_batch_workspaces;

ggml_backend_reg_t VulkanRegistry() {
    static std::once_flag load_once;
    static ggml_backend_reg_t registry = nullptr;
    std::call_once(load_once, [] {
        // In static production this is a no-op for already registered
        // backends; in shared certification it discovers the packaged
        // Vulkan module before device enumeration.
        ggml_backend_load_all();
        registry = ggml_backend_reg_by_name("Vulkan");
    });
    return registry;
}

ggml_backend_t BackendFor(int32_t device) {
    if (device < 0) device = 0;
    auto it = g_backends.find(device);
    if (it != g_backends.end()) return it->second.backend;
    ggml_backend_reg_t registry = VulkanRegistry();
    if (!registry || static_cast<size_t>(device) >= ggml_backend_reg_dev_count(registry)) {
        return nullptr;
    }
    ggml_backend_dev_t backend_device = ggml_backend_reg_dev_get(
        registry, static_cast<size_t>(device));
    if (!backend_device) return nullptr;
    ggml_backend_t backend = ggml_backend_dev_init(backend_device, nullptr);
    if (!backend) return nullptr;
    g_backends.emplace(device, BackendSlot{backend});
    return backend;
}

bool CheckedProduct(size_t a, size_t b, size_t& out) {
    if (a != 0 && b > std::numeric_limits<size_t>::max() / a) return false;
    out = a * b;
    return true;
}

uint64_t FingerprintBytes(const void* data, size_t bytes) {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < bytes; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

std::shared_ptr<MatVecWorkspace> CreateWorkspace(ggml_backend_t backend,
                                                  ggml_type type,
                                                  size_t rows,
                                                  size_t cols) {
    ggml_init_params params{};
    params.mem_size = ggml_tensor_overhead() * 3 + ggml_graph_overhead();
    params.no_alloc = true;
    ggml_context* context = ggml_init(params);
    if (!context) return {};

    auto workspace = std::make_shared<MatVecWorkspace>();
    workspace->backend = backend;
    workspace->context = context;
    workspace->weight = ggml_new_tensor_2d(context, type,
                                           static_cast<int64_t>(cols),
                                           static_cast<int64_t>(rows));
    workspace->activation = ggml_new_tensor_2d(context, GGML_TYPE_F32,
                                               static_cast<int64_t>(cols), 1);
    if (!workspace->weight || !workspace->activation) return {};

    workspace->result = ggml_mul_mat(context, workspace->weight,
                                     workspace->activation);
    if (!workspace->result) return {};
    workspace->buffer = ggml_backend_alloc_ctx_tensors(context, backend);
    if (!workspace->buffer) return {};
    workspace->graph = ggml_new_graph(context);
    if (!workspace->graph) return {};
    ggml_build_forward_expand(workspace->graph, workspace->result);
    return workspace;
}

std::shared_ptr<BatchWorkspace> CreateBatchWorkspace(ggml_backend_t backend,
                                                      ggml_type type,
                                                      size_t count,
                                                      size_t rows,
                                                      size_t cols) {
    ggml_init_params params{};
    params.mem_size = ggml_tensor_overhead() * (3 * count) +
                      ggml_graph_overhead();
    params.no_alloc = true;
    ggml_context* context = ggml_init(params);
    if (!context) return {};

    auto workspace = std::make_shared<BatchWorkspace>();
    workspace->backend = backend;
    workspace->context = context;
    workspace->weights.reserve(count);
    workspace->activations.reserve(count);
    workspace->results.reserve(count);
    workspace->resident_sources.assign(count, nullptr);
    workspace->resident_bytes.assign(count, 0);
    workspace->resident.assign(count, false);
    for (size_t i = 0; i < count; ++i) {
        ggml_tensor* weight = ggml_new_tensor_2d(context, type,
                                                 static_cast<int64_t>(cols),
                                                 static_cast<int64_t>(rows));
        ggml_tensor* activation = ggml_new_tensor_2d(context, GGML_TYPE_F32,
                                                     static_cast<int64_t>(cols), 1);
        if (!weight || !activation) return {};
        ggml_tensor* result = ggml_mul_mat(context, weight, activation);
        if (!result) return {};
        workspace->weights.push_back(weight);
        workspace->activations.push_back(activation);
        workspace->results.push_back(result);
    }
    workspace->buffer = ggml_backend_alloc_ctx_tensors(context, backend);
    if (!workspace->buffer) return {};
    workspace->graph = ggml_new_graph(context);
    if (!workspace->graph) return {};
    for (ggml_tensor* result : workspace->results)
        ggml_build_forward_expand(workspace->graph, result);
    return workspace;
}

}  // namespace

bool MatVec(int32_t device,
            ggml_type type,
            const void* weights,
            size_t weight_bytes,
            size_t rows,
            size_t cols,
            const float* input,
            float* output) {
    if (!weights || !input || !output || rows == 0 || cols == 0) return false;
    if (type != GGML_TYPE_IQ2_S && type != GGML_TYPE_MXFP4 &&
        type != GGML_TYPE_F16 && type != GGML_TYPE_BF16 && type != GGML_TYPE_F32 &&
        type != GGML_TYPE_Q2_K && type != GGML_TYPE_Q3_K &&
        type != GGML_TYPE_Q4_K && type != GGML_TYPE_Q5_K &&
        type != GGML_TYPE_Q6_K && type != GGML_TYPE_Q8_0) return false;

    const size_t row_bytes = ggml_row_size(type, cols);
    size_t required = 0;
    if (row_bytes == 0 || !CheckedProduct(row_bytes, rows, required) ||
        weight_bytes < required) {
        return false;
    }
    if (ggml_blck_size(type) <= 0 || cols % static_cast<size_t>(ggml_blck_size(type)) != 0) {
        return false;
    }

    const int32_t normalized_device = device < 0 ? 0 : device;
    const std::string key = std::to_string(normalized_device) + ":" +
                            std::to_string(static_cast<int>(type)) + ":" +
                            std::to_string(rows) + ":" + std::to_string(cols);
    std::shared_ptr<MatVecWorkspace> workspace;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        ggml_backend_t backend = BackendFor(normalized_device);
        if (!backend) return false;
        auto it = g_workspaces.find(key);
        if (it == g_workspaces.end()) {
            workspace = CreateWorkspace(backend, type, rows, cols);
            if (!workspace) return false;
            g_workspaces.emplace(key, workspace);
        } else {
            workspace = it->second;
        }
    }

    std::lock_guard<std::mutex> workspace_lock(workspace->mutex);
    const bool provider_staging = std::getenv("DEEP2_PROVIDER_VULKAN") != nullptr;
    const uint64_t fingerprint = provider_staging ? 0 : FingerprintBytes(weights, required);
    if (provider_staging || !workspace->resident || workspace->resident_source != weights ||
        workspace->resident_bytes != required ||
        (!provider_staging && workspace->resident_fingerprint != fingerprint)) {
        ggml_backend_tensor_set(workspace->weight, weights, 0, required);
        workspace->resident_source = weights;
        workspace->resident_bytes = required;
        workspace->resident_fingerprint = fingerprint;
        workspace->resident = true;
    }
    ggml_backend_tensor_set(workspace->activation, input, 0,
                            cols * sizeof(float));
    if (ggml_backend_graph_compute(workspace->backend, workspace->graph) !=
        GGML_STATUS_SUCCESS) {
        return false;
    }
    ggml_backend_synchronize(workspace->backend);
    ggml_backend_tensor_get(workspace->result, output, 0,
                            rows * sizeof(float));
    return true;
}

bool MatVecBatch(int32_t device,
                 ggml_type type,
                 const MatVecSlice* slices,
                 size_t count,
                 size_t rows,
                 size_t cols,
                 const float* inputs,
                 size_t input_stride,
                 float* outputs,
                 size_t output_stride) {
    if (!slices || count == 0 || !inputs || !outputs || rows == 0 || cols == 0)
        return false;
    if (type != GGML_TYPE_IQ2_S && type != GGML_TYPE_MXFP4 &&
        type != GGML_TYPE_F16 && type != GGML_TYPE_BF16 && type != GGML_TYPE_F32 &&
        type != GGML_TYPE_Q2_K && type != GGML_TYPE_Q3_K &&
        type != GGML_TYPE_Q4_K && type != GGML_TYPE_Q5_K &&
        type != GGML_TYPE_Q6_K && type != GGML_TYPE_Q8_0)
        return false;
    if (ggml_blck_size(type) <= 0 ||
        cols % static_cast<size_t>(ggml_blck_size(type)) != 0)
        return false;

    const size_t row_bytes = ggml_row_size(type, cols);
    size_t required = 0;
    if (row_bytes == 0 || !CheckedProduct(row_bytes, rows, required)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!slices[i].weights || slices[i].weight_bytes < required)
            return false;
    }

    const int32_t normalized_device = device < 0 ? 0 : device;
    const std::string key = "batch:" + std::to_string(normalized_device) + ":" +
                            std::to_string(static_cast<int>(type)) + ":" +
                            std::to_string(count) + ":" + std::to_string(rows) +
                            ":" + std::to_string(cols);
    std::shared_ptr<BatchWorkspace> workspace;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        ggml_backend_t backend = BackendFor(normalized_device);
        if (!backend) return false;
        auto it = g_batch_workspaces.find(key);
        if (it == g_batch_workspaces.end()) {
            workspace = CreateBatchWorkspace(backend, type, count, rows, cols);
            if (!workspace) return false;
            g_batch_workspaces.emplace(key, workspace);
        } else {
            workspace = it->second;
        }
    }

    std::lock_guard<std::mutex> workspace_lock(workspace->mutex);
    for (size_t i = 0; i < count; ++i) {
        if (!workspace->resident[i] ||
            workspace->resident_sources[i] != slices[i].weights ||
            workspace->resident_bytes[i] != required) {
            ggml_backend_tensor_set(workspace->weights[i], slices[i].weights,
                                    0, required);
            workspace->resident_sources[i] = slices[i].weights;
            workspace->resident_bytes[i] = required;
            workspace->resident[i] = true;
        }
        const float* input = input_stride == 0
            ? inputs : inputs + i * input_stride;
        ggml_backend_tensor_set(workspace->activations[i], input, 0,
                                cols * sizeof(float));
    }
    if (ggml_backend_graph_compute(workspace->backend, workspace->graph) !=
        GGML_STATUS_SUCCESS)
        return false;
    ggml_backend_synchronize(workspace->backend);
    const size_t stride = output_stride == 0 ? rows : output_stride;
    for (size_t i = 0; i < count; ++i) {
        ggml_backend_tensor_get(workspace->results[i],
                                outputs + i * stride, 0,
                                rows * sizeof(float));
    }
    return true;
}

namespace {

struct OneShotGraph {
    ggml_backend_t backend = nullptr;
    ggml_context* context = nullptr;
    ggml_backend_buffer_t buffer = nullptr;
    ggml_cgraph* graph = nullptr;

    ~OneShotGraph() {
        if (buffer) ggml_backend_buffer_free(buffer);
        if (context) ggml_free(context);
    }
};

OneShotGraph MakeGraph(ggml_backend_t backend, size_t tensor_count) {
    OneShotGraph out;
    ggml_init_params params{};
    params.mem_size = ggml_tensor_overhead() * tensor_count +
                      ggml_graph_overhead_custom(32, false);
    params.no_alloc = true;
    out.backend = backend;
    out.context = ggml_init(params);
    if (!out.context) return out;
    out.buffer = nullptr;
    out.graph = ggml_new_graph_custom(out.context, 32, false);
    if (!out.graph) return out;
    return out;
}

bool FinishGraph(OneShotGraph& graph,
                 ggml_tensor* result, const std::vector<std::pair<ggml_tensor*, const void*>>& inputs,
                 void* output, size_t output_bytes) {
    graph.buffer = ggml_backend_alloc_ctx_tensors(graph.context, graph.backend);
    if (!graph.buffer) return false;
    // Allocation must precede tensor_set for no_alloc contexts. Re-set inputs
    // after allocation; this is harmless for host-backed implementations and
    // required by the Vulkan backend.
    for (const auto& input : inputs)
        ggml_backend_tensor_set(input.first, input.second, 0, ggml_nbytes(input.first));
    ggml_build_forward_expand(graph.graph, result);
    if (ggml_backend_graph_compute(graph.backend, graph.graph) != GGML_STATUS_SUCCESS)
        return false;
    ggml_backend_synchronize(graph.backend);
    ggml_backend_tensor_get(result, output, 0, output_bytes);
    return true;
}

} // namespace

bool SSMConv(int32_t device, const float* state_and_input,
             const float* conv_weights, size_t d_conv,
             size_t d_conv_dim, float* output) {
    if (!state_and_input || !conv_weights || !output || d_conv == 0 || d_conv_dim == 0)
        return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    ggml_backend_t backend = BackendFor(device);
    if (!backend) return false;
    OneShotGraph graph = MakeGraph(backend, 5);
    if (!graph.context || !graph.graph) return false;
    ggml_tensor* sx = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                         static_cast<int64_t>(d_conv),
                                         static_cast<int64_t>(d_conv_dim), 1);
    ggml_tensor* weights = ggml_new_tensor_2d(graph.context, GGML_TYPE_F32,
                                              static_cast<int64_t>(d_conv),
                                              static_cast<int64_t>(d_conv_dim));
    if (!sx || !weights) return false;
    ggml_tensor* result = ggml_ssm_conv(graph.context, sx, weights);
    if (!result) return false;
    std::vector<std::pair<ggml_tensor*, const void*>> inputs = {
        {sx, state_and_input}, {weights, conv_weights}};
    const size_t out_bytes = d_conv_dim * sizeof(float);
    return FinishGraph(graph, result, inputs, output, out_bytes);
}

bool SSMScan(int32_t device, const float* state, const float* x,
             const float* dt, const float* a, const float* b,
             const float* c, size_t d_state, size_t head_dim,
             size_t n_heads, size_t n_groups, float* output,
             float* next_state) {
    if (!state || !x || !dt || !a || !b || !c || !output || !next_state ||
        d_state == 0 || head_dim == 0 || n_heads == 0 || n_groups == 0 ||
        n_heads % n_groups != 0)
        return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    ggml_backend_t backend = BackendFor(device);
    if (!backend) return false;
    OneShotGraph graph = MakeGraph(backend, 12);
    if (!graph.context || !graph.graph) return false;
    ggml_tensor* s = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                        static_cast<int64_t>(d_state),
                                        static_cast<int64_t>(head_dim),
                                        static_cast<int64_t>(n_heads));
    ggml_tensor* xt = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                         static_cast<int64_t>(head_dim),
                                         static_cast<int64_t>(n_heads), 1);
    ggml_tensor* dtt = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                          static_cast<int64_t>(n_heads), 1, 1);
    ggml_tensor* at = ggml_new_tensor_2d(graph.context, GGML_TYPE_F32, 1,
                                         static_cast<int64_t>(n_heads));
    ggml_tensor* bt = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                         static_cast<int64_t>(d_state),
                                         static_cast<int64_t>(n_groups), 1);
    ggml_tensor* ct = ggml_new_tensor_3d(graph.context, GGML_TYPE_F32,
                                         static_cast<int64_t>(d_state),
                                         static_cast<int64_t>(n_groups), 1);
    ggml_tensor* ids = ggml_new_tensor_1d(graph.context, GGML_TYPE_I32, 1);
    if (!s || !xt || !dtt || !at || !bt || !ct || !ids) return false;
    const int32_t sequence_id = 0;
    ggml_tensor* result = ggml_ssm_scan(graph.context, s, xt, dtt, at, bt, ct, ids);
    if (!result) return false;
    std::vector<std::pair<ggml_tensor*, const void*>> inputs = {
        {s, state}, {xt, x}, {dtt, dt}, {at, a}, {bt, b}, {ct, c},
        {ids, &sequence_id}};
    const size_t y_count = head_dim * n_heads;
    const size_t state_count = d_state * head_dim * n_heads;
    std::vector<float> combined(y_count + state_count);
    if (!FinishGraph(graph, result,
                     inputs, combined.data(), combined.size() * sizeof(float)))
        return false;
    std::memcpy(output, combined.data(), y_count * sizeof(float));
    std::memcpy(next_state, combined.data() + y_count,
                state_count * sizeof(float));
    return true;
}

}  // namespace RawrXD::Deep2::GenericVulkan
