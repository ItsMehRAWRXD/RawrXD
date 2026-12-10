#pragma once

// Vulkan renderer backend.
//
// This header is only included by the application entry point and the platform
// layer. Gameplay code depends on renderer/renderer.h instead, so the project
// can be pointed at a D3D12 backend (Sunshine) without touching gameplay.

#include "core/window.h"
#include "renderer/renderer.h"

#include <vulkan/vulkan.h>

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

struct GPUBuffer {
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    size_t size = 0;
    VkBufferUsageFlags usage = 0;
    VkMemoryPropertyFlags properties = 0;
    bool mapped = false;
    void* mapped_ptr = nullptr;
};

struct Texture {
    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;
    VkSampler sampler = VK_NULL_HANDLE;
    uint32_t width = 0;
    uint32_t height = 0;
    VkFormat format = VK_FORMAT_R8G8B8A8_SRGB;
};

class VulkanRenderer final : public Renderer {
public:
    struct Config {
        bool validation_layers = false;
        bool enable_debug_markers = true;
        uint32_t max_frames_in_flight = 2;
        VkPresentModeKHR present_mode = VK_PRESENT_MODE_FIFO_KHR;
    };

    VulkanRenderer();
    ~VulkanRenderer() override;

    // Creates the Vulkan device and a swapchain bound to the native window.
    bool Initialize(const NativeWindowHandle& window, const Config& config = {});
    void Shutdown() override;

    void BeginFrame() override;
    void EndFrame() override;
    void WaitIdle() override;

    uint32_t CreateMesh(const MeshData& mesh) override;
    uint32_t CreateMaterial(const Material& material) override;
    void UpdateMesh(uint32_t mesh_id, const MeshData& mesh) override;
    void DestroyMesh(uint32_t mesh_id) override;
    void DestroyMaterial(uint32_t material_id) override;

    void SubmitMesh(const MeshInstance& instance) override;
    void SubmitInstancedMesh(uint32_t mesh_id, uint32_t material_id,
                              const std::vector<Mat4>& transforms,
                              const std::vector<Vec4>& colors) override;

    void SetCamera(const Mat4& view, const Mat4& proj, const Vec3& position) override;
    // The camera basis, for the sky shader's view-ray reconstruction.
    void SetCameraBasis(const Vec3& forward, const Vec3& right, const Vec3& up,
                        float tan_half_fov, float aspect);
    void SetDirectionalLight(const Vec3& direction, const Vec3& color, float intensity) override;
    void SetAmbientLight(const Vec3& color, float intensity) override;
    void AddPointLight(const Vec3& position, const Vec3& color,
                       float intensity, float range) override;

    void DrawLine(const Vec3& a, const Vec3& b, const Vec4& color) override;
    void DrawBox(const AABB& box, const Vec4& color) override;
    void DrawSphere(const Vec3& center, float radius, const Vec4& color) override;

    uint32_t GetWidth() const override { return swapchain_extent_.width; }
    uint32_t GetHeight() const override { return swapchain_extent_.height; }
    float GetAspectRatio() const override {
        return swapchain_extent_.height > 0
                   ? static_cast<float>(swapchain_extent_.width) / static_cast<float>(swapchain_extent_.height)
                   : 1.0f;
    }

    const FrameStats& GetFrameStats() const override { return frame_stats_; }

    // Validation layer counters. The draw gate reads these: a frame that
    // renders but trips a validation error has not passed.
    struct ValidationStats {
        uint32_t errors = 0;
        uint32_t warnings = 0;
        uint32_t messages = 0;
    };
    const ValidationStats& GetValidationStats() const { return validation_stats_; }

    // ---------------------------------------------------------------------
    // Draw recording
    //
    // The scene is submitted as instances. Every instance carries its own
    // model matrix and tint, so one draw call covers a whole class of
    // objects.
    // ---------------------------------------------------------------------
    void RecordDraws();

    // ---------------------------------------------------------------------
    // Frame verification
    //
    // Reads the presented image back and counts the pixels that are not the
    // clear colour. This is how the draw gate proves that geometry reached
    // the screen rather than trusting the draw-call count.
    // ---------------------------------------------------------------------
    struct FrameCapture {
        bool succeeded = false;
        uint32_t width = 0;
        uint32_t height = 0;
        uint32_t non_clear_pixels = 0;
        uint32_t total_pixels = 0;
        bool written = false;
        // The raw bytes of a few sample pixels, in the framebuffer's own
        // channel order. This is what a channel-mapping bug looks like.
        uint8_t sample[4][4] = {{0}};
        int sample_format = 0;   // 0 = B8G8R8A8, 1 = R8G8B8A8
    };

    // Copies the current swapchain image to a host-visible buffer and counts
    // the pixels that differ from the clear colour.
    //
    // The copy is recorded into each frame's command buffer while the
    // swapchain image is still acquired, so SetCaptureEnabled must be called
    // before the frames that are to be captured.
    FrameCapture CaptureFrame(const std::string& output_path = "");

    // Enables the per-frame image copy. It costs one extra image copy per
    // frame, so it is off unless something is capturing.
    void SetCaptureEnabled(bool enabled) { capture_enabled_ = enabled; }

    // The colour the frame is cleared to. A pixel equal to this is
    // "background", not geometry.
    static constexpr float kClearR = 0.05f;
    static constexpr float kClearG = 0.06f;
    static constexpr float kClearB = 0.09f;

    // Recreate the swapchain after a resize.
    void Resize(uint32_t width, uint32_t height);

    // Direct access for backend-specific work. Not used by gameplay.
    VkDevice GetDevice() const { return device_; }
    VkPhysicalDevice GetPhysicalDevice() const { return physical_device_; }
    VkQueue GetGraphicsQueue() const { return graphics_queue_; }
    VkCommandBuffer GetCurrentCommandBuffer() const { return current_cmd_; }
    uint32_t GetCurrentFrameIndex() const { return current_frame_; }
    VkExtent2D GetSwapchainExtent() const { return swapchain_extent_; }

private:
    bool CreateInstance();
    static VKAPI_ATTR VkBool32 VKAPI_CALL DebugCallback(
        VkDebugUtilsMessageSeverityFlagBitsEXT severity,
        VkDebugUtilsMessageTypeFlagsEXT type,
        const VkDebugUtilsMessengerCallbackDataEXT* data,
        void* user_data);
    bool CreateSurface(const NativeWindowHandle& window);
    bool PickPhysicalDevice();
    bool CreateLogicalDevice();
    bool CreateSwapchain();
    bool CreateRenderPass();
    bool CreateFramebuffers();
    bool CreateCommandPool();
    bool CreateCommandBuffers();
    bool CreateSyncObjects();
    bool CreateDescriptorPool();
    bool CreateDescriptorSetLayouts();
    bool CreateDescriptorSets();
    bool CreateInstanceDescriptorSet();
    bool CreatePipelines();
    bool CreateSkyPipeline();
    void RecordSky();
    bool CreateUniformBuffers();
    bool CreateInstanceBuffer();
    void RecreateSwapchain();

    bool CreateBuffer(size_t size, VkBufferUsageFlags usage,
                      VkMemoryPropertyFlags properties, GPUBuffer& buffer);
    void DestroyBuffer(GPUBuffer& buffer);
    void CopyBuffer(VkBuffer src, VkBuffer dst, size_t size);
    void MapBuffer(GPUBuffer& buffer);
    void UnmapBuffer(GPUBuffer& buffer);

    VkShaderModule CreateShaderModule(const std::vector<uint32_t>& code);
    std::vector<uint32_t> LoadSPIRV(const std::string& path);

    // --- Vulkan state -----------------------------------------------------
    VkInstance instance_ = VK_NULL_HANDLE;
    VkDebugUtilsMessengerEXT debug_messenger_ = VK_NULL_HANDLE;
    VkSurfaceKHR surface_ = VK_NULL_HANDLE;
    VkPhysicalDevice physical_device_ = VK_NULL_HANDLE;
    VkDevice device_ = VK_NULL_HANDLE;
    VkQueue graphics_queue_ = VK_NULL_HANDLE;
    VkQueue present_queue_ = VK_NULL_HANDLE;
    uint32_t graphics_queue_family_ = UINT32_MAX;
    uint32_t present_queue_family_ = UINT32_MAX;

    VkSwapchainKHR swapchain_ = VK_NULL_HANDLE;
    std::vector<VkImage> swapchain_images_;
    std::vector<VkImageView> swapchain_image_views_;
    VkFormat swapchain_format_ = VK_FORMAT_B8G8R8A8_SRGB;
    VkExtent2D swapchain_extent_{};
    VkRenderPass render_pass_ = VK_NULL_HANDLE;
    std::vector<VkFramebuffer> framebuffers_;

    // Depth buffer (the render pass declares a depth attachment).
    VkImage depth_image_ = VK_NULL_HANDLE;
    VkDeviceMemory depth_image_memory_ = VK_NULL_HANDLE;
    VkImageView depth_view_ = VK_NULL_HANDLE;

    std::vector<VkSemaphore> image_available_semaphores_;
    std::vector<VkSemaphore> render_finished_semaphores_;
    std::vector<VkFence> in_flight_fences_;
    uint32_t current_frame_ = 0;       // Frame in flight (indexes fences/command buffers)
    uint32_t current_image_ = 0;       // Swapchain image index (set by vkAcquireNextImageKHR)
    uint32_t max_frames_in_flight_ = 2;

    VkCommandPool command_pool_ = VK_NULL_HANDLE;
    std::vector<VkCommandBuffer> command_buffers_;
    VkCommandBuffer current_cmd_ = VK_NULL_HANDLE;

    VkDescriptorPool descriptor_pool_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout global_set_layout_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout material_set_layout_ = VK_NULL_HANDLE;
    std::vector<VkDescriptorSet> global_descriptor_sets_;

    VkPipelineLayout pipeline_layout_ = VK_NULL_HANDLE;
    VkPipeline graphics_pipeline_ = VK_NULL_HANDLE;

    // Vertex input: one binding for the interleaved surface vertex, one for
    // the per-instance record.
    VkVertexInputBindingDescription vertex_binding_{};
    VkVertexInputBindingDescription instance_binding_{};
    std::vector<VkVertexInputAttributeDescription> vertex_attributes_;

    // Per-material uniform buffers and descriptor sets.
    struct MaterialUniforms {
        Vec4 base_color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
        float metallic = 0.0f;
        float roughness = 0.5f;
        float emissive = 0.0f;
        int texture_id = -1;
        int surface_style = 0;
        float pad[3] = {0.0f, 0.0f, 0.0f};   // keep the std140 size a multiple of 16
    };
    std::vector<GPUBuffer> material_uniform_buffers_;
    std::vector<VkDescriptorSet> material_descriptor_sets_;

    // The sky: a fullscreen triangle with its own pipeline.
    VkPipeline sky_pipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout sky_pipeline_layout_ = VK_NULL_HANDLE;

    // The uniform block layout must match the GLSL GlobalUniforms exactly.
    //
    // A vec3 is 12 bytes in C++ but occupies 16 with std140 padding, and an
    // array of vec3 has a 16-byte stride in std140 but 12 in C++. Every vec3
    // is therefore packed into a vec4, so the two layouts are identical by
    // construction rather than by careful bookkeeping.
    struct GlobalUniforms {
        Mat4 view;
        Mat4 proj;
        Mat4 view_proj;
        Vec4 camera_pos_time;            // xyz = camera position, w = time
        Vec4 sun_direction_intensity;    // xyz = sun direction, w = intensity
        Vec4 ambient_color_intensity;    // rgb = ambient colour, w = intensity
        Vec4 point_light_positions[16];  // xyz = position, w = range
        Vec4 point_light_colors[16];     // rgb = colour, a = intensity
        int point_light_count = 0;
        // The camera basis, so the sky shader can reconstruct the view ray
        // from the same basis the camera used.
        Vec4 camera_basis0;              // xyz = forward, w = tan(fov/2)
        Vec4 camera_basis1;              // xyz = right,   w = aspect
        Vec4 camera_basis2;              // xyz = up,      w = unused
    };
    std::vector<GPUBuffer> global_uniform_buffers_;

    struct InstanceData {
        uint32_t mesh_id = 0;
        uint32_t material_id = 0;
        uint32_t flags = 0;
        uint32_t pad = 0;
        Mat4 model;
        Vec4 color;
    };
    GPUBuffer instance_vertex_buffer_;
    std::vector<InstanceData> pending_instances_;

    // Host-visible buffer the presented image is copied into so the frame
    // can be inspected. This is how the draw gate proves that geometry
    // reached the screen.
    GPUBuffer capture_buffer_;
    bool capture_enabled_ = false;
    bool capture_ready_ = false;

    std::vector<MeshData> meshes_;
    std::vector<GPUBuffer> mesh_vertex_buffers_;
    std::vector<GPUBuffer> mesh_index_buffers_;
    std::vector<uint32_t> mesh_index_counts_;
    std::vector<Material> materials_;
    std::vector<Texture> textures_;

    GPUBuffer debug_vertex_buffer_;
    std::vector<Vertex> debug_vertices_;

    Config config_;
    FrameStats frame_stats_;
    ValidationStats validation_stats_;
    float frame_start_time_ = 0.0f;
    bool initialized_ = false;
};

} // namespace kartgib
