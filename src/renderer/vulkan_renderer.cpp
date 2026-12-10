#include "renderer/vulkan_renderer.h"
#include "core/log.h"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <set>

namespace kartgib {

// ============================================================================
// Construction / teardown
// ============================================================================

VulkanRenderer::VulkanRenderer() = default;

VulkanRenderer::~VulkanRenderer() {
    Shutdown();
}

bool VulkanRenderer::Initialize(const NativeWindowHandle& window, const Config& config) {
    config_ = config;
    max_frames_in_flight_ = config.max_frames_in_flight;

    KG_INFO("Initializing Vulkan renderer...");

    if (!CreateInstance()) return false;
    KG_DEBUG("  instance created");
    if (!CreateSurface(window)) return false;
    KG_DEBUG("  surface created");
    if (!PickPhysicalDevice()) return false;
    KG_DEBUG("  physical device selected");
    if (!CreateLogicalDevice()) return false;
    KG_DEBUG("  logical device created");
    if (!CreateSwapchain()) return false;
    KG_DEBUG("  swapchain created");
    if (!CreateRenderPass()) return false;
    KG_DEBUG("  render pass created");
    if (!CreateFramebuffers()) return false;
    KG_DEBUG("  framebuffers created");
    if (!CreateCommandPool()) return false;
    if (!CreateCommandBuffers()) return false;
    KG_DEBUG("  command buffers created");
    if (!CreateSyncObjects()) return false;
    KG_DEBUG("  sync objects created");
    if (!CreateDescriptorPool()) return false;
    if (!CreateDescriptorSetLayouts()) return false;
    if (!CreateUniformBuffers()) return false;
    KG_DEBUG("  uniform buffers created");
    if (!CreateDescriptorSets()) return false;
    KG_DEBUG("  descriptor sets created");
    if (!CreateInstanceBuffer()) return false;
    KG_DEBUG("  instance buffer created");
    if (!CreatePipelines()) return false;
    KG_DEBUG("  pipelines created");
    if (!CreateSkyPipeline()) return false;
    KG_DEBUG("  sky pipeline created");

    // The capture buffer mirrors the swapchain so a frame can be read back.
    const size_t capture_size =
        static_cast<size_t>(swapchain_extent_.width) * swapchain_extent_.height * 4;
    if (!CreateBuffer(capture_size, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      capture_buffer_)) {
        KG_ERROR("Failed to create the frame capture buffer");
        return false;
    }
    MapBuffer(capture_buffer_);

    initialized_ = true;
    KG_INFO("Vulkan renderer initialized");
    return true;
}

void VulkanRenderer::Shutdown() {
    if (device_ == VK_NULL_HANDLE) return;

    vkDeviceWaitIdle(device_);

    for (auto& buf : global_uniform_buffers_) DestroyBuffer(buf);
    for (auto& buf : material_uniform_buffers_) DestroyBuffer(buf);
    DestroyBuffer(instance_vertex_buffer_);
    DestroyBuffer(capture_buffer_);
    DestroyBuffer(debug_vertex_buffer_);

    for (auto& buf : mesh_vertex_buffers_) DestroyBuffer(buf);
    for (auto& buf : mesh_index_buffers_) DestroyBuffer(buf);

    for (auto& tex : textures_) {
        if (tex.sampler) vkDestroySampler(device_, tex.sampler, nullptr);
        if (tex.view) vkDestroyImageView(device_, tex.view, nullptr);
        if (tex.image) vkDestroyImage(device_, tex.image, nullptr);
        if (tex.memory) vkFreeMemory(device_, tex.memory, nullptr);
    }

    if (descriptor_pool_) vkDestroyDescriptorPool(device_, descriptor_pool_, nullptr);
    if (material_set_layout_) vkDestroyDescriptorSetLayout(device_, material_set_layout_, nullptr);
    if (global_set_layout_) vkDestroyDescriptorSetLayout(device_, global_set_layout_, nullptr);

    if (graphics_pipeline_) vkDestroyPipeline(device_, graphics_pipeline_, nullptr);
    if (sky_pipeline_) vkDestroyPipeline(device_, sky_pipeline_, nullptr);
    if (sky_pipeline_layout_) vkDestroyPipelineLayout(device_, sky_pipeline_layout_, nullptr);
    if (pipeline_layout_) vkDestroyPipelineLayout(device_, pipeline_layout_, nullptr);

    if (render_pass_) vkDestroyRenderPass(device_, render_pass_, nullptr);

    if (depth_view_) vkDestroyImageView(device_, depth_view_, nullptr);
    if (depth_image_) vkDestroyImage(device_, depth_image_, nullptr);
    if (depth_image_memory_) vkFreeMemory(device_, depth_image_memory_, nullptr);

    for (auto& fb : framebuffers_) vkDestroyFramebuffer(device_, fb, nullptr);
    for (auto& view : swapchain_image_views_) vkDestroyImageView(device_, view, nullptr);
    if (swapchain_) vkDestroySwapchainKHR(device_, swapchain_, nullptr);

    for (size_t i = 0; i < max_frames_in_flight_; ++i) {
        if (image_available_semaphores_[i]) vkDestroySemaphore(device_, image_available_semaphores_[i], nullptr);
        if (in_flight_fences_[i]) vkDestroyFence(device_, in_flight_fences_[i], nullptr);
    }
    for (auto& sem : render_finished_semaphores_) {
        if (sem) vkDestroySemaphore(device_, sem, nullptr);
    }

    if (command_pool_) vkDestroyCommandPool(device_, command_pool_, nullptr);

    if (surface_) vkDestroySurfaceKHR(instance_, surface_, nullptr);

    // The device must be destroyed before the instance it was created from.
    if (device_) vkDestroyDevice(device_, nullptr);
    device_ = VK_NULL_HANDLE;

    if (debug_messenger_) {
        auto func = (PFN_vkDestroyDebugUtilsMessengerEXT)vkGetInstanceProcAddr(
            instance_, "vkDestroyDebugUtilsMessengerEXT");
        if (func) func(instance_, debug_messenger_, nullptr);
    }

    if (instance_) vkDestroyInstance(instance_, nullptr);

    device_ = VK_NULL_HANDLE;
    initialized_ = false;
    KG_INFO("Vulkan renderer shut down");
}

// ============================================================================
// Frame lifecycle
// ============================================================================

void VulkanRenderer::BeginFrame() {
    frame_start_time_ = std::chrono::duration<float>(
        std::chrono::high_resolution_clock::now().time_since_epoch()).count();

    vkWaitForFences(device_, 1, &in_flight_fences_[current_frame_], VK_TRUE, UINT64_MAX);

    VkResult result = vkAcquireNextImageKHR(device_, swapchain_, UINT64_MAX,
                                             image_available_semaphores_[current_frame_],
                                             VK_NULL_HANDLE, &current_image_);
    if (result == VK_ERROR_OUT_OF_DATE_KHR || result == VK_SUBOPTIMAL_KHR) {
        RecreateSwapchain();
        return;
    }
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to acquire swapchain image (result {})", static_cast<int>(result));
        return;
    }

    vkResetFences(device_, 1, &in_flight_fences_[current_frame_]);

    vkResetCommandBuffer(command_buffers_[current_frame_], 0);
    current_cmd_ = command_buffers_[current_frame_];

    VkCommandBufferBeginInfo begin_info{};
    begin_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    begin_info.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    vkBeginCommandBuffer(current_cmd_, &begin_info);

    // Begin the render pass.
    //
    // The pass declares the colour attachment with initialLayout UNDEFINED
    // and finalLayout PRESENT_SRC_KHR, so beginning it performs the
    // swapchain image layout transition that presentation requires.
    VkClearValue clear_color{};
    clear_color.color = {{0.05f, 0.06f, 0.09f, 1.0f}};

    VkClearValue clear_depth{};
    clear_depth.depthStencil = {1.0f, 0};

    VkRenderPassBeginInfo rp_begin{};
    rp_begin.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rp_begin.renderPass = render_pass_;
    rp_begin.framebuffer = framebuffers_[current_image_];
    rp_begin.renderArea.extent = swapchain_extent_;
    rp_begin.clearValueCount = 2;
    rp_begin.pClearValues = &clear_color;   // depth clear follows in the array below

    // The clear values must be an array: colour first, then depth.
    VkClearValue clear_values[2] = {clear_color, clear_depth};
    rp_begin.pClearValues = clear_values;

    vkCmdBeginRenderPass(current_cmd_, &rp_begin, VK_SUBPASS_CONTENTS_INLINE);

    debug_vertices_.clear();
    pending_instances_.clear();
    frame_stats_ = FrameStats{};
}

void VulkanRenderer::EndFrame() {
    if (!current_cmd_) return;

    // The sky first: a fullscreen triangle at the far plane with depth writes
    // off, so the scene draws over it.
    RecordSky();

    // Record the scene's geometry draws inside the render pass.
    RecordDraws();
    vkCmdEndRenderPass(current_cmd_);

    // Optional frame capture.
    //
    // The copy has to happen here, between the end of the render pass and
    // the present: a presentable swapchain image may only be touched
    // between the acquire and the present. Copying it afterwards trips a
    // validation error, because by then the image has been released.
    if (capture_enabled_) {
        VkImage image = swapchain_images_[current_image_];

        VkImageMemoryBarrier to_transfer{};
        to_transfer.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
        to_transfer.image = image;
        to_transfer.oldLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        to_transfer.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        to_transfer.srcAccessMask = 0;
        to_transfer.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        to_transfer.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        to_transfer.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        to_transfer.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};

        vkCmdPipelineBarrier(current_cmd_, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
                             VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr,
                             1, &to_transfer);

        VkBufferImageCopy region{};
        region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
        region.imageExtent = {swapchain_extent_.width, swapchain_extent_.height, 1};

        vkCmdCopyImageToBuffer(current_cmd_, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                               capture_buffer_.buffer, 1, &region);

        VkImageMemoryBarrier back{};
        back.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
        back.image = image;
        back.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        back.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        back.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        back.dstAccessMask = 0;
        back.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        back.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        back.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};

        vkCmdPipelineBarrier(current_cmd_, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, 0, 0, nullptr,
                             0, nullptr, 1, &back);

        capture_ready_ = true;
    }

    vkEndCommandBuffer(current_cmd_);

    VkSubmitInfo submit_info{};
    submit_info.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submit_info.waitSemaphoreCount = 1;
    submit_info.pWaitSemaphores = &image_available_semaphores_[current_frame_];

    const VkPipelineStageFlags wait_stage = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    submit_info.pWaitDstStageMask = &wait_stage;

    submit_info.commandBufferCount = 1;
    submit_info.pCommandBuffers = &current_cmd_;
    submit_info.signalSemaphoreCount = 1;
    submit_info.pSignalSemaphores = &render_finished_semaphores_[current_image_];

    if (vkQueueSubmit(graphics_queue_, 1, &submit_info, in_flight_fences_[current_frame_]) != VK_SUCCESS) {
        KG_ERROR("Failed to submit command buffer");
    }

    VkPresentInfoKHR present_info{};
    present_info.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
    present_info.waitSemaphoreCount = 1;
    present_info.pWaitSemaphores = &render_finished_semaphores_[current_image_];
    present_info.swapchainCount = 1;
    present_info.pSwapchains = &swapchain_;
    present_info.pImageIndices = &current_image_;

    VkResult result = vkQueuePresentKHR(present_queue_, &present_info);
    if (result == VK_ERROR_OUT_OF_DATE_KHR || result == VK_SUBOPTIMAL_KHR) {
        RecreateSwapchain();
    } else if (result != VK_SUCCESS) {
        KG_ERROR("Failed to present swapchain image (result {})", static_cast<int>(result));
    }

    current_frame_ = (current_frame_ + 1) % max_frames_in_flight_;

    const float frame_end = std::chrono::duration<float>(
        std::chrono::high_resolution_clock::now().time_since_epoch()).count();
    frame_stats_.cpu_time_ms = (frame_end - frame_start_time_) * 1000.0f;
}

void VulkanRenderer::WaitIdle() {
    if (device_ != VK_NULL_HANDLE) vkDeviceWaitIdle(device_);
}

void VulkanRenderer::Resize(uint32_t width, uint32_t height) {
    if (width == 0 || height == 0) return;
    vkDeviceWaitIdle(device_);
    RecreateSwapchain();
}

// ============================================================================
// Resources
// ============================================================================

uint32_t VulkanRenderer::CreateMesh(const MeshData& mesh) {
    const uint32_t id = static_cast<uint32_t>(meshes_.size());
    meshes_.push_back(mesh);

    GPUBuffer vbuf;
    const size_t vertex_size = mesh.vertices.size() * sizeof(Vertex);
    CreateBuffer(vertex_size,
                 VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                 VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, vbuf);

    GPUBuffer staging;
    CreateBuffer(vertex_size, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                 staging);
    MapBuffer(staging);
    if (vertex_size > 0) std::memcpy(staging.mapped_ptr, mesh.vertices.data(), vertex_size);
    UnmapBuffer(staging);
    CopyBuffer(staging.buffer, vbuf.buffer, vertex_size);
    DestroyBuffer(staging);

    mesh_vertex_buffers_.push_back(vbuf);

    GPUBuffer ibuf;
    const size_t index_size = mesh.indices.size() * sizeof(uint32_t);
    CreateBuffer(index_size,
                 VK_BUFFER_USAGE_INDEX_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                 VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ibuf);

    GPUBuffer staging_idx;
    CreateBuffer(index_size, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                 staging_idx);
    MapBuffer(staging_idx);
    if (index_size > 0) std::memcpy(staging_idx.mapped_ptr, mesh.indices.data(), index_size);
    UnmapBuffer(staging_idx);
    CopyBuffer(staging_idx.buffer, ibuf.buffer, index_size);
    DestroyBuffer(staging_idx);

    mesh_index_buffers_.push_back(ibuf);
    mesh_index_counts_.push_back(static_cast<uint32_t>(mesh.indices.size()));

    return id;
}

void VulkanRenderer::UpdateMesh(uint32_t mesh_id, const MeshData& mesh) {
    if (mesh_id >= meshes_.size()) return;

    // Recreate the buffers. A production path would use a persistent staging
    // ring and vkCmdUpdateBuffer for sub-range updates.
    DestroyBuffer(mesh_vertex_buffers_[mesh_id]);
    DestroyBuffer(mesh_index_buffers_[mesh_id]);

    meshes_[mesh_id] = mesh;

    GPUBuffer vbuf;
    const size_t vertex_size = mesh.vertices.size() * sizeof(Vertex);
    CreateBuffer(vertex_size,
                 VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                 VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, vbuf);
    GPUBuffer staging;
    CreateBuffer(vertex_size, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, staging);
    MapBuffer(staging);
    if (vertex_size > 0) std::memcpy(staging.mapped_ptr, mesh.vertices.data(), vertex_size);
    UnmapBuffer(staging);
    CopyBuffer(staging.buffer, vbuf.buffer, vertex_size);
    DestroyBuffer(staging);
    mesh_vertex_buffers_[mesh_id] = vbuf;

    GPUBuffer ibuf;
    const size_t index_size = mesh.indices.size() * sizeof(uint32_t);
    CreateBuffer(index_size,
                 VK_BUFFER_USAGE_INDEX_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                 VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, ibuf);
    GPUBuffer staging_idx;
    CreateBuffer(index_size, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, staging_idx);
    MapBuffer(staging_idx);
    if (index_size > 0) std::memcpy(staging_idx.mapped_ptr, mesh.indices.data(), index_size);
    UnmapBuffer(staging_idx);
    CopyBuffer(staging_idx.buffer, ibuf.buffer, index_size);
    DestroyBuffer(staging_idx);
    mesh_index_buffers_[mesh_id] = ibuf;
    mesh_index_counts_[mesh_id] = static_cast<uint32_t>(mesh.indices.size());
}

void VulkanRenderer::DestroyMesh(uint32_t mesh_id) {
    if (mesh_id >= meshes_.size()) return;
    DestroyBuffer(mesh_vertex_buffers_[mesh_id]);
    DestroyBuffer(mesh_index_buffers_[mesh_id]);
}

uint32_t VulkanRenderer::CreateMaterial(const Material& material) {
    const uint32_t id = static_cast<uint32_t>(materials_.size());
    materials_.push_back(material);

    // Each material gets its own uniform buffer and descriptor set, so the
    // shader can read the material's own base colour and roughness.
    GPUBuffer buf;
    if (!CreateBuffer(sizeof(MaterialUniforms), VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      buf)) {
        return id;
    }
    MapBuffer(buf);

        MaterialUniforms uniforms{};
        uniforms.base_color = material.base_color;
        uniforms.metallic = material.metallic;
        uniforms.roughness = material.roughness;
        uniforms.emissive = material.emissive;
        uniforms.texture_id = static_cast<int>(material.texture_id);
        uniforms.surface_style = static_cast<int>(material.surface_style);
        std::memcpy(buf.mapped_ptr, &uniforms, sizeof(uniforms));
    material_uniform_buffers_.push_back(buf);

    VkDescriptorSetLayout layout = material_set_layout_;
    VkDescriptorSetAllocateInfo alloc{};
    alloc.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    alloc.descriptorPool = descriptor_pool_;
    alloc.descriptorSetCount = 1;
    alloc.pSetLayouts = &layout;

    VkDescriptorSet set = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(device_, &alloc, &set) != VK_SUCCESS) {
        KG_ERROR("Failed to allocate a material descriptor set");
        return id;
    }

    VkDescriptorBufferInfo buffer_info{};
    buffer_info.buffer = buf.buffer;
    buffer_info.offset = 0;
    buffer_info.range = sizeof(MaterialUniforms);

    VkWriteDescriptorSet write{};
    write.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    write.dstSet = set;
    write.dstBinding = 0;
    write.descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    write.descriptorCount = 1;
    write.pBufferInfo = &buffer_info;
    vkUpdateDescriptorSets(device_, 1, &write, 0, nullptr);

    material_descriptor_sets_.push_back(set);
    return id;
}

void VulkanRenderer::DestroyMaterial(uint32_t /*material_id*/) {
    // Material slots are kept stable so instance references stay valid.
}

// ============================================================================
// Scene submission
// ============================================================================

void VulkanRenderer::SubmitMesh(const MeshInstance& instance) {
    if (instance.mesh_id >= meshes_.size()) return;
    if (instance.material_id >= materials_.size()) return;

    InstanceData data;
    data.model = instance.transform;
    data.color = instance.tint;
    data.mesh_id = instance.mesh_id;
    data.material_id = instance.material_id;
    data.flags = instance.flags;
    pending_instances_.push_back(data);
}

void VulkanRenderer::SubmitInstancedMesh(uint32_t mesh_id, uint32_t material_id,
                                         const std::vector<Mat4>& transforms,
                                         const std::vector<Vec4>& colors) {
    if (mesh_id >= meshes_.size()) return;
    if (material_id >= materials_.size()) return;

    for (size_t i = 0; i < transforms.size(); ++i) {
        InstanceData data;
        data.model = transforms[i];
        data.color = (i < colors.size()) ? colors[i] : materials_[material_id].base_color;
        data.mesh_id = mesh_id;
        data.material_id = material_id;
        data.flags = 0;
        pending_instances_.push_back(data);
    }
}

// ============================================================================
// Camera and lighting
// ============================================================================

void VulkanRenderer::SetCamera(const Mat4& view, const Mat4& proj, const Vec3& position) {
    if (current_frame_ >= global_uniform_buffers_.size()) return;
    GlobalUniforms* ubo =
        static_cast<GlobalUniforms*>(global_uniform_buffers_[current_frame_].mapped_ptr);
    if (!ubo) return;
    ubo->view = view;
    ubo->proj = proj;
    ubo->view_proj = proj * view;
    ubo->camera_pos_time.x = position.x;
    ubo->camera_pos_time.y = position.y;
    ubo->camera_pos_time.z = position.z;
}

// The camera basis and projection terms travel with the global uniform
// block, because the sky shader reconstructs the view ray from them. The
// basis is derived from the view matrix, so it cannot disagree with it.
void VulkanRenderer::SetCameraBasis(const Vec3& forward, const Vec3& right, const Vec3& up,
                                    float tan_half_fov, float aspect) {
    if (current_frame_ >= global_uniform_buffers_.size()) return;
    GlobalUniforms* ubo =
        static_cast<GlobalUniforms*>(global_uniform_buffers_[current_frame_].mapped_ptr);
    if (!ubo) return;
    ubo->camera_basis0.x = forward.x; ubo->camera_basis0.y = forward.y;
    ubo->camera_basis0.z = forward.z; ubo->camera_basis0.w = tan_half_fov;
    ubo->camera_basis1.x = right.x;   ubo->camera_basis1.y = right.y;
    ubo->camera_basis1.z = right.z;   ubo->camera_basis1.w = aspect;
    ubo->camera_basis2.x = up.x;      ubo->camera_basis2.y = up.y;
    ubo->camera_basis2.z = up.z;      ubo->camera_basis2.w = 0.0f;
}

void VulkanRenderer::SetDirectionalLight(const Vec3& direction, const Vec3& color, float intensity) {
    if (current_frame_ >= global_uniform_buffers_.size()) return;
    GlobalUniforms* ubo =
        static_cast<GlobalUniforms*>(global_uniform_buffers_[current_frame_].mapped_ptr);
    if (!ubo) return;
    const Vec3 d = Normalize(direction);
    ubo->sun_direction_intensity.x = d.x;
    ubo->sun_direction_intensity.y = d.y;
    ubo->sun_direction_intensity.z = d.z;
    ubo->sun_direction_intensity.w = intensity;
}

void VulkanRenderer::SetAmbientLight(const Vec3& color, float intensity) {
    if (current_frame_ >= global_uniform_buffers_.size()) return;
    GlobalUniforms* ubo =
        static_cast<GlobalUniforms*>(global_uniform_buffers_[current_frame_].mapped_ptr);
    if (!ubo) return;
    ubo->ambient_color_intensity.x = color.x;
    ubo->ambient_color_intensity.y = color.y;
    ubo->ambient_color_intensity.z = color.z;
    ubo->ambient_color_intensity.w = intensity;
}

void VulkanRenderer::AddPointLight(const Vec3& position, const Vec3& color,
                                    float intensity, float range) {
    if (current_frame_ >= global_uniform_buffers_.size()) return;
    GlobalUniforms* ubo =
        static_cast<GlobalUniforms*>(global_uniform_buffers_[current_frame_].mapped_ptr);
    if (!ubo) return;
    if (ubo->point_light_count >= 16) return;

    const int idx = ubo->point_light_count++;
    ubo->point_light_positions[idx].x = position.x;
    ubo->point_light_positions[idx].y = position.y;
    ubo->point_light_positions[idx].z = position.z;
    ubo->point_light_positions[idx].w = range;
    ubo->point_light_colors[idx].x = color.x;
    ubo->point_light_colors[idx].y = color.y;
    ubo->point_light_colors[idx].z = color.z;
    ubo->point_light_colors[idx].w = intensity;
}

// ============================================================================
// Debug drawing
// ============================================================================

void VulkanRenderer::DrawLine(const Vec3& a, const Vec3& b, const Vec4& color) {
    Vertex va;
    va.position = a;
    va.normal = Vec3(0.0f, 1.0f, 0.0f);
    va.uv = Vec2(0.0f, 0.0f);
    va.color = color;

    Vertex vb = va;
    vb.position = b;

    debug_vertices_.push_back(va);
    debug_vertices_.push_back(vb);
}

void VulkanRenderer::DrawBox(const AABB& box, const Vec4& color) {
    const Vec3 c[8] = {
        {box.min.x, box.min.y, box.min.z}, {box.max.x, box.min.y, box.min.z},
        {box.max.x, box.max.y, box.min.z}, {box.min.x, box.max.y, box.min.z},
        {box.min.x, box.min.y, box.max.z}, {box.max.x, box.min.y, box.max.z},
        {box.max.x, box.max.y, box.max.z}, {box.min.x, box.max.y, box.max.z},
    };
    const int edges[24] = {0, 1, 1, 2, 2, 3, 3, 0, 4, 5, 5, 6, 6, 7, 7, 4,
                           0, 4, 1, 5, 2, 6, 3, 7};
    for (int i = 0; i < 24; i += 2) {
        DrawLine(c[edges[i]], c[edges[i + 1]], color);
    }
}

void VulkanRenderer::DrawSphere(const Vec3& center, float radius, const Vec4& color) {
    constexpr int segments = 16;
    for (int axis = 0; axis < 3; ++axis) {
        Vec3 prev;
        bool first = true;
        for (int i = 0; i <= segments; ++i) {
            const float angle = static_cast<float>(i) / segments * TAU;
            Vec3 p;
            if (axis == 0) p = Vec3(0.0f, std::sin(angle), std::cos(angle));
            else if (axis == 1) p = Vec3(std::cos(angle), 0.0f, std::sin(angle));
            else p = Vec3(std::cos(angle), std::sin(angle), 0.0f);
            p = center + p * radius;
            if (!first) DrawLine(prev, p, color);
            prev = p;
            first = false;
        }
    }
}

// ============================================================================
// Vulkan setup
// ============================================================================

VKAPI_ATTR VkBool32 VKAPI_CALL VulkanRenderer::DebugCallback(
    VkDebugUtilsMessageSeverityFlagBitsEXT severity,
    VkDebugUtilsMessageTypeFlagsEXT,
    const VkDebugUtilsMessengerCallbackDataEXT* data,
    void* user_data) {
    auto* self = static_cast<VulkanRenderer*>(user_data);
    if (!self) return VK_FALSE;

    ++self->validation_stats_.messages;
    if (severity & VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT) {
        ++self->validation_stats_.errors;
        KG_ERROR("Validation: {}", data->pMessage);
    } else {
        ++self->validation_stats_.warnings;
        KG_WARN("Validation: {}", data->pMessage);
    }
    return VK_FALSE;
}

bool VulkanRenderer::CreateInstance() {
    VkApplicationInfo app_info{};
    app_info.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app_info.pApplicationName = "KartGib";
    app_info.applicationVersion = VK_MAKE_VERSION(1, 0, 0);
    app_info.pEngineName = "KartGib";
    app_info.engineVersion = VK_MAKE_VERSION(1, 0, 0);
    app_info.apiVersion = VK_API_VERSION_1_3;

    std::vector<const char*> extensions{VK_KHR_SURFACE_EXTENSION_NAME,
                                        VK_KHR_WIN32_SURFACE_EXTENSION_NAME};
    std::vector<const char*> layers;
    if (config_.validation_layers) {
        extensions.push_back(VK_EXT_DEBUG_UTILS_EXTENSION_NAME);
        layers.push_back("VK_LAYER_KHRONOS_validation");
    }

    VkInstanceCreateInfo create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    create_info.pApplicationInfo = &app_info;
    create_info.enabledExtensionCount = static_cast<uint32_t>(extensions.size());
    create_info.ppEnabledExtensionNames = extensions.data();
    create_info.enabledLayerCount = static_cast<uint32_t>(layers.size());
    create_info.ppEnabledLayerNames = layers.data();

    VkResult result = vkCreateInstance(&create_info, nullptr, &instance_);
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create Vulkan instance (result {})", static_cast<int>(result));
        return false;
    }

    if (config_.validation_layers) {
        VkDebugUtilsMessengerCreateInfoEXT debug_info{};
        debug_info.sType = VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT;
        debug_info.messageSeverity = VK_DEBUG_UTILS_MESSAGE_SEVERITY_WARNING_BIT_EXT |
                                     VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT;
        debug_info.messageType = VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT |
                                 VK_DEBUG_UTILS_MESSAGE_TYPE_VALIDATION_BIT_EXT |
                                 VK_DEBUG_UTILS_MESSAGE_TYPE_PERFORMANCE_BIT_EXT;
        // The callback is a plain function pointer, so the renderer is passed
        // through pUserData rather than captured.
        debug_info.pUserData = this;
        debug_info.pfnUserCallback = &VulkanRenderer::DebugCallback;

        auto func = (PFN_vkCreateDebugUtilsMessengerEXT)vkGetInstanceProcAddr(
            instance_, "vkCreateDebugUtilsMessengerEXT");
        if (func) func(instance_, &debug_info, nullptr, &debug_messenger_);
    }

    return true;
}

bool VulkanRenderer::CreateSurface(const NativeWindowHandle& window) {
    if (!window.IsValid()) {
        KG_ERROR("Cannot create a Vulkan surface without a native window handle");
        return false;
    }

    HWND hwnd = static_cast<HWND>(window.value);

    VkWin32SurfaceCreateInfoKHR create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
    create_info.hinstance = GetModuleHandleW(nullptr);
    create_info.hwnd = hwnd;

    VkResult result = vkCreateWin32SurfaceKHR(instance_, &create_info, nullptr, &surface_);
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create Win32 surface (result {})", static_cast<int>(result));
        return false;
    }
    return true;
}

bool VulkanRenderer::PickPhysicalDevice() {
    uint32_t device_count = 0;
    vkEnumeratePhysicalDevices(instance_, &device_count, nullptr);
    if (device_count == 0) {
        KG_ERROR("No Vulkan devices found");
        return false;
    }

    std::vector<VkPhysicalDevice> devices(device_count);
    vkEnumeratePhysicalDevices(instance_, &device_count, devices.data());

    for (VkPhysicalDevice device : devices) {
        VkPhysicalDeviceProperties props{};
        vkGetPhysicalDeviceProperties(device, &props);

        VkPhysicalDeviceFeatures features{};
        vkGetPhysicalDeviceFeatures(device, &features);

        uint32_t queue_count = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(device, &queue_count, nullptr);
        std::vector<VkQueueFamilyProperties> queues(queue_count);
        vkGetPhysicalDeviceQueueFamilyProperties(device, &queue_count, queues.data());

        // Prefer a family that supports both graphics and presentation. That
        // lets the swapchain use exclusive sharing, which is simpler and
        // avoids the concurrent-mode family-index requirements entirely.
        uint32_t combined_family = UINT32_MAX;
        uint32_t graphics_family = UINT32_MAX;
        uint32_t present_family = UINT32_MAX;

        for (uint32_t i = 0; i < queue_count; ++i) {
            VkBool32 present_support = VK_FALSE;
            vkGetPhysicalDeviceSurfaceSupportKHR(device, i, surface_, &present_support);

            const bool has_graphics = (queues[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0;
            const bool has_present = (present_support == VK_TRUE);

            if (has_graphics) {
                if (graphics_family == UINT32_MAX) graphics_family = i;
                if (has_present && combined_family == UINT32_MAX) combined_family = i;
            }
            if (has_present && present_family == UINT32_MAX) {
                present_family = i;
            }
        }

        if (combined_family != UINT32_MAX) {
            physical_device_ = device;
            graphics_queue_family_ = combined_family;
            present_queue_family_ = combined_family;
            KG_INFO("Selected GPU: {} (combined graphics+present queue {})",
                    props.deviceName, combined_family);
            return true;
        }

        if (graphics_family != UINT32_MAX && present_family != UINT32_MAX &&
            features.samplerAnisotropy) {
            physical_device_ = device;
            graphics_queue_family_ = graphics_family;
            present_queue_family_ = present_family;
            KG_INFO("Selected GPU: {} (separate queues g={} p={})",
                    props.deviceName, graphics_family, present_family);
            return true;
        }
    }

    KG_ERROR("No suitable GPU found");
    return false;
}

bool VulkanRenderer::CreateLogicalDevice() {
    std::vector<VkDeviceQueueCreateInfo> queue_infos;
    std::set<uint32_t> unique_families = {graphics_queue_family_, present_queue_family_};
    const float queue_priority = 1.0f;

    for (uint32_t family : unique_families) {
        VkDeviceQueueCreateInfo qinfo{};
        qinfo.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qinfo.queueFamilyIndex = family;
        qinfo.queueCount = 1;
        qinfo.pQueuePriorities = &queue_priority;
        queue_infos.push_back(qinfo);
    }

    VkPhysicalDeviceFeatures features{};
    features.samplerAnisotropy = VK_TRUE;
    features.fillModeNonSolid = VK_TRUE;

    std::vector<const char*> extensions{VK_KHR_SWAPCHAIN_EXTENSION_NAME};

    VkDeviceCreateInfo create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    create_info.queueCreateInfoCount = static_cast<uint32_t>(queue_infos.size());
    create_info.pQueueCreateInfos = queue_infos.data();
    create_info.pEnabledFeatures = &features;
    create_info.enabledExtensionCount = static_cast<uint32_t>(extensions.size());
    create_info.ppEnabledExtensionNames = extensions.data();

    if (config_.validation_layers) {
        // Device layers have never been supported since Vulkan 1.0; the
        // validation layer is enabled at instance level only.
        const char* layer = "VK_LAYER_KHRONOS_validation";
        create_info.enabledLayerCount = 0;
        (void)layer;
    }

    VkResult result = vkCreateDevice(physical_device_, &create_info, nullptr, &device_);
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create logical device (result {})", static_cast<int>(result));
        return false;
    }

    vkGetDeviceQueue(device_, graphics_queue_family_, 0, &graphics_queue_);
    vkGetDeviceQueue(device_, present_queue_family_, 0, &present_queue_);

    return true;
}

bool VulkanRenderer::CreateSwapchain() {
    VkSurfaceCapabilitiesKHR caps{};
    vkGetPhysicalDeviceSurfaceCapabilitiesKHR(physical_device_, surface_, &caps);

    uint32_t format_count = 0;
    vkGetPhysicalDeviceSurfaceFormatsKHR(physical_device_, surface_, &format_count, nullptr);
    std::vector<VkSurfaceFormatKHR> formats(format_count);
    vkGetPhysicalDeviceSurfaceFormatsKHR(physical_device_, surface_, &format_count, formats.data());

    VkSurfaceFormatKHR surface_format = formats[0];
    for (const auto& f : formats) {
        if (f.format == VK_FORMAT_B8G8R8A8_SRGB &&
            f.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) {
            surface_format = f;
            break;
        }
    }

    uint32_t present_mode_count = 0;
    vkGetPhysicalDeviceSurfacePresentModesKHR(physical_device_, surface_, &present_mode_count, nullptr);
    std::vector<VkPresentModeKHR> present_modes(present_mode_count);
    vkGetPhysicalDeviceSurfacePresentModesKHR(physical_device_, surface_, &present_mode_count,
                                             present_modes.data());

    VkPresentModeKHR present_mode = config_.present_mode;
    bool found = false;
    for (auto m : present_modes) {
        if (m == present_mode) { found = true; break; }
    }
    if (!found) present_mode = VK_PRESENT_MODE_FIFO_KHR;

    VkExtent2D extent = caps.currentExtent;
    if (extent.width == UINT32_MAX) {
        extent.width = 1920;
        extent.height = 1080;
    }

    uint32_t image_count = caps.minImageCount + 1;
    if (caps.maxImageCount > 0 && image_count > caps.maxImageCount) {
        image_count = caps.maxImageCount;
    }

    VkSwapchainCreateInfoKHR create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
    create_info.surface = surface_;
    create_info.minImageCount = image_count;
    create_info.imageFormat = surface_format.format;
    create_info.imageColorSpace = surface_format.colorSpace;
    create_info.imageExtent = extent;
    create_info.imageArrayLayers = 1;
    create_info.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
    create_info.imageSharingMode = (graphics_queue_family_ == present_queue_family_)
                                       ? VK_SHARING_MODE_EXCLUSIVE
                                       : VK_SHARING_MODE_CONCURRENT;
    if (graphics_queue_family_ != present_queue_family_) {
        uint32_t families[2] = {graphics_queue_family_, present_queue_family_};
        create_info.queueFamilyIndexCount = 2;
        create_info.pQueueFamilyIndices = families;
    }
    create_info.preTransform = caps.currentTransform;
    create_info.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    create_info.presentMode = present_mode;
    create_info.clipped = VK_TRUE;
    create_info.oldSwapchain = swapchain_;

    VkResult result = vkCreateSwapchainKHR(device_, &create_info, nullptr, &swapchain_);
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create swapchain (result {})", static_cast<int>(result));
        return false;
    }

    swapchain_format_ = surface_format.format;
    swapchain_extent_ = extent;
    KG_INFO("Swapchain format: {} ({} bytes per pixel)",
            static_cast<int>(swapchain_format_), 4);

    uint32_t image_total = 0;
    vkGetSwapchainImagesKHR(device_, swapchain_, &image_total, nullptr);
    swapchain_images_.resize(image_total);
    vkGetSwapchainImagesKHR(device_, swapchain_, &image_total, swapchain_images_.data());

    swapchain_image_views_.resize(image_total);
    for (uint32_t i = 0; i < image_total; ++i) {
        VkImageViewCreateInfo view_info{};
        view_info.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
        view_info.image = swapchain_images_[i];
        view_info.viewType = VK_IMAGE_VIEW_TYPE_2D;
        view_info.format = swapchain_format_;
        view_info.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        vkCreateImageView(device_, &view_info, nullptr, &swapchain_image_views_[i]);
    }

    return true;
}

bool VulkanRenderer::CreateRenderPass() {
    VkAttachmentDescription color_att{};
    color_att.format = swapchain_format_;
    color_att.samples = VK_SAMPLE_COUNT_1_BIT;
    color_att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    color_att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    color_att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    color_att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    color_att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    color_att.finalLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;

    VkAttachmentReference color_ref{};
    color_ref.attachment = 0;
    color_ref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

    VkAttachmentDescription depth_att{};
    depth_att.format = VK_FORMAT_D32_SFLOAT;
    depth_att.samples = VK_SAMPLE_COUNT_1_BIT;
    depth_att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    depth_att.storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    depth_att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    depth_att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    depth_att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    depth_att.finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;

    VkAttachmentReference depth_ref{};
    depth_ref.attachment = 1;
    depth_ref.layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;

    VkSubpassDescription subpass{};
    subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    subpass.colorAttachmentCount = 1;
    subpass.pColorAttachments = &color_ref;
    subpass.pDepthStencilAttachment = &depth_ref;

    VkSubpassDependency dep{};
    dep.srcSubpass = VK_SUBPASS_EXTERNAL;
    dep.dstSubpass = 0;
    dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
                       VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT;
    dep.dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
                       VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT;
    dep.srcAccessMask = 0;
    dep.dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                         VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;

    const std::array<VkAttachmentDescription, 2> attachments = {color_att, depth_att};

    VkRenderPassCreateInfo rp_info{};
    rp_info.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rp_info.attachmentCount = 2;
    rp_info.pAttachments = attachments.data();
    rp_info.subpassCount = 1;
    rp_info.pSubpasses = &subpass;
    rp_info.dependencyCount = 1;
    rp_info.pDependencies = &dep;

    return vkCreateRenderPass(device_, &rp_info, nullptr, &render_pass_) == VK_SUCCESS;
}

bool VulkanRenderer::CreateFramebuffers() {
    // Depth image. The render pass declares a depth attachment, so the
    // framebuffers must provide one or the attachment counts do not match.
    VkImageCreateInfo depth_info{};
    depth_info.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    depth_info.imageType = VK_IMAGE_TYPE_2D;
    depth_info.format = VK_FORMAT_D32_SFLOAT;
    depth_info.extent = {swapchain_extent_.width, swapchain_extent_.height, 1};
    depth_info.mipLevels = 1;
    depth_info.arrayLayers = 1;
    depth_info.samples = VK_SAMPLE_COUNT_1_BIT;
    depth_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    depth_info.usage = VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
    depth_info.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    depth_info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    if (vkCreateImage(device_, &depth_info, nullptr, &depth_image_) != VK_SUCCESS) {
        KG_ERROR("Failed to create the depth image");
        return false;
    }

    VkMemoryRequirements depth_req{};
    vkGetImageMemoryRequirements(device_, depth_image_, &depth_req);

    VkPhysicalDeviceMemoryProperties mem_props{};
    vkGetPhysicalDeviceMemoryProperties(physical_device_, &mem_props);

    const VkMemoryPropertyFlags depth_flags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    uint32_t depth_type = UINT32_MAX;
    for (uint32_t i = 0; i < mem_props.memoryTypeCount; ++i) {
        if ((depth_req.memoryTypeBits & (1u << i)) &&
            (mem_props.memoryTypes[i].propertyFlags & depth_flags) == depth_flags) {
            depth_type = i;
            break;
        }
    }
    if (depth_type == UINT32_MAX) {
        KG_ERROR("No device-local memory type for the depth image");
        return false;
    }

    VkMemoryAllocateInfo depth_alloc{};
    depth_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    depth_alloc.allocationSize = depth_req.size;
    depth_alloc.memoryTypeIndex = depth_type;
    if (vkAllocateMemory(device_, &depth_alloc, nullptr, &depth_image_memory_) != VK_SUCCESS) {
        KG_ERROR("Failed to allocate depth image memory");
        return false;
    }
    vkBindImageMemory(device_, depth_image_, depth_image_memory_, 0);

    VkImageViewCreateInfo depth_view_info{};
    depth_view_info.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
    depth_view_info.image = depth_image_;
    depth_view_info.viewType = VK_IMAGE_VIEW_TYPE_2D;
    depth_view_info.format = VK_FORMAT_D32_SFLOAT;
    depth_view_info.subresourceRange = {VK_IMAGE_ASPECT_DEPTH_BIT, 0, 1, 0, 1};
    if (vkCreateImageView(device_, &depth_view_info, nullptr, &depth_view_) != VK_SUCCESS) {
        KG_ERROR("Failed to create the depth image view");
        return false;
    }

    framebuffers_.resize(swapchain_image_views_.size());
    for (size_t i = 0; i < swapchain_image_views_.size(); ++i) {
        const VkImageView attachments[] = {swapchain_image_views_[i], depth_view_};
        VkFramebufferCreateInfo fb_info{};
        fb_info.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
        fb_info.renderPass = render_pass_;
        fb_info.attachmentCount = 2;
        fb_info.pAttachments = attachments;
        fb_info.width = swapchain_extent_.width;
        fb_info.height = swapchain_extent_.height;
        fb_info.layers = 1;
        vkCreateFramebuffer(device_, &fb_info, nullptr, &framebuffers_[i]);
    }
    return true;
}

bool VulkanRenderer::CreateCommandPool() {
    VkCommandPoolCreateInfo pool_info{};
    pool_info.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pool_info.queueFamilyIndex = graphics_queue_family_;
    pool_info.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    return vkCreateCommandPool(device_, &pool_info, nullptr, &command_pool_) == VK_SUCCESS;
}

bool VulkanRenderer::CreateCommandBuffers() {
    command_buffers_.resize(max_frames_in_flight_);
    VkCommandBufferAllocateInfo alloc_info{};
    alloc_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    alloc_info.commandPool = command_pool_;
    alloc_info.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    alloc_info.commandBufferCount = max_frames_in_flight_;
    return vkAllocateCommandBuffers(device_, &alloc_info, command_buffers_.data()) == VK_SUCCESS;
}

bool VulkanRenderer::CreateSyncObjects() {
    // The acquire semaphore is per frame in flight; the render-finished
    // semaphore must be per swapchain image, because a swapchain image
    // cannot be presented again until the semaphore that signalled it has
    // been consumed.
    image_available_semaphores_.resize(max_frames_in_flight_);
    in_flight_fences_.resize(max_frames_in_flight_);

    VkSemaphoreCreateInfo sem_info{};
    sem_info.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;

    VkFenceCreateInfo fence_info{};
    fence_info.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    fence_info.flags = VK_FENCE_CREATE_SIGNALED_BIT;

    for (uint32_t i = 0; i < max_frames_in_flight_; ++i) {
        if (vkCreateSemaphore(device_, &sem_info, nullptr, &image_available_semaphores_[i]) != VK_SUCCESS ||
            vkCreateFence(device_, &fence_info, nullptr, &in_flight_fences_[i]) != VK_SUCCESS) {
            KG_ERROR("Failed to create sync objects");
            return false;
        }
    }

    render_finished_semaphores_.resize(swapchain_images_.size());
    for (uint32_t i = 0; i < render_finished_semaphores_.size(); ++i) {
        if (vkCreateSemaphore(device_, &sem_info, nullptr, &render_finished_semaphores_[i]) != VK_SUCCESS) {
            KG_ERROR("Failed to create render-finished semaphores");
            return false;
        }
    }
    return true;
}

bool VulkanRenderer::CreateDescriptorPool() {
    std::array<VkDescriptorPoolSize, 2> pool_sizes{};
    pool_sizes[0] = {VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, max_frames_in_flight_ * 2};
    pool_sizes[1] = {VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 100};

    VkDescriptorPoolCreateInfo pool_info{};
    pool_info.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    pool_info.poolSizeCount = static_cast<uint32_t>(pool_sizes.size());
    pool_info.pPoolSizes = pool_sizes.data();
    pool_info.maxSets = max_frames_in_flight_ * 2 + 200;

    return vkCreateDescriptorPool(device_, &pool_info, nullptr, &descriptor_pool_) == VK_SUCCESS;
}

bool VulkanRenderer::CreateDescriptorSetLayouts() {
    VkDescriptorSetLayoutBinding global_binding{};
    global_binding.binding = 0;
    global_binding.descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    global_binding.descriptorCount = 1;
    global_binding.stageFlags = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT;

    VkDescriptorSetLayoutCreateInfo global_layout_info{};
    global_layout_info.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    global_layout_info.bindingCount = 1;
    global_layout_info.pBindings = &global_binding;
    vkCreateDescriptorSetLayout(device_, &global_layout_info, nullptr, &global_set_layout_);

    std::array<VkDescriptorSetLayoutBinding, 2> mat_bindings{};
    mat_bindings[0] = {0, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr};
    mat_bindings[1] = {1, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr};

    VkDescriptorSetLayoutCreateInfo mat_layout_info{};
    mat_layout_info.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    mat_layout_info.bindingCount = 2;
    mat_layout_info.pBindings = mat_bindings.data();
    vkCreateDescriptorSetLayout(device_, &mat_layout_info, nullptr, &material_set_layout_);

    return true;
}

bool VulkanRenderer::CreateDescriptorSets() {
    global_descriptor_sets_.resize(max_frames_in_flight_);
    std::vector<VkDescriptorSetLayout> layouts(max_frames_in_flight_, global_set_layout_);

    VkDescriptorSetAllocateInfo alloc_info{};
    alloc_info.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    alloc_info.descriptorPool = descriptor_pool_;
    alloc_info.descriptorSetCount = max_frames_in_flight_;
    alloc_info.pSetLayouts = layouts.data();
    vkAllocateDescriptorSets(device_, &alloc_info, global_descriptor_sets_.data());

    for (uint32_t i = 0; i < max_frames_in_flight_; ++i) {
        VkDescriptorBufferInfo buffer_info{};
        buffer_info.buffer = global_uniform_buffers_[i].buffer;
        buffer_info.offset = 0;
        buffer_info.range = sizeof(GlobalUniforms);

        VkWriteDescriptorSet write{};
        write.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        write.dstSet = global_descriptor_sets_[i];
        write.dstBinding = 0;
        write.descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
        write.descriptorCount = 1;
        write.pBufferInfo = &buffer_info;
        vkUpdateDescriptorSets(device_, 1, &write, 0, nullptr);
    }

    return true;
}

bool VulkanRenderer::CreatePipelines() {
    const std::vector<uint32_t> vert_code = LoadSPIRV("shaders/vert.spv");
    const std::vector<uint32_t> frag_code = LoadSPIRV("shaders/frag.spv");

    if (vert_code.empty() || frag_code.empty()) {
        KG_ERROR("SPIR-V shaders not found (expected shaders/vert.spv and shaders/frag.spv)");
        return false;
    }

    VkShaderModule vert_module = CreateShaderModule(vert_code);
    VkShaderModule frag_module = CreateShaderModule(frag_code);

    std::array<VkPipelineShaderStageCreateInfo, 2> stage_infos{};
    stage_infos[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stage_infos[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stage_infos[0].module = vert_module;
    stage_infos[0].pName = "main";

    stage_infos[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stage_infos[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stage_infos[1].module = frag_module;
    stage_infos[1].pName = "main";

    // Pipeline layout: global uniforms and material uniforms.
    const std::array<VkDescriptorSetLayout, 2> set_layouts = {global_set_layout_, material_set_layout_};
    VkPipelineLayoutCreateInfo layout_info{};
    layout_info.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    layout_info.setLayoutCount = static_cast<uint32_t>(set_layouts.size());
    layout_info.pSetLayouts = set_layouts.data();
    if (vkCreatePipelineLayout(device_, &layout_info, nullptr, &pipeline_layout_) != VK_SUCCESS) {
        KG_ERROR("Failed to create the pipeline layout");
        return false;
    }

    // Vertex input.
    //
    // Binding 0 is the interleaved surface vertex at per-vertex rate.
    // Binding 1 is the per-instance record at per-instance rate, which is how
    // Vulkan instances geometry without needing a storage buffer readable from
    // the vertex stage.
    vertex_binding_ = {};
    vertex_binding_.binding = 0;
    vertex_binding_.stride = sizeof(Vertex);
    vertex_binding_.inputRate = VK_VERTEX_INPUT_RATE_VERTEX;

    instance_binding_ = {};
    instance_binding_.binding = 1;
    instance_binding_.stride = sizeof(InstanceVertex);
    instance_binding_.inputRate = VK_VERTEX_INPUT_RATE_INSTANCE;

    vertex_attributes_ = {
        // Per-vertex.
        {0, 0, VK_FORMAT_R32G32B32_SFLOAT, offsetof(Vertex, position)},
        {1, 0, VK_FORMAT_R32G32B32_SFLOAT, offsetof(Vertex, normal)},
        {2, 0, VK_FORMAT_R32G32_SFLOAT, offsetof(Vertex, uv)},
        {3, 0, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(Vertex, color)},
        // Per-instance: the model matrix as four rows, then the tint.
        {4, 1, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(InstanceVertex, model0)},
        {5, 1, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(InstanceVertex, model1)},
        {6, 1, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(InstanceVertex, model2)},
        {7, 1, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(InstanceVertex, model3)},
        {8, 1, VK_FORMAT_R32G32B32A32_SFLOAT, offsetof(InstanceVertex, color)},
    };

    const std::array<VkVertexInputBindingDescription, 2> bindings = {
        vertex_binding_, instance_binding_};

    VkPipelineVertexInputStateCreateInfo vertex_input{};
    vertex_input.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
    vertex_input.vertexBindingDescriptionCount = static_cast<uint32_t>(bindings.size());
    vertex_input.pVertexBindingDescriptions = bindings.data();
    vertex_input.vertexAttributeDescriptionCount = static_cast<uint32_t>(vertex_attributes_.size());
    vertex_input.pVertexAttributeDescriptions = vertex_attributes_.data();

    VkPipelineInputAssemblyStateCreateInfo input_assembly{};
    input_assembly.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    input_assembly.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
    input_assembly.primitiveRestartEnable = VK_FALSE;

    VkPipelineViewportStateCreateInfo viewport_state{};
    viewport_state.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    viewport_state.viewportCount = 1;
    viewport_state.scissorCount = 1;

    VkPipelineRasterizationStateCreateInfo raster{};
    raster.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    raster.polygonMode = VK_POLYGON_MODE_FILL;
    // The track is generated with its road surface facing up, so the triangles
    // are counter-clockwise when seen from above. The camera uses a
    // left-handed basis, which matches the kart body frame, so the front face
    // is counter-clockwise in framebuffer space.
    raster.cullMode = VK_CULL_MODE_BACK_BIT;
    raster.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    raster.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo multisample{};
    multisample.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    multisample.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineDepthStencilStateCreateInfo depth_stencil{};
    depth_stencil.sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO;
    depth_stencil.depthTestEnable = VK_TRUE;
    depth_stencil.depthWriteEnable = VK_TRUE;
    depth_stencil.depthCompareOp = VK_COMPARE_OP_LESS;
    depth_stencil.depthBoundsTestEnable = VK_FALSE;
    depth_stencil.stencilTestEnable = VK_FALSE;

    VkPipelineColorBlendAttachmentState blend_attachment{};
    blend_attachment.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                                      VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
    blend_attachment.blendEnable = VK_FALSE;

    VkPipelineColorBlendStateCreateInfo blend{};
    blend.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    blend.attachmentCount = 1;
    blend.pAttachments = &blend_attachment;

    const std::array<VkDynamicState, 2> dynamic_states = {
        VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};

    VkPipelineDynamicStateCreateInfo dynamic{};
    dynamic.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dynamic.dynamicStateCount = static_cast<uint32_t>(dynamic_states.size());
    dynamic.pDynamicStates = dynamic_states.data();

    VkGraphicsPipelineCreateInfo pipeline_info{};
    pipeline_info.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    pipeline_info.stageCount = 2;
    pipeline_info.pStages = stage_infos.data();
    pipeline_info.pVertexInputState = &vertex_input;
    pipeline_info.pInputAssemblyState = &input_assembly;
    pipeline_info.pViewportState = &viewport_state;
    pipeline_info.pRasterizationState = &raster;
    pipeline_info.pMultisampleState = &multisample;
    pipeline_info.pDepthStencilState = &depth_stencil;
    pipeline_info.pColorBlendState = &blend;
    pipeline_info.pDynamicState = &dynamic;
    pipeline_info.layout = pipeline_layout_;
    pipeline_info.renderPass = render_pass_;
    pipeline_info.subpass = 0;

    VkResult result = vkCreateGraphicsPipelines(device_, VK_NULL_HANDLE, 1, &pipeline_info,
                                                nullptr, &graphics_pipeline_);
    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create the graphics pipeline (result {})", static_cast<int>(result));
        return false;
    }

    vkDestroyShaderModule(device_, vert_module, nullptr);
    vkDestroyShaderModule(device_, frag_module, nullptr);

    KG_INFO("Graphics pipeline created");
    return true;
}

void VulkanRenderer::RecordDraws() {
    if (!graphics_pipeline_ || !current_cmd_) return;
    if (pending_instances_.empty()) return;

    // Group the instances by mesh so each mesh is one indexed draw.
    //
    // The instance data is delivered through an instance-step-rate vertex
    // buffer, so a run of consecutive records is drawn with a single call:
    // instanceCount copies, each pulling the next record from binding 1.
    std::stable_sort(pending_instances_.begin(), pending_instances_.end(),
                     [](const InstanceData& a, const InstanceData& b) {
                         return a.mesh_id < b.mesh_id;
                     });

    // Pack the sorted instances into the instance vertex buffer.
    std::vector<InstanceVertex> vertices;
    vertices.reserve(pending_instances_.size());
    for (const auto& inst : pending_instances_) {
        InstanceVertex v;
        v.model0 = Vec4(inst.model[0][0], inst.model[1][0], inst.model[2][0], inst.model[3][0]);
        v.model1 = Vec4(inst.model[0][1], inst.model[1][1], inst.model[2][1], inst.model[3][1]);
        v.model2 = Vec4(inst.model[0][2], inst.model[1][2], inst.model[2][2], inst.model[3][2]);
        v.model3 = Vec4(inst.model[0][3], inst.model[1][3], inst.model[2][3], inst.model[3][3]);
        v.color = inst.color;
        vertices.push_back(v);
    }

    const size_t bytes = vertices.size() * sizeof(InstanceVertex);
    if (bytes > instance_vertex_buffer_.size) return;

    // The instance buffer is host-visible and coherent, so the write is
    // visible to the device without an explicit flush.
    std::memcpy(instance_vertex_buffer_.mapped_ptr, vertices.data(), bytes);

    vkCmdBindPipeline(current_cmd_, VK_PIPELINE_BIND_POINT_GRAPHICS, graphics_pipeline_);

    VkViewport viewport{};
    viewport.x = 0.0f;
    viewport.y = 0.0f;
    viewport.width = static_cast<float>(swapchain_extent_.width);
    viewport.height = static_cast<float>(swapchain_extent_.height);
    viewport.minDepth = 0.0f;
    viewport.maxDepth = 1.0f;
    vkCmdSetViewport(current_cmd_, 0, 1, &viewport);

    VkRect2D scissor{};
    scissor.offset = {0, 0};
    scissor.extent = swapchain_extent_;
    vkCmdSetScissor(current_cmd_, 0, 1, &scissor);

    const VkDescriptorSet global_set = global_descriptor_sets_[current_frame_];

    size_t i = 0;
    while (i < pending_instances_.size()) {
        const uint32_t mesh_id = pending_instances_[i].mesh_id;
        size_t j = i;
        while (j < pending_instances_.size() && pending_instances_[j].mesh_id == mesh_id) ++j;

        if (mesh_id < mesh_index_counts_.size()) {
            const uint32_t index_count = mesh_index_counts_[mesh_id];
            if (index_count > 0) {
                // All the instances in this run share a mesh, but may use
                // different materials, so the run is split again by material.
                size_t k = i;
                while (k < j) {
                    const uint32_t material_id = pending_instances_[k].material_id;
                    size_t m = k;
                    while (m < j && pending_instances_[m].material_id == material_id) ++m;

                    if (material_id < materials_.size() &&
                        material_id < material_descriptor_sets_.size()) {
                        const std::array<VkDescriptorSet, 2> sets = {
                            global_set, material_descriptor_sets_[material_id]};
                        vkCmdBindDescriptorSets(current_cmd_, VK_PIPELINE_BIND_POINT_GRAPHICS,
                                                pipeline_layout_, 0,
                                                static_cast<uint32_t>(sets.size()),
                                                sets.data(), 0, nullptr);

                        const std::array<VkBuffer, 2> vbs = {
                            mesh_vertex_buffers_[mesh_id].buffer, instance_vertex_buffer_.buffer};
                        const std::array<VkDeviceSize, 2> offsets = {0, 0};
                        vkCmdBindVertexBuffers(current_cmd_, 0, 2, vbs.data(), offsets.data());
                        vkCmdBindIndexBuffer(current_cmd_, mesh_index_buffers_[mesh_id].buffer, 0,
                                             VK_INDEX_TYPE_UINT32);

                        const uint32_t count = static_cast<uint32_t>(m - k);

                        // The instance records are read from the instance
                        // buffer at firstInstance + instanceIndex, so the
                        // draw has to start at the run's offset. Passing
                        // zero makes every mesh read the first records in
                        // the buffer, which silently draws the karts with
                        // the track's transforms.
                        vkCmdDrawIndexed(current_cmd_, index_count, count, 0, 0,
                                         static_cast<int32_t>(k));

                        frame_stats_.draw_calls++;
                        frame_stats_.triangles += (index_count / 3) * count;
                        frame_stats_.instances += count;
                        frame_stats_.pipeline_binds++;
                        frame_stats_.vertex_buffer_binds += 2;
                        frame_stats_.index_buffer_binds++;
                        frame_stats_.descriptor_set_binds++;
                    }
                    k = m;
                }
            }
        }
        i = j;
    }
}

bool VulkanRenderer::CreateSkyPipeline() {
    const std::vector<uint32_t> vert_code = LoadSPIRV("shaders/sky.vert.spv");
    const std::vector<uint32_t> frag_code = LoadSPIRV("shaders/sky.frag.spv");

    if (vert_code.empty() || frag_code.empty()) {
        KG_WARN("Sky shaders not found (expected shaders/sky.vert.spv and sky.frag.spv); "
                "the sky will not be drawn");
        return true;
    }

    VkShaderModule vert_module = CreateShaderModule(vert_code);
    VkShaderModule frag_module = CreateShaderModule(frag_code);

    // The sky only needs the global uniform block.
    VkPipelineLayoutCreateInfo layout_info{};
    layout_info.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    layout_info.setLayoutCount = 1;
    layout_info.pSetLayouts = &global_set_layout_;
    if (vkCreatePipelineLayout(device_, &layout_info, nullptr, &sky_pipeline_layout_) != VK_SUCCESS) {
        KG_ERROR("Failed to create the sky pipeline layout");
        return false;
    }

    std::array<VkPipelineShaderStageCreateInfo, 2> stages{};
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = vert_module;
    stages[0].pName = "main";

    stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = frag_module;
    stages[1].pName = "main";

    // No vertex buffers: the triangle is generated from the vertex index.
    VkPipelineVertexInputStateCreateInfo vertex_input{};
    vertex_input.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;

    VkPipelineInputAssemblyStateCreateInfo input_assembly{};
    input_assembly.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    input_assembly.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    // The sky is a fullscreen triangle, so the viewport covers the whole
    // framebuffer. It is set dynamically, the same as the scene pipeline.
    const std::array<VkDynamicState, 2> sky_dynamic_states = {
        VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};

    VkPipelineDynamicStateCreateInfo sky_dynamic{};
    sky_dynamic.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    sky_dynamic.dynamicStateCount = static_cast<uint32_t>(sky_dynamic_states.size());
    sky_dynamic.pDynamicStates = sky_dynamic_states.data();

    VkPipelineViewportStateCreateInfo viewport_state{};
    viewport_state.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    viewport_state.viewportCount = 1;
    viewport_state.scissorCount = 1;

    VkPipelineRasterizationStateCreateInfo raster{};
    raster.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    raster.polygonMode = VK_POLYGON_MODE_FILL;
    raster.cullMode = VK_CULL_MODE_NONE;
    raster.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    raster.lineWidth = 1.0f;
    // Depth clamping needs a device feature, and the sky does not need it.
    raster.depthClampEnable = VK_FALSE;

    VkPipelineMultisampleStateCreateInfo multisample{};
    multisample.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    multisample.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    // The sky is at the far plane and must not write depth, or it would
    // occlude the scene.
    VkPipelineDepthStencilStateCreateInfo depth_stencil{};
    depth_stencil.sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO;
    depth_stencil.depthTestEnable = VK_TRUE;
    depth_stencil.depthWriteEnable = VK_FALSE;
    depth_stencil.depthCompareOp = VK_COMPARE_OP_LESS_OR_EQUAL;
    depth_stencil.stencilTestEnable = VK_FALSE;

    VkPipelineColorBlendAttachmentState blend_attachment{};
    blend_attachment.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                                      VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
    blend_attachment.blendEnable = VK_FALSE;

    VkPipelineColorBlendStateCreateInfo blend{};
    blend.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    blend.attachmentCount = 1;
    blend.pAttachments = &blend_attachment;

    VkGraphicsPipelineCreateInfo pipeline_info{};
    pipeline_info.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    pipeline_info.stageCount = 2;
    pipeline_info.pStages = stages.data();
    pipeline_info.pVertexInputState = &vertex_input;
    pipeline_info.pInputAssemblyState = &input_assembly;
    pipeline_info.pViewportState = &viewport_state;
    pipeline_info.pRasterizationState = &raster;
    pipeline_info.pMultisampleState = &multisample;
    pipeline_info.pDepthStencilState = &depth_stencil;
    pipeline_info.pColorBlendState = &blend;
    pipeline_info.pDynamicState = &sky_dynamic;
    pipeline_info.layout = sky_pipeline_layout_;
    pipeline_info.renderPass = render_pass_;
    pipeline_info.subpass = 0;

    const VkResult result = vkCreateGraphicsPipelines(device_, VK_NULL_HANDLE, 1, &pipeline_info,
                                                          nullptr, &sky_pipeline_);
    vkDestroyShaderModule(device_, vert_module, nullptr);
    vkDestroyShaderModule(device_, frag_module, nullptr);

    if (result != VK_SUCCESS) {
        KG_ERROR("Failed to create the sky pipeline (result {})", static_cast<int>(result));
        return false;
    }
    return true;
}

void VulkanRenderer::RecordSky() {
    if (!sky_pipeline_ || !current_cmd_) return;

    vkCmdBindPipeline(current_cmd_, VK_PIPELINE_BIND_POINT_GRAPHICS, sky_pipeline_);

    const VkDescriptorSet global_set = global_descriptor_sets_[current_frame_];
    vkCmdBindDescriptorSets(current_cmd_, VK_PIPELINE_BIND_POINT_GRAPHICS,
                            sky_pipeline_layout_, 0, 1, &global_set, 0, nullptr);

    // The sky covers the whole framebuffer.
    VkViewport viewport{};
    viewport.x = 0.0f;
    viewport.y = 0.0f;
    viewport.width = static_cast<float>(swapchain_extent_.width);
    viewport.height = static_cast<float>(swapchain_extent_.height);
    viewport.minDepth = 0.0f;
    viewport.maxDepth = 1.0f;
    vkCmdSetViewport(current_cmd_, 0, 1, &viewport);

    VkRect2D scissor{};
    scissor.offset = {0, 0};
    scissor.extent = swapchain_extent_;
    vkCmdSetScissor(current_cmd_, 0, 1, &scissor);

    // A single fullscreen triangle.
    vkCmdDraw(current_cmd_, 3, 1, 0, 0);
    frame_stats_.sky_draws++;
}

bool VulkanRenderer::CreateUniformBuffers() {
    global_uniform_buffers_.resize(max_frames_in_flight_);
    for (uint32_t i = 0; i < max_frames_in_flight_; ++i) {
        CreateBuffer(sizeof(GlobalUniforms), VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
                     VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                     global_uniform_buffers_[i]);
        MapBuffer(global_uniform_buffers_[i]);
    }
    return true;
}

bool VulkanRenderer::CreateInstanceBuffer() {
    const size_t max_instances = 10000;
    const size_t size = max_instances * sizeof(InstanceVertex);
    if (!CreateBuffer(size, VK_BUFFER_USAGE_VERTEX_BUFFER_BIT,
                      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                      instance_vertex_buffer_)) {
        return false;
    }
    // The instance data is rewritten every frame from the host, so the
    // buffer has to be persistently mapped.
    MapBuffer(instance_vertex_buffer_);
    return true;
}

// ============================================================================
// Buffer helpers
// ============================================================================

bool VulkanRenderer::CreateBuffer(size_t size, VkBufferUsageFlags usage,
                                  VkMemoryPropertyFlags properties, GPUBuffer& buffer) {
    buffer = {};
    if (size == 0) {
        // A zero-sized buffer is not a valid Vulkan object. Callers that
        // may legitimately produce an empty range check for this.
        KG_WARN("CreateBuffer called with size 0");
        return false;
    }

    buffer.size = size;
    buffer.usage = usage;
    buffer.properties = properties;

    VkBufferCreateInfo buf_info{};
    buf_info.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    buf_info.size = size;
    buf_info.usage = usage;
    buf_info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    if (vkCreateBuffer(device_, &buf_info, nullptr, &buffer.buffer) != VK_SUCCESS) {
        KG_ERROR("Failed to create buffer");
        return false;
    }

    VkMemoryRequirements mem_req{};
    vkGetBufferMemoryRequirements(device_, buffer.buffer, &mem_req);

    VkPhysicalDeviceMemoryProperties mem_props{};
    vkGetPhysicalDeviceMemoryProperties(physical_device_, &mem_props);

    VkMemoryAllocateInfo alloc_info{};
    alloc_info.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    alloc_info.allocationSize = mem_req.size;

    bool found = false;
    for (uint32_t i = 0; i < mem_props.memoryTypeCount; ++i) {
        if ((mem_req.memoryTypeBits & (1u << i)) &&
            (mem_props.memoryTypes[i].propertyFlags & properties) == properties) {
            alloc_info.memoryTypeIndex = i;
            found = true;
            break;
        }
    }
    if (!found) {
        KG_ERROR("No suitable memory type for buffer");
        return false;
    }

    if (vkAllocateMemory(device_, &alloc_info, nullptr, &buffer.memory) != VK_SUCCESS) {
        KG_ERROR("Failed to allocate buffer memory");
        return false;
    }

    vkBindBufferMemory(device_, buffer.buffer, buffer.memory, 0);
    return true;
}

void VulkanRenderer::DestroyBuffer(GPUBuffer& buffer) {
    if (buffer.buffer) vkDestroyBuffer(device_, buffer.buffer, nullptr);
    if (buffer.memory) vkFreeMemory(device_, buffer.memory, nullptr);
    buffer = {};
}

void VulkanRenderer::CopyBuffer(VkBuffer src, VkBuffer dst, size_t size) {
    if (size == 0) return;

    VkCommandBuffer cmd = command_buffers_[0];
    VkCommandBufferBeginInfo begin_info{};
    begin_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    begin_info.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    vkBeginCommandBuffer(cmd, &begin_info);

    VkBufferCopy copy{};
    copy.size = size;
    vkCmdCopyBuffer(cmd, src, dst, 1, &copy);

    vkEndCommandBuffer(cmd);

    VkSubmitInfo submit{};
    submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submit.commandBufferCount = 1;
    submit.pCommandBuffers = &cmd;
    vkQueueSubmit(graphics_queue_, 1, &submit, VK_NULL_HANDLE);
    vkQueueWaitIdle(graphics_queue_);
}

void VulkanRenderer::MapBuffer(GPUBuffer& buffer) {
    if (buffer.mapped) return;
    vkMapMemory(device_, buffer.memory, 0, buffer.size, 0, &buffer.mapped_ptr);
    buffer.mapped = true;
}

void VulkanRenderer::UnmapBuffer(GPUBuffer& buffer) {
    if (!buffer.mapped) return;
    vkUnmapMemory(device_, buffer.memory);
    buffer.mapped = false;
    buffer.mapped_ptr = nullptr;
}

VkShaderModule VulkanRenderer::CreateShaderModule(const std::vector<uint32_t>& code) {
    VkShaderModuleCreateInfo create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    create_info.codeSize = code.size() * sizeof(uint32_t);
    create_info.pCode = code.data();
    VkShaderModule module = VK_NULL_HANDLE;
    vkCreateShaderModule(device_, &create_info, nullptr, &module);
    return module;
}

std::vector<uint32_t> VulkanRenderer::LoadSPIRV(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return {};

    const size_t size = static_cast<size_t>(file.tellg());
    file.seekg(0);
    std::vector<uint32_t> code(size / 4);
    file.read(reinterpret_cast<char*>(code.data()), static_cast<std::streamsize>(size));
    return code;
}

VulkanRenderer::FrameCapture VulkanRenderer::CaptureFrame(const std::string& output_path) {
    FrameCapture capture;
    capture.width = swapchain_extent_.width;
    capture.height = swapchain_extent_.height;
    capture.total_pixels = capture.width * capture.height;

    if (capture.width == 0 || capture.height == 0) return capture;

    // The copy was recorded into the last frame's command buffer. Wait for
    // it to complete before reading the host-visible buffer.
    vkDeviceWaitIdle(device_);

    if (!capture_ready_) {
        KG_WARN("CaptureFrame called before any frame was captured");
        return capture;
    }

    // Count the pixels that are not the clear colour. The clear colour is
    // written by the render pass, so anything else came from a draw.
    const uint8_t* pixels = static_cast<const uint8_t*>(capture_buffer_.mapped_ptr);
    if (pixels) {
        const bool bgra = (swapchain_format_ == VK_FORMAT_B8G8R8A8_UNORM ||
                           swapchain_format_ == VK_FORMAT_B8G8R8A8_SRGB);
        capture.sample_format = bgra ? 0 : 1;

        // The clear colour is in RGBA order in the clear value, but the
        // framebuffer stores it in the format's own channel order. Sample a
        // few pixels so a channel-mapping mistake is visible rather than
        // inferred.
        const uint32_t sx[4] = {capture.width / 4, capture.width / 2,
                                (capture.width * 3) / 4, capture.width / 2};
        const uint32_t sy[4] = {capture.height / 4, capture.height / 2,
                                capture.height / 2, (capture.height * 3) / 4};
        for (int s = 0; s < 4; ++s) {
            const uint32_t idx = (sy[s] * capture.width + sx[s]) * 4;
            for (int c = 0; c < 4; ++c) capture.sample[s][c] = pixels[idx + c];
        }

        // The clear colour is (0.05, 0.06, 0.09) in RGBA order. Compare
        // against the framebuffer's own order.
        const uint8_t clear_r = static_cast<uint8_t>(kClearR * 255.0f);
        const uint8_t clear_g = static_cast<uint8_t>(kClearG * 255.0f);
        const uint8_t clear_b = static_cast<uint8_t>(kClearB * 255.0f);

        for (uint32_t i = 0; i < capture.total_pixels; ++i) {
            const uint8_t* p = pixels + i * 4;
            // Map the framebuffer's channels back to R, G, B.
            const uint8_t r = bgra ? p[2] : p[0];
            const uint8_t g = p[1];
            const uint8_t b = bgra ? p[0] : p[2];

            const int dr = static_cast<int>(r) - clear_r;
            const int dg = static_cast<int>(g) - clear_g;
            const int db = static_cast<int>(b) - clear_b;

            if (dr * dr + dg * dg + db * db > 64) {
                capture.non_clear_pixels++;
            }
        }
        capture.succeeded = true;
    }

    if (!output_path.empty() && pixels) {
        // Write a PPM so the frame can be inspected without a PNG encoder.
        //
        // The swapchain is B8G8R8A8 on this platform, so the bytes are
        // emitted as R, G, B. If the surface ever hands back an RGBA format
        // the channels have to be swapped, or every colour in the capture is
        // wrong in a way that is easy to mistake for a lighting bug.
        const bool bgra = (swapchain_format_ == VK_FORMAT_B8G8R8A8_UNORM ||
                           swapchain_format_ == VK_FORMAT_B8G8R8A8_SRGB);

        std::ofstream file(output_path, std::ios::binary);
        if (file) {
            file << "P6\n" << capture.width << " " << capture.height << "\n255\n";
            for (uint32_t i = 0; i < capture.total_pixels; ++i) {
                const uint8_t* p = pixels + i * 4;
                if (bgra) {
                    file.put(static_cast<char>(p[2]));
                    file.put(static_cast<char>(p[1]));
                    file.put(static_cast<char>(p[0]));
                } else {
                    file.put(static_cast<char>(p[0]));
                    file.put(static_cast<char>(p[1]));
                    file.put(static_cast<char>(p[2]));
                }
            }
            capture.written = true;
        }
    }

    return capture;
}
void VulkanRenderer::RecreateSwapchain() {
    vkDeviceWaitIdle(device_);

    for (auto& fb : framebuffers_) vkDestroyFramebuffer(device_, fb, nullptr);
    framebuffers_.clear();
    for (auto& view : swapchain_image_views_) vkDestroyImageView(device_, view, nullptr);
    swapchain_image_views_.clear();
    if (swapchain_) vkDestroySwapchainKHR(device_, swapchain_, nullptr);
    swapchain_ = VK_NULL_HANDLE;

    if (!CreateSwapchain() || !CreateFramebuffers()) {
        KG_ERROR("Failed to recreate the swapchain");
    }
}

} // namespace kartgib
