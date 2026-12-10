#pragma once

// Abstract renderer interface.
//
// Gameplay code depends on this, never on a graphics API. The Vulkan backend
// implements it; a D3D12 backend (Sunshine) can implement it without gameplay
// changes.

#include "renderer/types.h"

#include <cstdint>

namespace kartgib {

class Renderer {
public:
    Renderer() = default;
    virtual ~Renderer() = default;

    Renderer(const Renderer&) = delete;
    Renderer& operator=(const Renderer&) = delete;

    // ---------------------------------------------------------------------
    // Frame lifecycle
    // ---------------------------------------------------------------------
    virtual void BeginFrame() = 0;
    virtual void EndFrame() = 0;
    virtual void WaitIdle() = 0;

    // Releases all backend resources. Safe to call more than once.
    virtual void Shutdown() = 0;

    // ---------------------------------------------------------------------
    // Resources
    // ---------------------------------------------------------------------
    virtual uint32_t CreateMesh(const MeshData& mesh) = 0;
    virtual uint32_t CreateMaterial(const Material& material) = 0;
    virtual void UpdateMesh(uint32_t mesh_id, const MeshData& mesh) = 0;
    virtual void DestroyMesh(uint32_t mesh_id) = 0;
    virtual void DestroyMaterial(uint32_t material_id) = 0;

    // ---------------------------------------------------------------------
    // Scene submission
    // ---------------------------------------------------------------------
    virtual void SubmitMesh(const MeshInstance& instance) = 0;
    virtual void SubmitInstancedMesh(uint32_t mesh_id, uint32_t material_id,
                                      const std::vector<Mat4>& transforms,
                                      const std::vector<Vec4>& colors) = 0;

    // ---------------------------------------------------------------------
    // Camera and lighting
    // ---------------------------------------------------------------------
    virtual void SetCamera(const Mat4& view, const Mat4& proj, const Vec3& position) = 0;

    // The camera basis, so a sky shader can reconstruct the view ray from
    // exactly the basis the camera used.
    virtual void SetCameraBasis(const Vec3& forward, const Vec3& right, const Vec3& up,
                                float tan_half_fov, float aspect) = 0;
    virtual void SetDirectionalLight(const Vec3& direction, const Vec3& color,
                                     float intensity) = 0;
    virtual void SetAmbientLight(const Vec3& color, float intensity) = 0;
    virtual void AddPointLight(const Vec3& position, const Vec3& color,
                               float intensity, float range) = 0;

    // ---------------------------------------------------------------------
    // Debug drawing
    // ---------------------------------------------------------------------
    virtual void DrawLine(const Vec3& a, const Vec3& b, const Vec4& color) = 0;
    virtual void DrawBox(const AABB& box, const Vec4& color) = 0;
    virtual void DrawSphere(const Vec3& center, float radius, const Vec4& color) = 0;

    // ---------------------------------------------------------------------
    // Viewport
    // ---------------------------------------------------------------------
    virtual uint32_t GetWidth() const = 0;
    virtual uint32_t GetHeight() const = 0;
    virtual float GetAspectRatio() const = 0;

    virtual const FrameStats& GetFrameStats() const = 0;
};

} // namespace kartgib
