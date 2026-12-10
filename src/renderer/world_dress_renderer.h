#pragma once

// World dressing renderer.
//
// Owns the prop meshes and materials, and submits the dressing manifest as
// instanced draws. It is a pure consumer of the manifest: it never
// generates or modifies it, and it never touches simulation state.
//
// This is deliberately separate from the gameplay effect renderer. The
// dressing is STATIC -- it describes the world. A Hackup that hacks a door
// or draws a wallhack silhouette is DYNAMIC, and belongs to the effect
// layer, not here.

#include "renderer/renderer.h"
#include "renderer/types.h"
#include "renderer/world_dress.h"

#include <cstdint>
#include <vector>

namespace kartgib {

class WorldDressRenderer {
public:
    WorldDressRenderer() = default;
    ~WorldDressRenderer() = default;

    // Create the prop meshes and materials. Must be called before Render.
    bool Initialise(Renderer* renderer);

    // Install a compiled manifest.
    void SetManifest(const DressManifest& manifest) { manifest_ = manifest; }
    const DressManifest& GetManifest() const { return manifest_; }

    // Submit the dressing. Every prop is an instance of the unit box, so
    // the whole dressing is a single indexed draw.
    void Render();

    uint32_t GetMeshCount() const { return static_cast<uint32_t>(meshes_.size()); }
    uint32_t GetMaterialCount() const { return static_cast<uint32_t>(materials_.size()); }

    // The material ids the compiler's props refer to.
    enum MaterialSlot : uint32_t {
        kMaterialDressing = 0,
        kMaterialKerb = 1,
        kMaterialLine = 2,
        kMaterialCount = 3
    };

private:
    Renderer* renderer_ = nullptr;
    DressManifest manifest_;

    // The unit box, plus the per-type meshes that are not boxes.
    std::vector<uint32_t> meshes_;
    std::vector<uint32_t> materials_;
    uint32_t unit_box_mesh_ = UINT32_MAX;
};

} // namespace kartgib
