// Live generate: StreamEngine + NVMe hop + elastic + plasma arm/layer/token
#include "Deep2LivePath.hpp"
#include "Deep2LivePath_Internal.hpp"
#include "StreamEngine.hpp"
#include "NVMeStream.h"
#include "PlasmaGovernor.hpp"
#include "deep2/vwa/RomPhysicalBackend.hpp"
#include "deep2/vwa/PackagePhysicalBackend.hpp"
#include "deep2/ElasticResidencyManager.hpp"

namespace Deep2 {
bool LivePath_SampleThermal(rawrxd::PlasmaGovernor* plasma);
void LivePath_MechEndImpl();

namespace {
StreamEngine g_stream;
NVMeStream* g_nvme = nullptr;
rawrxd::PlasmaGovernor* g_plasma = nullptr;
ElasticResidencyManager* g_elastic = nullptr;
uint32_t g_layers = 0;
uint32_t g_heads = 0;
bool g_streamReady = false;
bool g_nvmeEverActive = false;
}

// RS04-B: single canonical physical-backend binding (shared by
// enableElasticResidency and LivePath_BindOwners). Prefers an explicit .reapsc
// model path over the legacy environment override, opens exactly one
// package/ROM reader, binds it, and transfers ownership to `owner`
// (shared_ptr<IPhysicalBackend> so the virtual destructor runs correctly).
bool BindCanonicalPhysicalBackend(ElasticResidencyManager& residency,
                                  const std::string& modelPath,
                                  std::shared_ptr<vwa::IPhysicalBackend>& owner,
                                  std::string& description,
                                  std::string& error) {
    error.clear();
    description.clear();
    const char* envPackage = std::getenv("RAWRXD_REAPSELF_PACKAGE");
    const char* envManifest = std::getenv("RAWRXD_REAP_ROM_MANIFEST");
    std::fprintf(stderr,
                 "[REAP_BACKEND_BIND] model=%s direct=%d env_package=%s env_manifest=%s\n",
                 modelPath.c_str(),
                 (modelPath.size() >= 7 &&
                  modelPath.compare(modelPath.size() - 7, 7, ".reapsc") == 0) ? 1 : 0,
                 (envPackage && *envPackage) ? envPackage : "<unset>",
                 (envManifest && *envManifest) ? envManifest : "<unset>");
    std::fflush(stderr);
    // 1. A directly opened REAPSELF package is authoritative for this model
    // invocation.  Do this before the environment compatibility path: the
    // runtime used to export RAWRXD_REAPSELF_PACKAGE while opening a .reapsc,
    // which caused this function to select RomPhysicalBackend and bypass the
    // direct PackagePhysicalBackend owner (and its package telemetry).
    if (modelPath.size() >= 7 &&
        modelPath.compare(modelPath.size() - 7, 7, ".reapsc") == 0) {
        auto pkg = std::make_unique<vwa::PackagePhysicalBackend>();
        std::string pkgError;
        if (!pkg->Open(modelPath, pkgError)) {
            error = "REAPSELF package rejected: " + pkgError;
            return false;
        }
        vwa::IPhysicalBackend* raw = pkg.get();
        owner = std::shared_ptr<vwa::IPhysicalBackend>(pkg.release());
        residency.SetPhysicalBackend(raw);
        description = "package-direct";
        return true;
    }

    // 2. Legacy environment compatibility override (ROM manifest or package).
    std::string romError;
    auto* rom = vwa::RomPhysicalBackend::OpenFromEnv(romError);
    if (rom) {
        vwa::IPhysicalBackend* raw = rom;
        owner = std::shared_ptr<vwa::IPhysicalBackend>(rom);
        residency.SetPhysicalBackend(raw);
        description = "rom-env";
        return true;
    }
    if (const char* manifest = std::getenv("RAWRXD_REAP_ROM_MANIFEST");
        manifest && *manifest && *manifest != '0') {
        error = "REAP ROM manifest rejected: " + romError;
        return false;
    }
    return false;  // ordinary GGUF execution; no package/ROM backing
}

StreamEngine& LivePath_MechStream() { return g_stream; }
bool& LivePath_MechStreamReady() { return g_streamReady; }
NVMeStream*& LivePath_MechNvme() { return g_nvme; }
rawrxd::PlasmaGovernor*& LivePath_MechPlasma() { return g_plasma; }
bool& LivePath_MechNvmeEver() { return g_nvmeEverActive; }
ElasticResidencyManager* LivePath_MechElastic() { return g_elastic; }

void LivePath_BindOwners(ElasticResidencyManager* elastic, NVMeStream* nvme,
                         rawrxd::PlasmaGovernor* plasma, uint32_t numLayers,
                         uint32_t numHeads) {
    g_elastic = elastic;
    g_nvme = nvme;
    g_plasma = plasma;
    g_layers = numLayers;
    g_heads = numHeads ? numHeads : 8;
    if (nvme && nvme->isReverseBunnyHop()) g_nvmeEverActive = true;
    // Physical backend is already bound by the engine's enableElasticResidency
    // during loadModel for .reapsc packages. LivePath does not create a
    // second owner to avoid cross-model interference.
}

void LivePath_MechArm(ElasticResidencyManager* elastic) {
    if (!LivePath_MechOn(LP_MECH_ELASTIC) && !LivePath_MechOn(LP_MECH_STREAM) &&
        !LivePath_MechOn(LP_MECH_REVERSAL))
        return;
    auto& c = LivePath_Ctr();
    if (LivePath_MechOn(LP_MECH_ELASTIC) && elastic) c.elasticArmed = 1;
    /* Plasma samples whenever live mech arm runs — not STREAM-only
     * (STACK plasma=1 was live but LIVE_PATH_PLASMA_SAMPLES stayed 0). */
    if (LivePath_SampleThermal(g_plasma)) { c.plasmaSamples++; c.plasmaAbsence = 0; }
    else c.plasmaAbsence = 1;
    if (!LivePath_MechOn(LP_MECH_STREAM)) return;
    if (!g_streamReady && g_layers > 0) {
        StreamConfig cfg;
        cfg.numLayers = g_layers;
        cfg.totalHeads = g_heads;
        cfg.activeHeads = g_heads > 4 ? 4 : g_heads;
        cfg.undeadHop = true;
        cfg.hotpatchRelive = true;
        if (g_stream.Initialize(cfg) && g_stream.unreverseHot()) {
            g_streamReady = true;
            c.streamArmed = 1;
        }
    } else if (g_streamReady) {
        (void)g_stream.unreverseHot();
        c.streamArmed = 1;
    }
    if (!g_nvme) c.nvmeAbsence = 1;
    else if (g_nvme->hopReverseChunk()) {
        c.nvmeHops++; g_nvmeEverActive = true; c.nvmeAbsence = 0;
    } else {
        c.nvmeAbsence = g_nvmeEverActive ? 2u : 1u;
    }
}

void LivePath_MechLayer(uint32_t layer) {
    if (!LivePath_MechOn(LP_MECH_STREAM)) return;
    auto& c = LivePath_Ctr();
    if (g_streamReady && g_stream.ReviveLayer((int)layer)) {
        c.streamAlive++;
        if (g_stream.GetState() == StreamState::Alive) c.streamArmed = 1;
    }
}

void LivePath_MechToken() {
    if (!LivePath_MechOn(LP_MECH_STREAM)) return;
    auto& c = LivePath_Ctr();
    if (g_nvme && g_nvme->hopReverseChunk()) { c.nvmeHops++; c.nvmeAbsence = 0; }
    else if (g_nvme) c.nvmeAbsence = g_nvmeEverActive ? 2u : 1u;
    else c.nvmeAbsence = 1;
    if (LivePath_SampleThermal(g_plasma)) { c.plasmaSamples++; c.plasmaAbsence = 0; }
    else c.plasmaAbsence = 1;
}

void LivePath_MechEnd() { LivePath_MechEndImpl(); }

} // namespace Deep2
