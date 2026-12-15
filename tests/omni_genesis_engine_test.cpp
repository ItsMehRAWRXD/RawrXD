// Behavioral regression for omni/OmniGenesisEngine (the data model the
// OmniGenesis panel drives): CRUD, clamping, state flags, metrics, JSON
// round-trip and concurrent creation.
#include "OmniGenesisEngine.hpp"

#include <cmath>
#include <cstdio>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace OmniGenesis;

static int g_failures = 0;
#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            ++g_failures;                                                  \
            std::printf("FAIL %s:%d: %s :: ", __FILE__, __LINE__, #cond);  \
            std::printf(__VA_ARGS__);                                      \
            std::printf("\n");                                             \
        }                                                                  \
    } while (0)

static bool near(float a, float b) { return std::fabs(a - b) < 1e-5f; }

int main() {
    OmniGenesisEngine::Init();
    CHECK(OmniGenesisEngine::IsInitialized(), "init");

    // Structures: create, mutate with clamping, metrics, destroy.
    const std::string a = OmniGenesisEngine::CreateOmniGenesisStructure("alpha");
    const std::string b = OmniGenesisEngine::CreateOmniGenesisStructure("beta");
    CHECK(a != b && !a.empty(), "ids %s %s", a.c_str(), b.c_str());
    for (int i = 0; i < 15; ++i) CHECK(OmniGenesisEngine::ExpandOmniscience(a, 0.1f), "expand %d", i);
    CHECK(OmniGenesisEngine::CatalyzeGenesis(a, 0.25f) && OmniGenesisEngine::ManifestCreation(a, 0.5f) &&
              OmniGenesisEngine::EstablishOrigin(b, 0.3f) && OmniGenesisEngine::TapSource(b, 2.0f),
          "mutators");
    auto sa = OmniGenesisEngine::GetOmniGenesisStructure(a);
    CHECK(sa && sa->name == "alpha", "lookup");
    CHECK(sa && near(sa->omniscience, 1.0f), "omniscience clamps at 1.0: %f", static_cast<double>(sa ? sa->omniscience : -1.f));
    CHECK(sa && near(sa->genesis, 0.25f) && near(sa->creation, 0.5f), "genesis/creation");
    CHECK(!OmniGenesisEngine::ExpandOmniscience("omni_missing", 0.1f), "unknown id must fail");
    CHECK(OmniGenesisEngine::GetAllOmniGenesisStructures().size() == 2, "count");

    // JSON round-trip used by the panel's cache.
    const OmniGenesisStructure rt = OmniGenesisStructure::FromJson(sa->ToJson());
    CHECK(rt.omniId == a && rt.name == "alpha" && near(rt.creation, 0.5f) && rt.isActive, "json round-trip");

    // Genesis / origin flags.
    const std::string g = OmniGenesisEngine::CreateGenesisOmni("spark");
    CHECK(OmniGenesisEngine::NurtureBirth(g, 0.4f) && OmniGenesisEngine::FosterEmergence(g, 0.2f), "genesis ops");
    CHECK(OmniGenesisEngine::DeclareBorn(g), "declare born");
    auto gp = OmniGenesisEngine::GetGenesisOmni(g);
    CHECK(gp && gp->isBorn && near(gp->genesis, 1.0f) && near(gp->birth, 0.4f), "born state");
    const std::string o = OmniGenesisEngine::CreateOriginOmni("root");
    CHECK(OmniGenesisEngine::MarkBeginning(o, 0.1f) && OmniGenesisEngine::CommenceInception(o, 0.1f) &&
              OmniGenesisEngine::DeclareOriginated(o),
          "origin ops");
    const std::string c = OmniGenesisEngine::CreateCreationOmni("form");
    CHECK(OmniGenesisEngine::EnableManifestation(c, 0.3f) && OmniGenesisEngine::GuideFormation(c, 0.6f), "creation ops");
    const std::string s = OmniGenesisEngine::CreateSourceOmni("well");
    CHECK(OmniGenesisEngine::ChannelFountain(s, 0.7f) && OmniGenesisEngine::AccessWellspring(s, 0.9f), "source ops");

    const nlohmann::json m = OmniGenesisEngine::GetOmniGenesisMetrics();
    std::printf("metrics: %s\n", m.dump().c_str());
    CHECK(m.value("omniStructureCount", -1) == 2 && m.value("genesisOmniCount", -1) == 1 &&
              m.value("creationOmniCount", -1) == 1 && m.value("originOmniCount", -1) == 1 &&
              m.value("sourceOmniCount", -1) == 1,
          "counts");
    CHECK(m.value("bornCount", -1) == 1 && m.value("originatedCount", -1) == 1, "flag counts");
    CHECK(near(m.value("totalOmniscience", 0.0f), 1.0f) && near(m.value("totalSource", 0.0f), 1.0f) &&
              near(m.value("totalOrigin", 0.0f), 0.3f),
          "totals");
    const nlohmann::json report = OmniGenesisEngine::GenerateOmniGenesisReport();
    CHECK(report.contains("structures") && report["structures"].size() == 2, "report structures");

    CHECK(OmniGenesisEngine::DestroyOmniGenesisStructure(a) && !OmniGenesisEngine::DestroyOmniGenesisStructure(a),
          "destroy once");
    CHECK(!OmniGenesisEngine::GetOmniGenesisStructure(a), "destroyed lookup");
    CHECK(OmniGenesisEngine::DestroyGenesisOmni(g) && OmniGenesisEngine::DestroyCreationOmni(c) &&
              OmniGenesisEngine::DestroyOriginOmni(o) && OmniGenesisEngine::DestroySourceOmni(s),
          "destroy others");

    // Concurrent creation yields unique ids.
    std::vector<std::thread> threads;
    std::vector<std::vector<std::string>> ids(4);
    for (int t = 0; t < 4; ++t)
        threads.emplace_back([t, &ids] {
            for (int i = 0; i < 200; ++i) ids[t].push_back(OmniGenesisEngine::CreateOmniGenesisStructure("c"));
        });
    for (auto& th : threads) th.join();
    std::set<std::string> unique;
    for (auto& v : ids) unique.insert(v.begin(), v.end());
    CHECK(unique.size() == 800, "unique ids %zu", unique.size());
    CHECK(OmniGenesisEngine::GetAllOmniGenesisStructures().size() == 801, "count after concurrent create");

    OmniGenesisEngine::Shutdown();
    CHECK(!OmniGenesisEngine::IsInitialized() && OmniGenesisEngine::GetAllOmniGenesisStructures().empty(),
          "shutdown clears");

    std::printf("omni_genesis_engine_test: %s (%d failures)\n", g_failures ? "FAIL" : "PASS", g_failures);
    return g_failures ? 1 : 0;
}
