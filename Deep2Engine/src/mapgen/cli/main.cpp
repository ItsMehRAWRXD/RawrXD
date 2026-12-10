// The map packer's command line.
//
//   kartgib gen    --seed 1337 --biome gothic
//   kartgib evolve --seed 1337 --candidates 32 --keep 4 --generations 3
//   kartgib info   --seed 1337
//
// A map is not stored. The recipe is stored, and the map is expanded from
// it. So `gen` writes a manifest, and `info` expands that manifest again
// and says what it made.

#include "mapgen/Certification.hpp"
#include "mapgen/MapGenerator.hpp"
#include "mapgen/MapRecipe.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using kartgib::Biome;
using kartgib::GeneratedMap;
using kartgib::MapRecipe;
using kartgib::MutationKind;
using kartgib::TrackRecipe;

void PrintUsage() {
    std::cout <<
        "usage: kartgib <command> [options]\n"
        "\n"
        "commands:\n"
        "  gen      pack a map from a seed and write its manifest\n"
        "  evolve   pack many maps and keep the best\n"
        "  info     pack a map and describe it\n"
        "  certify  pack many seeds and check every one of them\n"
        "  gate     run a named certification and write its receipt\n"
        "  spread   measure how far each objective moves over a run of seeds\n"
        "\n"
        "gen options:\n"
        "  --seed N          the seed of the map (required)\n"
        "  --biome NAME      gothic, tropical, volcanic, frozen, desert, swamp\n"
        "  --track NAME      sprint_circuit, combat_circuit, technical_gauntlet,\n"
        "                    aerial_run, cavern_loop\n"
        "  --world NAME      islands, highlands, caverns, badlands\n"
        "  --segments N      how many pieces the main line has\n"
        "  --difficulty N    how hard the map is to drive, 0 to 1\n"
        "  --combat N        how much of the map is built for fighting, 0 to 1\n"
        "  --verticality N   how much the map climbs, 0 to 1\n"
        "  --shortcuts N     how many alternate routes the map has, 0 to 1\n"
        "  --profile NAME    the policy: combat_race, technical, high_speed,\n"
        "                    instagib, hundred_player, tactical\n"
        "  --out FILE        where the manifest is written\n"
        "  --json            the result as one line of JSON\n"
        "\n"
        "evolve options:\n"
        "  --seed N          the seed of the search (required)\n"
        "  --candidates N    how many maps to pack\n"
        "  --keep N          how many to keep\n"
        "  --generations N   how many rounds of mutation\n"
        "  --mutate NAME     the mutation to apply: shortcut, arena, elevation,\n"
        "                    sightline, biome\n"
        "  --profile NAME    the policy the search is run under\n"
        "  --select NAME     weighted, pareto or map_elites\n"
        "  --out FILE        where the manifest of the best map is written\n"
        "\n"
        "gate options:\n"
        "  --gate NAME      the gate to run: KARTGIB_MAP_ELITES_001\n"
        "  --seed N          the seed the run starts from\n"
        "  --candidates N    how many maps to pack\n"
        "  --generations N   how many rounds of mutation\n"
        "  --profile NAME    the policy the run is under\n"
        "  --out FILE        where the receipt is written\n"
        "\n"
        "spread options:\n"
        "  --certify-seeds N how many seeds to measure (default 1000)\n"
        "  --profile NAME    the policy the maps are scored under\n"
        "\n"
        "certify options:\n"
        "  --certify-seeds N how many seeds to pack and check (default 1000)\n"
        "  --profile NAME    the policy the maps are scored under\n";
}

bool ReadNumber(const char* option, const char* value, double& out) {
    char* end = nullptr;
    const double number = std::strtod(value, &end);
    if (end == value || (end && *end != '\0')) {
        std::cerr << "kartgib: " << option << " needs a number: " << value << "\n";
        return false;
    }
    out = number;
    return true;
}

// The recipe the command line asked for.
struct Options {
    MapRecipe recipe;
    uint64_t seed = 0;
    bool haveSeed = false;
    bool haveDifficulty = false;
    bool haveCombat = false;
    bool haveVerticality = false;
    bool haveShortcuts = false;
    uint32_t candidates = 16;
    uint32_t keep = 4;
    uint32_t generations = 2;
    uint32_t certifySeeds = 1000;
    std::string out;
    bool json = false;
    MutationKind mutation = MutationKind::Shortcut;
    bool haveMutation = false;
    kartgib::FitnessProfile profile = kartgib::FitnessProfile::CombatRace;
    std::string gate;
    std::string sources = "src/mapgen";
    bool repulsion = false;
    kartgib::SelectionKind selection = kartgib::SelectionKind::Weighted;
};

bool ParseOptions(int argc, char** argv, int from, Options& options, std::string& whyNot,
                    bool requireSeed = true) {
    for (int i = from; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                whyNot = std::string(name) + " needs a value";
                return nullptr;
            }
            return argv[++i];
        };

        if (arg == "--seed") {
            const char* value = next("--seed");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--seed", value, number)) {
                whyNot = "the seed is not a number";
                return false;
            }
            options.seed = static_cast<uint64_t>(number);
            options.haveSeed = true;
        } else if (arg == "--biome") {
            const char* value = next("--biome");
            if (!value) return false;
            if (!kartgib::ParseBiome(value, options.recipe.biome)) {
                whyNot = std::string("unknown biome: ") + value;
                return false;
            }
        } else if (arg == "--track") {
            const char* value = next("--track");
            if (!value) return false;
            if (!kartgib::ParseTrackRecipe(value, options.recipe.trackRecipe)) {
                whyNot = std::string("unknown track recipe: ") + value;
                return false;
            }
        } else if (arg == "--world") {
            const char* value = next("--world");
            if (!value) return false;
            if (!kartgib::ParseWorldRecipe(value, options.recipe.worldRecipe)) {
                whyNot = std::string("unknown world recipe: ") + value;
                return false;
            }
        } else if (arg == "--segments") {
            const char* value = next("--segments");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--segments", value, number)) return false;
            options.recipe.targetSegments = static_cast<uint16_t>(number);
        } else if (arg == "--difficulty") {
            const char* value = next("--difficulty");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--difficulty", value, number)) return false;
            options.recipe.combatRate = static_cast<float>(number);
            options.haveDifficulty = true;
        } else if (arg == "--combat") {
            const char* value = next("--combat");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--combat", value, number)) return false;
            options.recipe.combatRate = static_cast<float>(number);
            options.haveCombat = true;
        } else if (arg == "--verticality") {
            const char* value = next("--verticality");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--verticality", value, number)) return false;
            options.recipe.verticality = static_cast<float>(number);
            options.haveVerticality = true;
        } else if (arg == "--shortcuts") {
            const char* value = next("--shortcuts");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--shortcuts", value, number)) return false;
            options.recipe.shortcutRate = static_cast<float>(number);
            options.haveShortcuts = true;
        } else if (arg == "--candidates") {
            const char* value = next("--candidates");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--candidates", value, number)) return false;
            options.candidates = static_cast<uint32_t>(number);
        } else if (arg == "--keep") {
            const char* value = next("--keep");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--keep", value, number)) return false;
            options.keep = static_cast<uint32_t>(number);
        } else if (arg == "--generations") {
            const char* value = next("--generations");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--generations", value, number)) return false;
            options.generations = static_cast<uint32_t>(number);
        } else if (arg == "--mutate") {
            const char* value = next("--mutate");
            if (!value) return false;
            if (!kartgib::ParseMutationKind(value, options.mutation)) {
                whyNot = std::string("unknown mutation: ") + value;
                return false;
            }
            options.haveMutation = true;
        } else if (arg == "--profile") {
            const char* value = next("--profile");
            if (!value) return false;
            if (!kartgib::ParseFitnessProfile(value, options.profile)) {
                whyNot = std::string("unknown profile: ") + value;
                return false;
            }
        } else if (arg == "--select") {
            const char* value = next("--select");
            if (!value) return false;
            if (!kartgib::ParseSelectionKind(value, options.selection)) {
                whyNot = std::string("unknown selection: ") + value;
                return false;
            }
        } else if (arg == "--repulsion") {
            options.repulsion = true;
        } else if (arg == "--sources") {
            const char* value = next("--sources");
            if (!value) return false;
            options.sources = value;
        } else if (arg == "--gate") {
            const char* value = next("--gate");
            if (!value) return false;
            options.gate = value;
        } else if (arg == "--certify-seeds") {
            const char* value = next("--certify-seeds");
            if (!value) return false;
            double number = 0.0;
            if (!ReadNumber("--certify-seeds", value, number)) return false;
            options.certifySeeds = static_cast<uint32_t>(number);
        } else if (arg == "--out") {
            const char* value = next("--out");
            if (!value) return false;
            options.out = value;
        } else if (arg == "--json") {
            options.json = true;
        } else {
            whyNot = "unknown option: " + arg;
            return false;
        }
    }
    if (!options.haveSeed && requireSeed) {
        whyNot = "a seed is required";
        return false;
    }
    options.recipe.seed = options.seed;
    options.recipe.Sanitize();
    return true;
}

void WriteManifest(const std::string& path, const kartgib::MapManifest& manifest) {
    if (path.empty()) {
        std::cout << manifest.Serialize();
        return;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "kartgib: the manifest could not be written to " << path << "\n";
        return;
    }
    out << manifest.Serialize();
}

void PrintJson(const GeneratedMap& map) {
    const kartgib::MapManifest& manifest = map.manifest;
    std::cout << "{\"seed\": " << manifest.recipe.seed << ", \"biome\": \""
              << kartgib::BiomeName(manifest.recipe.biome) << "\", \"track_recipe\": \""
              << kartgib::TrackRecipeName(manifest.recipe.trackRecipe) << "\", \"segments\": "
              << map.graph.ringEdges.size() << ", \"edges\": " << map.graph.edges.size()
              << ", \"checkpoints\": " << map.graph.checkpoints.size() << ", \"length_m\": "
              << static_cast<int>(map.graph.RingLength()) << ", \"score\": " << map.metrics.score
              << ", \"difficulty\": " << manifest.difficulty << ", \"combat\": " << manifest.combat
              << ", \"verticality\": " << manifest.verticality << ", \"track_hash\": \""
              << std::hex << manifest.trackHash << std::dec << "\", \"world_hash\": \""
              << std::hex << manifest.worldHash << std::dec << "\"}\n";
}

int CommandSpread(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot, false)) {
        std::cerr << "kartgib spread: " << whyNot << "\n";
        return 2;
    }
    const kartgib::ObjectiveSpread spread =
        kartgib::MeasureSpread(options.certifySeeds, options.profile);
    std::cout << "the objectives over " << spread.maps << " seeds\n";
    std::cout << "objective            minimum   mean   maximum    spread\n";
    for (size_t i = 0; i < kartgib::FitnessVector::kObjectiveCount; ++i) {
        const float low = spread.minimum[i];
        const float high = spread.maximum[i];
        std::printf("  %-18s %7.4f %7.4f %8.4f %8.4f\n", kartgib::FitnessVector::kObjectiveNames[i],
                    static_cast<double>(low), static_cast<double>(spread.mean[i]),
                    static_cast<double>(high), static_cast<double>(high - low));
    }
    return 0;
}

int CommandGate(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot)) {
        std::cerr << "kartgib gate: " << whyNot << "\n";
        return 2;
    }

    kartgib::GateKind gate = kartgib::GateKind::MapElites;
    if (!options.gate.empty() && !kartgib::ParseGateName(options.gate, gate)) {
        std::cerr << "kartgib gate: unknown gate: " << options.gate << "\n";
        return 2;
    }

    const kartgib::GateReceipt receipt =
        kartgib::RunGate(gate, options.seed, options.candidates, options.generations, options.profile,
                           options.sources);

    const std::string text = receipt.Serialize();
    if (!options.out.empty()) {
        std::ofstream out(options.out, std::ios::binary | std::ios::trunc);
        if (!out) {
            std::cerr << "kartgib gate: the receipt could not be written to " << options.out << "\n";
            return 1;
        }
        out << text;
    }
    std::cout << text;
    return receipt.passed ? 0 : 1;
}

int CommandCertify(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot, false)) {
        std::cerr << "kartgib certify: " << whyNot << "\n";
        return 2;
    }
    std::cout << "the soak is running: " << options.certifySeeds << " seeds\n" << std::flush;
    const kartgib::CertificationCounters counters =
        kartgib::RunCertification(options.certifySeeds, options.profile);
    std::cout << counters.Report("KARTGIB_MAPGEN_" + std::to_string(options.certifySeeds));
    return counters.Passed() ? 0 : 1;
}

int CommandGen(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot)) {
        std::cerr << "kartgib gen: " << whyNot << "\n";
        return 2;
    }
    const GeneratedMap map = kartgib::PackMap(options.recipe, options.profile);
    if (!map.valid) {
        std::cerr << "kartgib gen: the map could not be packed: " << map.whyNot << "\n";
        return 1;
    }
    if (options.json) {
        PrintJson(map);
        return 0;
    }
    WriteManifest(options.out, map.manifest);
    std::cerr << "kartgib: seed " << map.manifest.recipe.seed << " packed: "
              << map.graph.ringEdges.size() << " pieces, " << map.graph.edges.size() << " edges, "
              << map.graph.checkpoints.size() << " checkpoints, " << map.manifest.fightScore
              << " fight score under " << map.manifest.profile << "\n";
    std::cerr << "kartgib: " << kartgib::SummarizeMetrics(map.metrics) << "\n";
    return 0;
}

int CommandEvolve(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot)) {
        std::cerr << "kartgib evolve: " << whyNot << "\n";
        return 2;
    }
    const kartgib::EvolutionResult result =
        kartgib::EvolveMaps(options.recipe, options.candidates, options.keep, options.generations,
                            options.profile, options.selection);
    if (result.kept.empty()) {
        std::cerr << "kartgib evolve: no map was packed\n";
        return 1;
    }
    const GeneratedMap& best = result.kept.front();
    if (options.json) {
        PrintJson(best);
    } else {
        WriteManifest(options.out, best.manifest);
        std::cerr << "kartgib: " << result.candidates << " candidates in " << result.generations
                  << " generations, best score " << result.bestScore << "\n";
        for (size_t i = 0; i < result.kept.size(); ++i) {
            std::cerr << "kartgib:   " << (i + 1) << ": seed " << result.kept[i].manifest.recipe.seed
                      << " score " << result.kept[i].metrics.score << " biome "
                      << kartgib::BiomeName(result.kept[i].manifest.recipe.biome) << "\n";
        }
    }
    return 0;
}

int CommandInfo(int argc, char** argv) {
    Options options;
    std::string whyNot;
    if (!ParseOptions(argc, argv, 2, options, whyNot)) {
        std::cerr << "kartgib info: " << whyNot << "\n";
        return 2;
    }
    const GeneratedMap map = kartgib::PackMap(options.recipe, options.profile);
    if (!map.valid) {
        std::cerr << "kartgib info: the map could not be packed: " << map.whyNot << "\n";
        return 1;
    }
    if (options.json) {
        PrintJson(map);
        return 0;
    }
    std::cout << map.manifest.Serialize();
    std::cout << "\n" << kartgib::SummarizeMetrics(map.metrics) << "\n";
    std::cout << "pieces        " << map.graph.ringEdges.size() << "\n";
    std::cout << "edges         " << map.graph.edges.size() << "\n";
    std::cout << "checkpoints   " << map.graph.checkpoints.size() << "\n";
    std::cout << "length        " << static_cast<int>(map.graph.RingLength()) << " m\n";

    // The composition of the main line.
    std::cout << "\nthe main line\n";
    int counts[static_cast<size_t>(kartgib::PieceType::Count)] = {0};
    for (uint32_t edgeId : map.graph.ringEdges) {
        counts[static_cast<size_t>(map.graph.edges[edgeId].type)] += 1;
    }
    for (size_t i = 0; i < static_cast<size_t>(kartgib::PieceType::Count); ++i) {
        if (counts[i] == 0) continue;
        std::cout << "  " << kartgib::PieceTypeName(static_cast<kartgib::PieceType>(i)) << "  "
                  << counts[i] << "\n";
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        PrintUsage();
        return 2;
    }
    const std::string command = argv[1];
    if (command == "gen") return CommandGen(argc, argv);
    if (command == "certify") return CommandCertify(argc, argv);
    if (command == "gate") return CommandGate(argc, argv);
    if (command == "spread") return CommandSpread(argc, argv);
    if (command == "evolve") return CommandEvolve(argc, argv);
    if (command == "info") return CommandInfo(argc, argv);
    if (command == "--help" || command == "-h" || command == "help") {
        PrintUsage();
        return 0;
    }
    std::cerr << "kartgib: unknown command '" << command << "'\n";
    PrintUsage();
    return 2;
}
