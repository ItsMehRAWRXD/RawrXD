#include "MapRecipe.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace kartgib {

namespace {

struct BiomeEntry {
    Biome biome;
    const char* name;
};

const BiomeEntry kBiomes[] = {
    {Biome::Gothic, "GOTHIC"},
    {Biome::Tropical, "TROPICAL"},
    {Biome::Volcanic, "VOLCANIC"},
    {Biome::Frozen, "FROZEN"},
    {Biome::Desert, "DESERT"},
    {Biome::Swamp, "SWAMP"},
};

struct TrackRecipeEntry {
    TrackRecipe recipe;
    const char* name;
};

const TrackRecipeEntry kTrackRecipes[] = {
    {TrackRecipe::SprintCircuit, "SPRINT_CIRCUIT"},
    {TrackRecipe::CombatCircuit, "COMBAT_CIRCUIT"},
    {TrackRecipe::TechnicalGauntlet, "TECHNICAL_GAUNTLET"},
    {TrackRecipe::AerialRun, "AERIAL_RUN"},
    {TrackRecipe::CavernLoop, "CAVERN_LOOP"},
};

struct WorldRecipeEntry {
    WorldRecipe recipe;
    const char* name;
};

const WorldRecipeEntry kWorldRecipes[] = {
    {WorldRecipe::Islands, "ISLANDS"},
    {WorldRecipe::Highlands, "HIGHLANDS"},
    {WorldRecipe::Caverns, "CAVERNS"},
    {WorldRecipe::Badlands, "BADLANDS"},
};

std::string Upper(const std::string& text) {
    std::string out = text;
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

float Clamp01(float value) {
    if (value < 0.0f) return 0.0f;
    if (value > 1.0f) return 1.0f;
    return value;
}

} // namespace

const char* BiomeName(Biome biome) {
    for (const BiomeEntry& entry : kBiomes) {
        if (entry.biome == biome) return entry.name;
    }
    return "GOTHIC";
}

bool ParseBiome(const std::string& text, Biome& out) {
    const std::string wanted = Upper(text);
    for (const BiomeEntry& entry : kBiomes) {
        if (wanted == entry.name) {
            out = entry.biome;
            return true;
        }
    }
    return false;
}

const char* TrackRecipeName(TrackRecipe recipe) {
    for (const TrackRecipeEntry& entry : kTrackRecipes) {
        if (entry.recipe == recipe) return entry.name;
    }
    return "COMBAT_CIRCUIT";
}

bool ParseTrackRecipe(const std::string& text, TrackRecipe& out) {
    const std::string wanted = Upper(text);
    for (const TrackRecipeEntry& entry : kTrackRecipes) {
        if (wanted == entry.name) {
            out = entry.recipe;
            return true;
        }
    }
    return false;
}

const char* WorldRecipeName(WorldRecipe recipe) {
    for (const WorldRecipeEntry& entry : kWorldRecipes) {
        if (entry.recipe == recipe) return entry.name;
    }
    return "HIGHLANDS";
}

bool ParseWorldRecipe(const std::string& text, WorldRecipe& out) {
    const std::string wanted = Upper(text);
    for (const WorldRecipeEntry& entry : kWorldRecipes) {
        if (wanted == entry.name) {
            out = entry.recipe;
            return true;
        }
    }
    return false;
}

void MapRecipe::Sanitize() {
    verticality = Clamp01(verticality);
    openness = Clamp01(openness);
    shortcutRate = Clamp01(shortcutRate);
    tunnelRate = Clamp01(tunnelRate);
    jumpRate = Clamp01(jumpRate);
    combatRate = Clamp01(combatRate);
    structureRate = Clamp01(structureRate);

    if (targetSegments < 8) targetSegments = 8;
    if (targetSegments > 256) targetSegments = 256;
    if (laps < 1) laps = 1;
    if (racers < 1) racers = 1;
}

namespace {

// A fixed width number, so that a manifest is a table and not a column of
// digits that depend on the value.
std::string Fixed(float value, int width) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.*f", width, static_cast<double>(value));
    return buffer;
}

std::string Fixed(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llu", static_cast<unsigned long long>(value));
    return buffer;
}

std::string Hex(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(value));
    return buffer;
}

} // namespace

std::string MapManifest::Serialize() const {
    std::ostringstream out;
    out << "KGMP v" << kFormatVersion << "\n\n";
    out << "seed              " << Fixed(recipe.seed) << "\n";
    out << "generator         " << Fixed(static_cast<uint64_t>(recipe.generator)) << "\n";
    out << "biome             " << BiomeName(recipe.biome) << "\n";
    out << "track_recipe      " << TrackRecipeName(recipe.trackRecipe) << "\n";
    out << "world_recipe      " << WorldRecipeName(recipe.worldRecipe) << "\n";
    out << "profile           " << profile << "\n";
    out << "repulsion         " << (recipe.repulsion ? "on" : "off") << "\n";
    out << "difficulty        " << Fixed(difficulty, 4) << "\n";
    out << "combat            " << Fixed(combat, 4) << "\n";
    out << "verticality       " << Fixed(verticality, 4) << "\n\n";

    // The measurements.
    //
    // These are facts about the map. They are written as measurements so
    // that a reader knows they are not a weighting.
    out << "MEASUREMENTS\n";
    for (const auto& measurement : measurements) {
        out << "  " << measurement.first;
        // The names are written into a column so that the file can be
        // read, and so that a missing name is visible.
        const size_t width = measurement.first.size() < 18 ? 18 - measurement.first.size() : 1;
        out << std::string(width, ' ') << " = " << Fixed(measurement.second, 4) << "\n";
    }
    out << "\n";

    // The policy.
    //
    // The fight score is a weighting of the measurements above, and it is
    // written under a heading that says so.
    out << "POLICY\n";
    out << "  profile          " << profile << "\n";
    out << "  selection        " << selection << "\n";
    out << "  fight_score      " << Fixed(fightScore, 4) << "\n\n";

    out << "track_hash        " << Hex(trackHash) << "\n";
    out << "world_hash        " << Hex(worldHash) << "\n";
    return out.str();
}

float MapManifest::Measurement(const std::string& name) const {
    for (const auto& measurement : measurements) {
        if (measurement.first == name) return measurement.second;
    }
    return 0.0f;
}

bool MapManifest::Parse(const std::string& text, MapManifest& out, std::string& whyNot) {
    whyNot.clear();
    std::istringstream in(text);
    std::string line;
    if (!std::getline(in, line)) {
        whyNot = "the manifest is empty";
        return false;
    }
    const size_t marker = line.find("KGMP v");
    if (marker == std::string::npos) {
        whyNot = "the manifest does not start with KGMP";
        return false;
    }
    const int version = std::atoi(line.c_str() + marker + 6);
    if (version < kOldestVersion || version > kFormatVersion) {
        whyNot = "the manifest is version " + std::to_string(version) + " and this build reads " +
                 std::to_string(kOldestVersion) + " to " + std::to_string(kFormatVersion);
        return false;
    }

    MapManifest parsed;
    bool sawSeed = false;
    bool inMeasurements = false;
    bool inPolicy = false;
    while (std::getline(in, line)) {
        if (line.empty()) continue;

        // The two sections of a v2 manifest.
        if (line == "MEASUREMENTS") {
            inMeasurements = true;
            inPolicy = false;
            continue;
        }
        if (line == "POLICY") {
            inMeasurements = false;
            inPolicy = true;
            continue;
        }

        // The indentation of a line says which section it is in.
        size_t indent = 0;
        while (indent < line.size() && (line[indent] == ' ' || line[indent] == '\t')) ++indent;
        const bool indented = indent > 0;

        // The key of a line is the word before the value, and the value
        // is the rest of the line.
        size_t split = line.find_first_of(" \t=", indent);
        if (split == std::string::npos) continue;
        std::string key = line.substr(indent, split - indent);
        std::string value = line.substr(split);
        while (!value.empty() && (value[0] == ' ' || value[0] == '\t' || value[0] == '=')) {
            value.erase(0, 1);
        }
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                                  value.back() == '\r')) {
            value.pop_back();
        }

        // A line that is written under a heading belongs to that
        // heading, and a line that is not indented ends the heading.
        //
        // The headings are MEASUREMENTS and POLICY, and the lines under
        // them are indented. The lines that follow the headings are not
        // indented, and they are the lines of the manifest itself.
        if (indented && inMeasurements) {
            const size_t equals = line.find('=');
            if (equals != std::string::npos) {
                std::string name = line.substr(0, equals);
                while (!name.empty() && (name.back() == ' ' || name.back() == '\t')) name.pop_back();
                const std::string number = line.substr(equals + 1);
                parsed.measurements.emplace_back(name, std::strtof(number.c_str(), nullptr));
                continue;
            }
        }
        if (indented && inPolicy) {
            if (key == "profile") {
                parsed.profile = value;
                continue;
            }
            if (key == "selection") {
                parsed.selection = value;
                continue;
            }
            if (key == "fight_score") {
                parsed.fightScore = std::strtof(value.c_str(), nullptr);
                continue;
            }
            continue;
        }
        inMeasurements = false;
        inPolicy = false;

        if (key == "seed") {
            parsed.recipe.seed = std::strtoull(value.c_str(), nullptr, 10);
            sawSeed = true;
        } else if (key == "generator") {
            parsed.recipe.generator =
                static_cast<uint16_t>(std::strtoul(value.c_str(), nullptr, 10));
        } else if (key == "biome") {
            if (!ParseBiome(value, parsed.recipe.biome)) {
                whyNot = "the manifest names an unknown biome: " + value;
                return false;
            }
        } else if (key == "track_recipe") {
            if (!ParseTrackRecipe(value, parsed.recipe.trackRecipe)) {
                whyNot = "the manifest names an unknown track recipe: " + value;
                return false;
            }
        } else if (key == "world_recipe") {
            if (!ParseWorldRecipe(value, parsed.recipe.worldRecipe)) {
                whyNot = "the manifest names an unknown world recipe: " + value;
                return false;
            }
        } else if (key == "profile") {
            parsed.profile = value;
        } else if (key == "difficulty") {
            parsed.difficulty = std::strtof(value.c_str(), nullptr);
        } else if (key == "combat") {
            parsed.combat = std::strtof(value.c_str(), nullptr);
        } else if (key == "verticality") {
            parsed.verticality = std::strtof(value.c_str(), nullptr);
        } else if (key == "track_hash") {
            parsed.trackHash = std::strtoull(value.c_str(), nullptr, 16);
        } else if (key == "world_hash") {
            parsed.worldHash = std::strtoull(value.c_str(), nullptr, 16);
        } else if (key == "segments") {
            parsed.recipe.targetSegments =
                static_cast<uint16_t>(std::strtoul(value.c_str(), nullptr, 10));
        } else if (key == "laps") {
            parsed.recipe.laps = static_cast<uint8_t>(std::strtoul(value.c_str(), nullptr, 10));
        } else if (key == "racers") {
            parsed.recipe.racers = static_cast<uint8_t>(std::strtoul(value.c_str(), nullptr, 10));
        } else if (key == "repulsion") {
            parsed.recipe.repulsion = (value == "on" || value == "true" || value == "1");
        }
    }

    if (!sawSeed) {
        whyNot = "the manifest carries no seed";
        return false;
    }
    parsed.recipe.Sanitize();
    out = parsed;
    return true;
}

std::string MapManifest::SuggestedFileName() const {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "kartgib_%llu.kgmp",
                  static_cast<unsigned long long>(recipe.seed));
    return buffer;
}

} // namespace kartgib
