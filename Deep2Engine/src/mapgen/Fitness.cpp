#include "Fitness.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace kartgib {

const char* const FitnessVector::kObjectiveNames[FitnessVector::kObjectiveCount] = {
    "race_flow", "overtaking",  "combat",         "route_diversity", "spawn_safety",
    "sightlines", "verticality", "technical",     "speed"};

float FitnessVector::ByName(const std::string& name) const {
    if (name == "race_flow") return raceFlow;
    if (name == "overtaking") return overtaking;
    if (name == "combat") return combat;
    if (name == "route_diversity") return routeDiversity;
    if (name == "spawn_safety") return spawnSafety;
    if (name == "sightlines") return sightlines;
    if (name == "verticality") return verticality;
    if (name == "technical") return technical;
    if (name == "speed") return speed;
    if (name == "difficulty") return difficulty;
    if (name == "spawn_exposure") return spawnExposure;
    if (name == "dead_ends") return deadEnds;
    if (name == "impossible_jumps") return impossibleJumps;
    if (name == "self_overlap") return selfOverlap;
    return 0.0f;
}

void FitnessVector::Set(const std::string& name, float value) {
    if (name == "race_flow") raceFlow = value;
    else if (name == "overtaking") overtaking = value;
    else if (name == "combat") combat = value;
    else if (name == "route_diversity") routeDiversity = value;
    else if (name == "spawn_safety") spawnSafety = value;
    else if (name == "sightlines") sightlines = value;
    else if (name == "verticality") verticality = value;
    else if (name == "technical") technical = value;
    else if (name == "speed") speed = value;
    else if (name == "difficulty") difficulty = value;
    else if (name == "spawn_exposure") spawnExposure = value;
    else if (name == "dead_ends") deadEnds = value;
    else if (name == "impossible_jumps") impossibleJumps = value;
    else if (name == "self_overlap") selfOverlap = value;
}

namespace {

struct ProfileEntry {
    FitnessProfile profile;
    const char* name;
    ProfileWeights weights;
};

// The policies.
//
// The weights are the choice, and they are here so that the choice can be
// argued with. A combat map wants fights and the sightlines that make
// them possible. A technical map wants corners and jumps and a lap that
// asks something of the driver. A hundred-player map wants a lap that
// does not become a queue and a start that nobody camps.
const ProfileEntry kProfiles[] = {
    {FitnessProfile::CombatRace, "COMBAT_RACE",
     {0.10f, 0.15f, 0.25f, 0.15f, 0.10f, 0.20f, 0.05f, 0.05f, 0.05f}},
    {FitnessProfile::Technical, "TECHNICAL",
     {0.20f, 0.15f, 0.10f, 0.05f, 0.05f, 0.10f, 0.025f, 0.30f, 0.025f}},
    {FitnessProfile::HighSpeed, "HIGH_SPEED",
     {0.25f, 0.10f, 0.05f, 0.05f, 0.05f, 0.10f, 0.0f, 0.15f, 0.30f}},
    {FitnessProfile::Instagib, "INSTAGIB",
     {0.05f, 0.10f, 0.30f, 0.15f, 0.10f, 0.25f, 0.025f, 0.025f, 0.025f}},
    {FitnessProfile::HundredPlayer, "HUNDRED_PLAYER",
     {0.25f, 0.20f, 0.10f, 0.20f, 0.15f, 0.05f, 0.025f, 0.025f, 0.025f}},
    {FitnessProfile::Tactical, "TACTICAL",
     {0.10f, 0.05f, 0.15f, 0.10f, 0.25f, 0.20f, 0.025f, 0.15f, 0.025f}},
};

static_assert(sizeof(kProfiles) / sizeof(kProfiles[0]) == static_cast<size_t>(FitnessProfile::Count),
              "there must be a policy for every profile");

float Clamp01(float value) {
    if (value < 0.0f) return 0.0f;
    if (value > 1.0f) return 1.0f;
    return value;
}

} // namespace

const char* FitnessProfileName(FitnessProfile profile) {
    const size_t index = static_cast<size_t>(profile);
    if (index >= sizeof(kProfiles) / sizeof(kProfiles[0])) return "COMBAT_RACE";
    return kProfiles[index].name;
}

bool ParseFitnessProfile(const std::string& text, FitnessProfile& out) {
    std::string wanted = text;
    for (char& c : wanted) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    for (const ProfileEntry& entry : kProfiles) {
        if (wanted == entry.name) {
            out = entry.profile;
            return true;
        }
    }
    return false;
}

const ProfileWeights& Weights(FitnessProfile profile) {
    const size_t index = static_cast<size_t>(profile);
    if (index >= sizeof(kProfiles) / sizeof(kProfiles[0])) return kProfiles[0].weights;
    return kProfiles[index].weights;
}

float WeightedFitness(const FitnessVector& fitness, const ProfileWeights& weights) {
    const float score =
        weights.raceFlow * fitness.raceFlow + weights.overtaking * fitness.overtaking +
        weights.combat * fitness.combat + weights.routeDiversity * fitness.routeDiversity +
        weights.spawnSafety * fitness.spawnSafety + weights.sightlines * fitness.sightlines +
        weights.verticality * fitness.verticality + weights.technical * fitness.technical +
        weights.speed * fitness.speed;
    return Clamp01(score);
}

float WeightedFitness(const FitnessVector& fitness, FitnessProfile profile) {
    return WeightedFitness(fitness, Weights(profile));
}

FitnessVector MeasureFitness(const GameplayMetrics& metrics) {
    FitnessVector fitness;

    // The lap flows when it is closed, when it can be driven the whole
    // way round without stopping, and when it asks something of the
    // driver the whole way round.
    fitness.raceFlow = Clamp01(0.55f * metrics.continuity + 0.25f * metrics.driftSequences +
                                0.20f * metrics.fastFraction);
    fitness.overtaking = metrics.overtaking;
    fitness.combat = metrics.combat;
    fitness.routeDiversity = metrics.alternateRoutes;
    fitness.spawnSafety = Clamp01(1.0f - metrics.spawnCamping);
    fitness.sightlines = Clamp01(0.6f * metrics.longSightlines + 0.4f * metrics.crossTrackSightlines);
    fitness.verticality = metrics.verticality;
    fitness.technical = metrics.technicalFraction;
    fitness.speed = metrics.fastFraction;

    fitness.difficulty = metrics.difficulty;
    fitness.spawnExposure = metrics.spawnCamping;
    fitness.deadEnds = metrics.deadEnds;
    fitness.impossibleJumps = metrics.impossibleJumps;
    fitness.selfOverlap = metrics.overlapping;
    return fitness;
}

const char* SelectionKindName(SelectionKind kind) {
    switch (kind) {
        case SelectionKind::Pareto: return "PARETO";
        case SelectionKind::MapElites: return "MAP_ELITES";
        default: return "WEIGHTED";
    }
}

bool ParseSelectionKind(const std::string& text, SelectionKind& out) {
    std::string wanted = text;
    for (char& c : wanted) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    if (wanted == "WEIGHTED") {
        out = SelectionKind::Weighted;
        return true;
    }
    if (wanted == "PARETO") {
        out = SelectionKind::Pareto;
        return true;
    }
    if (wanted == "MAP_ELITES" || wanted == "MAP-ELITES" || wanted == "MAPELITES") {
        out = SelectionKind::MapElites;
        return true;
    }
    return false;
}

bool Dominates(const FitnessVector& a, const FitnessVector& b) {
    const float av[FitnessVector::kObjectiveCount] = {a.raceFlow,  a.overtaking,  a.combat,
                                                       a.routeDiversity, a.spawnSafety, a.sightlines,
                                                       a.verticality, a.technical,  a.speed};
    const float bv[FitnessVector::kObjectiveCount] = {b.raceFlow,  b.overtaking,  b.combat,
                                                       b.routeDiversity, b.spawnSafety, b.sightlines,
                                                       b.verticality, b.technical,  b.speed};
    bool betterSomewhere = false;
    for (size_t i = 0; i < FitnessVector::kObjectiveCount; ++i) {
        if (av[i] < bv[i] - 1e-6f) return false;
        if (av[i] > bv[i] + 1e-6f) betterSomewhere = true;
    }
    return betterSomewhere;
}

std::vector<uint32_t> ParetoFront(const std::vector<FitnessVector>& population) {
    std::vector<uint32_t> front;
    for (uint32_t i = 0; i < population.size(); ++i) {
        bool dominated = false;
        for (uint32_t j = 0; j < population.size() && !dominated; ++j) {
            if (i == j) continue;
            if (Dominates(population[j], population[i])) dominated = true;
        }
        if (!dominated) front.push_back(i);
    }
    return front;
}

} // namespace kartgib
