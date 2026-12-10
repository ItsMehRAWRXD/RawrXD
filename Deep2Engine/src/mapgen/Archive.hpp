#pragma once

// The behaviour archive.
//
// ---------------------------------------------------------------------------
// Why an archive and not a score
// ---------------------------------------------------------------------------
//
// A single score has to say what a good map is, and there is no such
// thing. A map that is the best railgun arena is not the best technical
// circuit, and a score that ranks them has to throw one of them away.
//
// An archive does not rank them. It divides the space of behaviours into
// cells and keeps the best map in each cell. A cell is a place in the
// behaviour space, so the archive is a map of what is achievable: the
// best arena at each level of speed, the best circuit at each level of
// technical demand, and so on.
//
// The behaviour of a map is read from the measurements that are already
// made, so the archive is not a new measurement and not a new policy. It
// is the policy's weights, replaced by a place in the space.
//
// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------
//
//   a candidate is compared only with the incumbent of its own cell
//   an empty cell takes any candidate
//   an occupied cell takes a better candidate and keeps a worse one
//   a cell never loses its elite
//
// The third and fourth rules make the archive elitist, and the elitism
// is what makes the coverage and the quality of the archive both only
// ever go up. A run of the archive can be compared with a run of another
// archive, and the comparison is of the archive and not of the order the
// candidates arrived in.
//
// ---------------------------------------------------------------------------
// The receipt
// ---------------------------------------------------------------------------
//
// The receipt is machine-readable and it is deterministic: it has no
// timestamp and no wall clock, so two runs of the same gate produce the
// same bytes and an agent can diff them.

#include "Fitness.hpp"
#include "MapGenerator.hpp"
#include "MapRecipe.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// The two objectives that say where a map is in the behaviour space.
//
// The space is chosen by the policy: a combat map is spread over combat
// and speed, a technical map over technical demand and speed.
struct BehaviourSpace {
    std::string first = "combat";
    std::string second = "speed";

    // The value of the two behaviours of a map.
    void Describe(const FitnessVector& fitness, float& a, float& b) const;
};

// The behaviour space of a policy.
BehaviourSpace BehaviourSpaceFor(FitnessProfile profile);

// One cell's elite.
struct ArchiveElite {
    bool occupied = false;
    uint64_t seed = 0;
    MapRecipe recipe;
    FitnessVector fitness;
    float quality = 0.0f;

    // The behaviour of the elite, and the cell it is in.
    float behaviourFirst = 0.0f;
    float behaviourSecond = 0.0f;
    uint32_t cellX = 0;
    uint32_t cellY = 0;

    // When it was found, and how many times the cell has been taken.
    uint32_t generation = 0;
    uint32_t replacements = 0;

    // The quality of the first candidate that landed in the cell. The
    // incumbent's quality is never below it, and that is the elitism.
    float firstQuality = 0.0f;

    uint64_t trackHash = 0;
};

// The archive.
class MapElitesArchive {
public:
    MapElitesArchive(uint32_t width, uint32_t height, const BehaviourSpace& space,
                     FitnessProfile profile);

    // The cell a candidate belongs to.
    //
    // A behaviour of zero is the first cell and a behaviour of one is the
    // last, and the cell a map is in does not change when the archive
    // changes.
    bool CellFor(const FitnessVector& fitness, uint32_t& x, uint32_t& y) const;

    // Offer a candidate to the archive.
    //
    // Returns true when the archive kept it.
    bool Offer(const GeneratedMap& map, uint32_t generation);

    // Offer a candidate whose fitness was measured elsewhere.
    //
    // The archive takes the fitness of the candidate and the identity of
    // it, so that a candidate whose fitness came from a race can be
    // archived beside one whose fitness was inferred from its geometry.
    // The quality is the policy's score of the fitness, the same as it is
    // for a candidate that was packed.
    bool OfferMeasured(const FitnessVector& fitness, uint64_t seed, const MapRecipe& recipe,
                       uint32_t generation);

    // The elites, in cell order.
    const std::vector<ArchiveElite>& Elites() const { return m_cells; }

    // The cells that are empty, in cell order.
    //
    // A cell that is empty is a place a map has not been found for yet,
    // and the cells are what a search aims at.
    std::vector<uint32_t> EmptyCells() const;

    // The behaviour of a cell, which is the behaviour the cell is for.
    void CellBehaviour(uint32_t cellIndex, float& first, float& second) const;

    // The metrics.
    uint32_t Occupied() const;
    uint32_t Cells() const { return static_cast<uint32_t>(m_cells.size()); }
    float Coverage() const;
    float MeanQuality() const;
    float BestQuality() const;

    // The spread of the behaviours of the elites, from zero to one.
    float Diversity() const;

    // How much better the archive is than the candidates it was given.
    //
    // The mean quality of the elites less the mean quality of everything
    // that was offered. It is positive when the archive is holding better
    // maps than the run was producing on average, which is the whole
    // claim of the archive.
    float Improvement() const;

    // The mean quality of everything that was offered.
    float MeanOfferedQuality() const;

    // How many times an incumbent was replaced.
    uint32_t Replacements() const;

    // The elites, best first.
    std::vector<const ArchiveElite*> Ranked() const;

    // The receipt, machine-readable and deterministic.
    std::string Receipt() const;

    // The behaviour space and the policy, for the receipt.
    const BehaviourSpace& Space() const { return m_space; }
    FitnessProfile Profile() const { return m_profile; }

private:
    uint32_t m_width = 1;
    uint32_t m_height = 1;
    BehaviourSpace m_space;
    FitnessProfile m_profile = FitnessProfile::CombatRace;
    std::vector<ArchiveElite> m_cells;
    uint32_t m_replacements = 0;
    double m_offeredTotal = 0.0;
    uint32_t m_offeredCount = 0;
};

} // namespace kartgib
