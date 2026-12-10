#include "Archive.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace kartgib {

namespace {

// A number, written the same way every time.
//
// The receipt is compared byte for byte by an agent, so a number that
// varies in its digits is a number that makes the comparison fail.
std::string Fixed(float value, int width = 4) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.*f", width, static_cast<double>(value));
    return buffer;
}

std::string Fixed(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llu", static_cast<unsigned long long>(value));
    return buffer;
}

} // namespace

void BehaviourSpace::Describe(const FitnessVector& fitness, float& a, float& b) const {
    a = fitness.ByName(first);
    b = fitness.ByName(second);
}

BehaviourSpace BehaviourSpaceFor(FitnessProfile profile) {
    BehaviourSpace space;
    switch (profile) {
        case FitnessProfile::CombatRace:
            space.first = "combat";
            space.second = "speed";
            break;
        case FitnessProfile::Technical:
            space.first = "technical";
            space.second = "speed";
            break;
        case FitnessProfile::HighSpeed:
            space.first = "speed";
            space.second = "overtaking";
            break;
        case FitnessProfile::Instagib:
            space.first = "combat";
            space.second = "route_diversity";
            break;
        case FitnessProfile::HundredPlayer:
            space.first = "route_diversity";
            space.second = "spawn_safety";
            break;
        case FitnessProfile::Tactical:
            space.first = "spawn_safety";
            space.second = "sightlines";
            break;
        default:
            break;
    }
    return space;
}

MapElitesArchive::MapElitesArchive(uint32_t width, uint32_t height, const BehaviourSpace& space,
                                   FitnessProfile profile)
    : m_width(width == 0 ? 1 : width),
      m_height(height == 0 ? 1 : height),
      m_space(space),
      m_profile(profile) {
    m_cells.assign(static_cast<size_t>(m_width) * m_height, ArchiveElite());
}

bool MapElitesArchive::CellFor(const FitnessVector& fitness, uint32_t& x, uint32_t& y) const {
    float a = 0.0f;
    float b = 0.0f;
    m_space.Describe(fitness, a, b);
    if (a < 0.0f) a = 0.0f;
    if (a > 1.0f) a = 1.0f;
    if (b < 0.0f) b = 0.0f;
    if (b > 1.0f) b = 1.0f;
    x = static_cast<uint32_t>(a * static_cast<float>(m_width - 1) + 0.5f);
    y = static_cast<uint32_t>(b * static_cast<float>(m_height - 1) + 0.5f);
    if (x >= m_width) x = m_width - 1;
    if (y >= m_height) y = m_height - 1;
    return true;
}

bool MapElitesArchive::Offer(const GeneratedMap& map, uint32_t generation) {
    if (!map.valid) return false;

    const float quality = WeightedFitness(map.fitness, m_profile);
    m_offeredTotal += static_cast<double>(quality);
    ++m_offeredCount;

    uint32_t x = 0;
    uint32_t y = 0;
    CellFor(map.fitness, x, y);
    ArchiveElite& cell = m_cells[static_cast<size_t>(y) * m_width + x];

    if (!cell.occupied) {
        cell.occupied = true;
        cell.seed = map.manifest.recipe.seed;
        cell.recipe = map.manifest.recipe;
        cell.fitness = map.fitness;
        cell.quality = quality;
        cell.behaviourFirst = map.fitness.ByName(m_space.first);
        cell.behaviourSecond = map.fitness.ByName(m_space.second);
        cell.cellX = x;
        cell.cellY = y;
        cell.generation = generation;
        cell.replacements = 0;
        cell.firstQuality = quality;
        cell.trackHash = map.manifest.trackHash;
        return true;
    }

    // The incumbent is only replaced by something better.
    //
    // A tie keeps the incumbent, so that the order the candidates arrived
    // in does not change the archive.
    if (quality <= cell.quality) return false;

    cell.seed = map.manifest.recipe.seed;
    cell.recipe = map.manifest.recipe;
    cell.fitness = map.fitness;
    cell.quality = quality;
    cell.behaviourFirst = map.fitness.ByName(m_space.first);
    cell.behaviourSecond = map.fitness.ByName(m_space.second);
    cell.generation = generation;
    cell.replacements += 1;
    cell.trackHash = map.manifest.trackHash;
    ++m_replacements;
    return true;
}

std::vector<uint32_t> MapElitesArchive::EmptyCells() const {
    std::vector<uint32_t> empty;
    for (uint32_t i = 0; i < m_cells.size(); ++i) {
        if (!m_cells[i].occupied) empty.push_back(i);
    }
    return empty;
}

void MapElitesArchive::CellBehaviour(uint32_t cellIndex, float& first, float& second) const {
    if (cellIndex >= m_cells.size()) {
        first = 0.0f;
        second = 0.0f;
        return;
    }
    const uint32_t x = cellIndex % m_width;
    const uint32_t y = cellIndex / m_width;
    if (m_width > 1) {
        first = static_cast<float>(x) / static_cast<float>(m_width - 1);
    } else {
        first = 0.0f;
    }
    if (m_height > 1) {
        second = static_cast<float>(y) / static_cast<float>(m_height - 1);
    } else {
        second = 0.0f;
    }
}

bool MapElitesArchive::OfferMeasured(const FitnessVector& fitness, uint64_t seed,
                                     const MapRecipe& recipe, uint32_t generation) {
    const float quality = WeightedFitness(fitness, m_profile);
    m_offeredTotal += static_cast<double>(quality);
    ++m_offeredCount;

    uint32_t x = 0;
    uint32_t y = 0;
    CellFor(fitness, x, y);
    ArchiveElite& cell = m_cells[static_cast<size_t>(y) * m_width + x];

    if (!cell.occupied) {
        cell.occupied = true;
        cell.seed = seed;
        cell.recipe = recipe;
        cell.fitness = fitness;
        cell.quality = quality;
        cell.behaviourFirst = fitness.ByName(m_space.first);
        cell.behaviourSecond = fitness.ByName(m_space.second);
        cell.cellX = x;
        cell.cellY = y;
        cell.generation = generation;
        cell.replacements = 0;
        cell.firstQuality = quality;
        return true;
    }

    if (quality <= cell.quality) return false;

    cell.seed = seed;
    cell.recipe = recipe;
    cell.fitness = fitness;
    cell.quality = quality;
    cell.behaviourFirst = fitness.ByName(m_space.first);
    cell.behaviourSecond = fitness.ByName(m_space.second);
    cell.generation = generation;
    cell.replacements += 1;
    ++m_replacements;
    return true;
}

uint32_t MapElitesArchive::Occupied() const {
    uint32_t count = 0;
    for (const ArchiveElite& cell : m_cells) {
        if (cell.occupied) ++count;
    }
    return count;
}

float MapElitesArchive::Coverage() const {
    if (m_cells.empty()) return 0.0f;
    return static_cast<float>(Occupied()) / static_cast<float>(m_cells.size());
}

float MapElitesArchive::MeanQuality() const {
    float total = 0.0f;
    uint32_t count = 0;
    for (const ArchiveElite& cell : m_cells) {
        if (!cell.occupied) continue;
        total += cell.quality;
        ++count;
    }
    if (count == 0) return 0.0f;
    return total / static_cast<float>(count);
}

float MapElitesArchive::BestQuality() const {
    float best = 0.0f;
    bool any = false;
    for (const ArchiveElite& cell : m_cells) {
        if (!cell.occupied) continue;
        if (!any || cell.quality > best) {
            best = cell.quality;
            any = true;
        }
    }
    return best;
}

float MapElitesArchive::Diversity() const {
    // The mean distance between the behaviours of the elites, over the
    // largest distance two behaviours can be apart.
    std::vector<const ArchiveElite*> elites = Ranked();
    if (elites.size() < 2) return 0.0f;

    double total = 0.0;
    uint64_t pairs = 0;
    for (size_t i = 0; i < elites.size(); ++i) {
        for (size_t j = i + 1; j < elites.size(); ++j) {
            const double da = static_cast<double>(elites[i]->behaviourFirst) -
                              static_cast<double>(elites[j]->behaviourFirst);
            const double db = static_cast<double>(elites[i]->behaviourSecond) -
                              static_cast<double>(elites[j]->behaviourSecond);
            total += std::sqrt(da * da + db * db);
            ++pairs;
        }
    }
    if (pairs == 0) return 0.0f;
    const double mean = total / static_cast<double>(pairs);
    // The largest distance two points of a unit square can be apart.
    return static_cast<float>(mean / 1.4142135623730951);
}

float MapElitesArchive::Improvement() const {
    // The mean quality of the elites less the mean quality of everything
    // that was offered to the archive.
    if (m_offeredCount == 0) return 0.0f;
    const float offered = static_cast<float>(m_offeredTotal / static_cast<double>(m_offeredCount));
    return MeanQuality() - offered;
}

float MapElitesArchive::MeanOfferedQuality() const {
    if (m_offeredCount == 0) return 0.0f;
    return static_cast<float>(m_offeredTotal / static_cast<double>(m_offeredCount));
}

uint32_t MapElitesArchive::Replacements() const {
    return m_replacements;
}

std::vector<const ArchiveElite*> MapElitesArchive::Ranked() const {
    std::vector<const ArchiveElite*> elites;
    for (const ArchiveElite& cell : m_cells) {
        if (cell.occupied) elites.push_back(&cell);
    }
    std::stable_sort(elites.begin(), elites.end(),
                     [](const ArchiveElite* a, const ArchiveElite* b) {
                         if (a->quality != b->quality) return a->quality > b->quality;
                         // The order of the archive is the order of the
                         // cells, and it does not change between runs.
                         if (a->cellY != b->cellY) return a->cellY < b->cellY;
                         return a->cellX < b->cellX;
                     });
    return elites;
}

std::string MapElitesArchive::Receipt() const {
    std::ostringstream out;
    out << "{\n";
    out << "  \"behaviour\": [\"" << m_space.first << "\", \"" << m_space.second << "\"],\n";
    out << "  \"profile\": \"" << FitnessProfileName(m_profile) << "\",\n";
    out << "  \"width\": " << m_width << ",\n";
    out << "  \"height\": " << m_height << ",\n";
    out << "  \"cells\": " << m_cells.size() << ",\n";
    out << "  \"occupied\": " << Occupied() << ",\n";
    out << "  \"coverage\": " << Fixed(Coverage()) << ",\n";
    out << "  \"mean_quality\": " << Fixed(MeanQuality()) << ",\n";
    out << "  \"best_quality\": " << Fixed(BestQuality()) << ",\n";
    out << "  \"diversity\": " << Fixed(Diversity()) << ",\n";
    out << "  \"improvement\": " << Fixed(Improvement()) << ",\n";
    out << "  \"replacements\": " << m_replacements << ",\n";
    out << "  \"elites\": [\n";
    const std::vector<const ArchiveElite*> elites = Ranked();
    for (size_t i = 0; i < elites.size(); ++i) {
        const ArchiveElite* elite = elites[i];
        out << "    {\"cell\": [" << elite->cellX << ", " << elite->cellY << "]"
            << ", \"seed\": " << Fixed(elite->seed) << ", \"quality\": " << Fixed(elite->quality)
            << ", \"behaviour\": [" << Fixed(elite->behaviourFirst) << ", "
            << Fixed(elite->behaviourSecond) << "]"
            << ", \"generation\": " << elite->generation
            << ", \"replacements\": " << elite->replacements
            << ", \"track_hash\": \"" << std::hex << elite->trackHash << std::dec << "\"}";
        if (i + 1 < elites.size()) out << ",";
        out << "\n";
    }
    out << "  ]\n";
    out << "}\n";
    return out.str();
}

} // namespace kartgib
