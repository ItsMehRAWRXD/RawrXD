#include "SsmCertProbe.hpp"

#include <cmath>
#include <cstring>
#include <mutex>
#include <limits>

namespace Deep2 {
namespace SsmCert {
namespace {

std::mutex& mutex() {
    static std::mutex m;
    return m;
}
bool& enabledFlag() {
    static bool e = false;
    return e;
}
bool& overflowFlag() {
    static bool flagged = false;
    return flagged;
}
std::uint32_t& seqCounter() {
    static std::uint32_t s = 0;
    return s;
}
std::vector<Frame>& frames() {
    static std::vector<Frame> f;
    return f;
}

void digest(const float* data, std::size_t n, Frame& f) {
    f.count = static_cast<std::uint32_t>(n);
    f.nonfinite = 0;
    f.min = 0.0;
    f.max = 0.0;
    f.l2 = 0.0;
    f.sum = 0.0;
    f.sumAbs = 0.0;
    f.fnv = 14695981039346656037ull;
    if (!data || n == 0) return;

    bool any = false;
    double minV = 0.0, maxV = 0.0, sum = 0.0, sumAbs = 0.0, ss = 0.0;
    std::uint32_t nf = 0;
    std::uint64_t h = f.fnv;

    for (std::size_t i = 0; i < n; ++i) {
        const float v = data[i];
        std::uint32_t bits = 0;
        if (!std::isfinite(v)) {
            ++nf;
            bits = 0xFFFFFFFFu;
        } else {
            std::memcpy(&bits, &v, 4);
            const double d = static_cast<double>(v);
            if (!any) {
                minV = maxV = d;
                any = true;
            } else {
                if (d < minV) minV = d;
                if (d > maxV) maxV = d;
            }
            sum += d;
            sumAbs += (d < 0.0) ? -d : d;
            ss += d * d;
        }
        for (int b = 0; b < 4; ++b) {
            h ^= (bits >> (8 * b)) & 0xFFu;
            h *= 1099511628211ull;
        }
    }

    f.nonfinite = nf;
    f.fnv = h;
    if (nf == n) {
        f.l2 = -1.0;
        return;
    }
    f.min = minV;
    f.max = maxV;
    f.sum = sum;
    f.sumAbs = sumAbs;
    f.l2 = std::sqrt(ss);
}

} // namespace

void enable(bool on) {
    std::lock_guard<std::mutex> lock(mutex());
    enabledFlag() = on;
}

bool enabled() {
    std::lock_guard<std::mutex> lock(mutex());
    return enabledFlag();
}

void clear() {
    std::lock_guard<std::mutex> lock(mutex());
    frames().clear();
    overflowFlag() = false;
}
bool overflowed() {
    std::lock_guard<std::mutex> lock(mutex());
    return overflowFlag();
}

void resetSeq() {
    std::lock_guard<std::mutex> lock(mutex());
    seqCounter() = 0;
}

std::uint32_t seqStep() {
    std::lock_guard<std::mutex> lock(mutex());
    return seqCounter();
}

std::uint32_t bumpSeq() {
    std::lock_guard<std::mutex> lock(mutex());
    if (seqCounter() == (std::numeric_limits<std::uint32_t>::max)()) {
        overflowFlag() = true;
        return 0;
    }
    return ++seqCounter();
}

std::vector<Frame> snapshot() {
    std::lock_guard<std::mutex> lock(mutex());
    return frames();
}

void record(Stage stage, std::uint32_t layer, std::uint32_t position,
            const float* data, std::size_t n, double aux) {
    bool on = false;
    {
        std::lock_guard<std::mutex> lock(mutex());
        on = enabledFlag();
    }
    if (!on) return;

    Frame f;
    f.stage = stage;
    f.layer = layer;
    f.position = position;
    f.aux = aux;
    if (n > (std::numeric_limits<std::uint32_t>::max)()) {
        std::lock_guard<std::mutex> lock(mutex());
        overflowFlag() = true;
        return;
    }
    if (data && n > 0) {
        digest(data, n, f);
    } else {
        f.count = static_cast<std::uint32_t>(n);
    }

    std::lock_guard<std::mutex> lock(mutex());
    if (!enabledFlag()) return;
    if (n > (std::numeric_limits<std::uint32_t>::max)() || frames().size() >= 8192) {
        overflowFlag() = true;
        return;
    }
    frames().push_back(f);
}

const char* stageName(Stage s) {
    switch (s) {
    case Stage::Alpha: return "SSM_ALPHA";
    case Stage::Beta: return "SSM_BETA";
    case Stage::Conv: return "SSM_CONV";
    case Stage::StatePre: return "SSM_STATE_PRE";
    case Stage::StatePost: return "SSM_STATE_POST";
    case Stage::Norm: return "SSM_NORM";
    case Stage::Out: return "SSM_OUT";
    case Stage::SeqStep: return "SSM_SEQ_STEP";
    }
    return "UNKNOWN";
}

} // namespace SsmCert
} // namespace Deep2
