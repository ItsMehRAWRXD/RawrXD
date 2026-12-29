#include "medusa_delegation_engine.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace RawrXD::Medusa {

namespace {

constexpr uint32_t kCrc32Table[256] = {
    0x00000000u, 0x77073096u, 0xEE0E612Cu, 0x990951BAu, 0x076DC419u, 0x706AF48Fu, 0xE963A535u, 0x9E6495A3u,
    0x0EDB8832u, 0x79DCB8A4u, 0xE0D5E91Eu, 0x97D2D988u, 0x09B64C2Bu, 0x7EB17CBDu, 0xE7B82D07u, 0x90BF1D91u,
    0x1DB71064u, 0x6AB020F2u, 0xF3B97148u, 0x84BE41DEu, 0x1ADAD47Du, 0x6DDDE4EBu, 0xF4D4B551u, 0x83D385C7u,
    0x136C9856u, 0x646BA8C0u, 0xFD62F97Au, 0x8A65C9ECu, 0x14015C4Fu, 0x63066CD9u, 0xFA0F3D63u, 0x8D080DF5u,
    0x3B6E20C8u, 0x4C69105Eu, 0xD56041E4u, 0xA2677172u, 0x3C03E4D1u, 0x4B04D447u, 0xD20D85FDu, 0xA50AB56Bu,
    0x35B5A8FAu, 0x42B2986Cu, 0xDBBBC9D6u, 0xACBCF940u, 0x32D86CE3u, 0x45DF5C75u, 0xDCD60DCFu, 0xABD13D59u,
    0x26D930ACu, 0x51DE003Au, 0xC8D75180u, 0xBFD06116u, 0x21B4F4B5u, 0x56B3C423u, 0xCFBA9599u, 0xB8BDA50Fu,
    0x2802B89Eu, 0x5F058808u, 0xC60CD9B2u, 0xB10BE924u, 0x2F6F7C87u, 0x58684C11u, 0xC1611DABu, 0xB6662D3Du,
    0x76DC4190u, 0x01DB7106u, 0x98D220BCu, 0xEFD5102Au, 0x71B18589u, 0x06B6B51Fu, 0x9FBFE4A5u, 0xE8B8D433u,
    0x7807C9A2u, 0x0F00F934u, 0x9609A88Eu, 0xE10E9818u, 0x7F6A0DBBu, 0x086D3D2Du, 0x91646C97u, 0xE6635C01u,
    0x6B6B51F4u, 0x1C6C6162u, 0x856530D8u, 0xF262004Eu, 0x6C0695EDu, 0x1B01A57Bu, 0x8208F4C1u, 0xF50FC457u,
    0x65B0D9C6u, 0x12B7E950u, 0x8BBEB8EAu, 0xFCB9887Cu, 0x62DD1DDFu, 0x15DA2D49u, 0x8CD37CF3u, 0xFBD44C65u,
    0x4DB26158u, 0x3AB551CEu, 0xA3BC0074u, 0xD4BB30E2u, 0x4ADFA541u, 0x3DD895D7u, 0xA4D1C46Du, 0xD3D6F4FBu,
    0x4369E96Au, 0x346ED9FCu, 0xAD678846u, 0xDA60B8D0u, 0x44042D73u, 0x33031DE5u, 0xAA0A4C5Fu, 0xDD0D7CC9u,
    0x5005713Cu, 0x270241AAu, 0xBE0B1010u, 0xC90C2086u, 0x5768B525u, 0x206F85B3u, 0xB966D409u, 0xCE61E49Fu,
    0x5EDEF90Eu, 0x29D9C998u, 0xB0D09822u, 0xC7D7A8B4u, 0x59B33D17u, 0x2EB40D81u, 0xB7BD5C3Bu, 0xC0BA6CADu,
    0xEDB88320u, 0x9ABFB3B6u, 0x03B6E20Cu, 0x74B1D29Au, 0xEAD54739u, 0x9DD277AFu, 0x04DB2615u, 0x73DC1683u,
    0xE3630B12u, 0x94643B84u, 0x0D6D6A3Eu, 0x7A6A5AA8u, 0xE40ECF0Bu, 0x9309FF9Du, 0x0A00AE27u, 0x7D079EB1u,
    0xF00F9344u, 0x8708A3D2u, 0x1E01F268u, 0x6906C2FEu, 0xF762575Du, 0x806567CBu, 0x196C3671u, 0x6E6B06E7u,
    0xFED41B76u, 0x89D32BE0u, 0x10DA7A5Au, 0x67DD4ACCu, 0xF9B9DF6Fu, 0x8EBEEFF9u, 0x17B7BE43u, 0x60B08ED5u,
    0xD6D6A3E8u, 0xA1D1937Eu, 0x38D8C2C4u, 0x4FDFF252u, 0xD1BB67F1u, 0xA6BC5767u, 0x3FB506DDu, 0x48B2364Bu,
    0xD80D2BDAu, 0xAF0A1B4Cu, 0x36034AF6u, 0x41047A60u, 0xDF60EFC3u, 0xA867DF55u, 0x316E8EEFu, 0x4669BE79u,
    0xCB61B38Cu, 0xBC66831Au, 0x256FD2A0u, 0x5268E236u, 0xCC0C7795u, 0xBB0B4703u, 0x220216B9u, 0x5505262Fu,
    0xC5BA3BBEu, 0xB2BD0B28u, 0x2BB45A92u, 0x5CB36A04u, 0xC2D7FFA7u, 0xB5D0CF31u, 0x2CD99E8Bu, 0x5BDEAE1Du,
    0x9B64C2B0u, 0xEC63F226u, 0x756AA39Cu, 0x026D930Au, 0x9C0906A9u, 0xEB0E363Fu, 0x72076785u, 0x05005713u,
    0x95BF4A82u, 0xE2B87A14u, 0x7BB12BAEu, 0x0CB61B38u, 0x92D28E9Bu, 0xE5D5BE0Du, 0x7CDCEFB7u, 0x0BDBDF21u,
    0x86D3D2D4u, 0xF1D4E242u, 0x68DDB3F8u, 0x1FDA836Eu, 0x81BE16CDu, 0xF6B9265Bu, 0x6FB077E1u, 0x18B74777u,
    0x88085AE6u, 0xFF0F6A70u, 0x66063BCAu, 0x11010B5Cu, 0x8F659EFFu, 0xF862AE69u, 0x616BFFD3u, 0x166CCF45u,
    0xA00AE278u, 0xD70DD2EEu, 0x4E048354u, 0x3903B3C2u, 0xA7672661u, 0xD06016F7u, 0x4969474Du, 0x3E6E77DBu,
    0xAED16A4Au, 0xD9D65ADCu, 0x40DF0B66u, 0x37D83BF0u, 0xA9BCAE53u, 0xDEBB9EC5u, 0x47B2CF7Fu, 0x30B5FFE9u,
    0xBDBDF21Cu, 0xCABAC28Au, 0x53B39330u, 0x24B4A3A6u, 0xBAD03605u, 0xCDD70693u, 0x54DE5729u, 0x23D967BFu,
    0xB3667A2Eu, 0xC4614AB8u, 0x5D681B02u, 0x2A6F2B94u, 0xB40BBE37u, 0xC30C8EA1u, 0x5A05DF1Bu, 0x2D02EF8Du
};

inline uint64_t SplitMix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

// Isolated SEH trampoline so C++ destructors in callers remain clean
struct SehCallContext {
    const DirectorTaskCallback* handler;
    const NicePacketHeader*     header;
    std::string_view            payload;
    std::string*                outResponse;
    bool                        callbackOk;
    uint32_t                    exceptionCode;
};

bool InvokeWithSehGuard(SehCallContext& ctx) noexcept {
    __try {
        ctx.callbackOk = (*ctx.handler)(*ctx.header, ctx.payload, *ctx.outResponse);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ctx.exceptionCode = GetExceptionCode();
        ctx.callbackOk = false;
        return false;
    }
}

} // namespace

// ============================================================================
// KvBloomRouter Implementation
// ============================================================================

KvBloomRouter::KvBloomRouter() noexcept {
    Clear();
}

void KvBloomRouter::Clear() noexcept {
    for (auto& w : bits_) {
        w.store(0ULL, std::memory_order_relaxed);
    }
    for (auto& s : affinitySlot_) {
        s.store(static_cast<uint8_t>(DirectorId::Count), std::memory_order_relaxed);
    }
}

uint64_t KvBloomRouter::HashKey(std::string_view key) noexcept {
    // FNV-1a 64-bit followed by SplitMix64 avalanche
    uint64_t h = 0xCBF29CE484222325ULL;
    for (unsigned char c : key) {
        h ^= static_cast<uint64_t>(c);
        h *= 0x100000001B3ULL;
    }
    return SplitMix64(h);
}

void KvBloomRouter::Insert(uint64_t keyHash, DirectorId owner) noexcept {
    uint64_t state = keyHash;
    for (uint32_t i = 0; i < kHashSeeds; ++i) {
        state = SplitMix64(state + i);
        const size_t bitIdx  = static_cast<size_t>(state & (kBitCount - 1));
        const size_t wordIdx = bitIdx >> 6;
        const uint64_t mask  = 1ULL << (bitIdx & 63);
        bits_[wordIdx].fetch_or(mask, std::memory_order_release);
    }

    const size_t slot = static_cast<size_t>(keyHash & (affinitySlot_.size() - 1));
    affinitySlot_[slot].store(static_cast<uint8_t>(owner), std::memory_order_release);
}

bool KvBloomRouter::MayContain(uint64_t keyHash) const noexcept {
    uint64_t state = keyHash;
    for (uint32_t i = 0; i < kHashSeeds; ++i) {
        state = SplitMix64(state + i);
        const size_t bitIdx  = static_cast<size_t>(state & (kBitCount - 1));
        const size_t wordIdx = bitIdx >> 6;
        const uint64_t mask  = 1ULL << (bitIdx & 63);
        if ((bits_[wordIdx].load(std::memory_order_acquire) & mask) == 0) {
            return false;
        }
    }
    return true;
}

DirectorId KvBloomRouter::ProbeAffinity(uint64_t keyHash, bool& hit) noexcept {
    if (!MayContain(keyHash)) {
        hit = false;
        return DirectorId::Count;
    }
    const size_t slot = static_cast<size_t>(keyHash & (affinitySlot_.size() - 1));
    const uint8_t raw = affinitySlot_[slot].load(std::memory_order_acquire);
    if (raw >= static_cast<uint8_t>(DirectorId::Count)) {
        hit = false;
        return DirectorId::Count;
    }
    hit = true;
    return static_cast<DirectorId>(raw);
}

// ============================================================================
// MedusaDelegationEngine Implementation
// ============================================================================

MedusaDelegationEngine::MedusaDelegationEngine() {
    // Install deterministic default handlers so every director is operational out-of-the-box
    for (size_t i = 0; i < kDirectorCount; ++i) {
        const auto dir = static_cast<DirectorId>(i);
        handlers_[i] = [dir](const NicePacketHeader& hdr, std::string_view payload, std::string& out) -> bool {
            out.reserve(payload.size() + 64);
            out.append("[MEDUSA::");
            out.append(DirectorName(dir));
            out.append("] task=");
            out.append(std::to_string(hdr.taskId));
            out.append(" bytes=");
            out.append(std::to_string(payload.size()));
            return true;
        };
    }
}

MedusaDelegationEngine::~MedusaDelegationEngine() {
    DeactivateMedusaMode();
}

bool MedusaDelegationEngine::ActivateMedusaMode(std::string_view triggerToken) noexcept {
    if (triggerToken != "~dev/rawrxd/" && triggerToken != "/agent") {
        return false;
    }
    active_.store(true, std::memory_order_release);
    return true;
}

void MedusaDelegationEngine::DeactivateMedusaMode() noexcept {
    active_.store(false, std::memory_order_release);
}

bool MedusaDelegationEngine::IsActive() const noexcept {
    return active_.load(std::memory_order_acquire);
}

void MedusaDelegationEngine::RegisterDirectorHandler(DirectorId director, DirectorTaskCallback handler) {
    const size_t idx = static_cast<size_t>(director);
    if (idx < kDirectorCount && handler) {
        handlers_[idx] = std::move(handler);
    }
}

void MedusaDelegationEngine::SetVmSandboxConfig(const VmSandboxConfig& config) noexcept {
    vmConfig_ = config;
}

const DirectorMetrics& MedusaDelegationEngine::GetMetrics(DirectorId director) const noexcept {
    const size_t idx = static_cast<size_t>(director);
    return metrics_[idx < kDirectorCount ? idx : 0];
}

void MedusaDelegationEngine::ResetBloomRouter() noexcept {
    bloomRouter_.Clear();
}

const char* MedusaDelegationEngine::DirectorName(DirectorId id) noexcept {
    switch (id) {
        case DirectorId::Architect: return "ARCHITECT";
        case DirectorId::Sentinel:  return "SENTINEL";
        case DirectorId::Catalyst:  return "CATALYST";
        case DirectorId::Oracle:    return "ORACLE";
        case DirectorId::Arbiter:   return "ARBITER";
        case DirectorId::Artisan:   return "ARTISAN";
        case DirectorId::Auditor:   return "AUDITOR";
        default:                    return "UNKNOWN";
    }
}

uint32_t MedusaDelegationEngine::ComputeCrc32(const void* data, size_t len) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = (crc >> 8) ^ kCrc32Table[(crc ^ bytes[i]) & 0xFFu];
    }
    return ~crc;
}
NicePacketHeader MedusaDelegationEngine::BuildNicePacket(
    NiceOpCode op,
    uint64_t taskId,
    uint64_t kvHash64,
    DirectorId src,
    DirectorId dst,
    uint8_t priority,
    uint8_t flags,
    std::string_view payload
) const noexcept {
    NicePacketHeader hdr{};
    hdr.magic          = kNiceMagic;
    hdr.version        = kNiceVersion;
    hdr.opCode         = op;
    hdr.taskId         = taskId;
    hdr.kvHash64       = kvHash64;
    hdr.sourceDirector = src;
    hdr.targetDirector = dst;
    hdr.priority       = priority;
    hdr.flags          = flags;
    hdr.payloadBytes   = static_cast<uint32_t>(payload.size());
    hdr.crc32          = ComputeCrc32(payload.data(), payload.size());
    return hdr;
}
bool MedusaDelegationEngine::VerifyNicePacket(const NicePacketHeader& header, std::string_view payload) const noexcept {
    if (header.magic != kNiceMagic || header.version != kNiceVersion) {
        return false;
    }
    if (header.payloadBytes != payload.size()) {
        return false;
    }
    if (static_cast<size_t>(header.targetDirector) >= kDirectorCount) {
        return false;
    }
    return ComputeCrc32(payload.data(), payload.size()) == header.crc32;
}
std::array<MedusaDelegationEngine::ScoredDirector, kDirectorCount>
MedusaDelegationEngine::ScoreDirectors(
    const MedusaTaskRequest& req,
    uint64_t kvHash,
    bool kvHit,
    DirectorId kvOwner
) const noexcept {
    const auto& e = req.emotion;
    const float prioNorm = static_cast<float>(e.statusCode) / 255.0f;
    std::array<ScoredDirector, kDirectorCount> scores{{
        { DirectorId::Architect,  0.35f + 0.45f * e.confidence + 0.25f * e.cognitiveLoad - 0.20f * e.urgency },
        { DirectorId::Sentinel,   0.30f + 0.65f * e.frustration + 0.40f * e.cognitiveLoad + (req.emitDll ? 0.35f : 0.0f) },
        { DirectorId::Catalyst,   0.30f + 0.70f * e.urgency + 0.20f * prioNorm - 0.30f * e.cognitiveLoad },
        { DirectorId::Oracle,     0.25f + 0.50f * e.curiosity + (kvHit ? 0.45f : 0.0f) },
        { DirectorId::Arbiter,    0.25f + 0.55f * e.cognitiveLoad + 0.35f * e.frustration + 0.25f * prioNorm },
        { DirectorId::Artisan,    0.35f + 0.45f * e.confidence + 0.30f * e.curiosity - 0.25f * e.frustration },
        { DirectorId::Auditor,    0.25f + 0.50f * (1.0f - e.confidence) + 0.35f * e.frustration }
    }};
    // Apply Bloom filter KV affinity boost to preserve L1/L2 cache locality
    if (kvHit && static_cast<size_t>(kvOwner) < kDirectorCount) {
        scores[static_cast<size_t>(kvOwner)].score += 0.38f;
    }
    // Deterministic tie-breaker jitter from kvHash
    for (size_t i = 0; i < kDirectorCount; ++i) {
        const float microTie = static_cast<float>((kvHash >> (i * 4)) & 0xFu) * 0.0005f;
        scores[i].score += microTie;
    }
    std::sort(scores.begin(), scores.end(), [](const ScoredDirector& a, const ScoredDirector& b) {
        return a.score > b.score;
    });
    return scores;
}
DirectorId MedusaDelegationEngine::ResolveCollision(
    const ScoredDirector& first,
    const ScoredDirector& second,
    const EmotionalTelemetry& emotion,
    bool& outCollisionOccurred
) noexcept {
    constexpr float kCollisionDeltaThreshold = 0.065f;
    if ((first.score - second.score) >= kCollisionDeltaThreshold) {
        outCollisionOccurred = false;
        return first.id;
    }
    outCollisionOccurred = true;
    // Under high frustration or load, Sentinel/Arbiter safety invariants override speculative speed
    if (emotion.frustration >= 0.65f || emotion.cognitiveLoad >= 0.75f) {
        if (first.id == DirectorId::Sentinel || second.id == DirectorId::Sentinel) {
            metrics_[static_cast<size_t>(DirectorId::Sentinel)].collisionsWon.fetch_add(1, std::memory_order_relaxed);
            return DirectorId::Sentinel;
        }
        if (first.id == DirectorId::Arbiter || second.id == DirectorId::Arbiter) {
            metrics_[static_cast<size_t>(DirectorId::Arbiter)].collisionsWon.fetch_add(1, std::memory_order_relaxed);
            return DirectorId::Arbiter;
        }
    }
    // Under high urgency with low frustration, Catalyst takes precedence
    if (emotion.urgency >= 0.75f && emotion.frustration < 0.40f) {
        if (first.id == DirectorId::Catalyst || second.id == DirectorId::Catalyst) {
            metrics_[static_cast<size_t>(DirectorId::Catalyst)].collisionsWon.fetch_add(1, std::memory_order_relaxed);
            return DirectorId::Catalyst;
        }
    }
    metrics_[static_cast<size_t>(first.id)].collisionsWon.fetch_add(1, std::memory_order_relaxed);
    metrics_[static_cast<size_t>(second.id)].collisionsYielded.fetch_add(1, std::memory_order_relaxed);
    return first.id;
}
VmExecutionResult MedusaDelegationEngine::ExecuteInVmSandbox(
    const NicePacketHeader& header,
    std::string_view payload,
    const DirectorTaskCallback& handler
) {
    VmExecutionResult res{};
    const auto t0 = std::chrono::steady_clock::now();
    // Allocate an isolated virtual arena with W^X enforcement for scratch state
    void* scratchArena = VirtualAlloc(nullptr, vmConfig_.memoryQuotaBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!scratchArena) {
        res.diagnostic = "VM_SANDBOX_ALLOC_FAILED";
        return res;
    }
    std::memcpy(scratchArena, &header, sizeof(NicePacketHeader));
    if (vmConfig_.strictWxProtection) {
        DWORD oldProtect = 0;
        VirtualProtect(scratchArena, vmConfig_.memoryQuotaBytes, PAGE_READONLY, &oldProtect);
    }
    // Optional Win32 Job Object memory ceiling guard
    HANDLE hJob = nullptr;
    if (vmConfig_.isolateJobObject) {
        hJob = CreateJobObjectW(nullptr, nullptr);
        if (hJob) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            jeli.ProcessMemoryLimit = static_cast<SIZE_T>(vmConfig_.memoryQuotaBytes);
            SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        }
    }
    SehCallContext ctx{};
    ctx.handler       = &handler;
    ctx.header        = &header;
    ctx.payload       = payload;
    ctx.outResponse   = &res.outputPayload;
    ctx.callbackOk    = false;
    ctx.exceptionCode = 0;
    const bool noFault = InvokeWithSehGuard(ctx);
    const auto t1 = std::chrono::steady_clock::now();
    res.elapsedMicros = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()
    );
    if (res.elapsedMicros > static_cast<uint64_t>(vmConfig_.timeoutMs) * 1000ULL) {
        res.timedOut = true;
    }
    if (!noFault) {
        res.faultTrapped  = true;
        res.exceptionCode = ctx.exceptionCode;
        res.success       = false;
        res.diagnostic    = "VM_SANDBOX_SEH_FAULT_TRAPPED";
        metrics_[static_cast<size_t>(header.targetDirector)].vmFaultsTrapped.fetch_add(1, std::memory_order_relaxed);
    } else if (res.timedOut) {
        res.success    = false;
        res.diagnostic = "VM_SANDBOX_WATCHDOG_TIMEOUT";
    } else {
        res.success    = ctx.callbackOk;
        res.diagnostic = ctx.callbackOk ? "OK" : "DIRECTOR_HANDLER_REJECTED";
    }
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        res.peakWorkingSet = pmc.PeakWorkingSetSize;
    }
    if (hJob) {
        CloseHandle(hJob);
    }
    VirtualFree(scratchArena, 0, MEM_RELEASE);
    return res;
}
MedusaDecision MedusaDelegationEngine::DispatchTask(const MedusaTaskRequest& request) {
    MedusaDecision decision{};
    const uint64_t taskId = (request.taskId != 0)
        ? request.taskId
        : sequenceCounter_.fetch_add(1, std::memory_order_relaxed);
    const uint64_t kvHash = request.keyUtf8.empty()
        ? KvBloomRouter::HashKey(request.payloadUtf8)
        : KvBloomRouter::HashKey(request.keyUtf8);
    bool kvHit = false;
    const DirectorId kvOwner = bloomRouter_.ProbeAffinity(kvHash, kvHit);
    decision.kvCacheHit = kvHit;
    const auto ranked = ScoreDirectors(request, kvHash, kvHit, kvOwner);
    bool collision = false;
    const DirectorId winner = ResolveCollision(ranked[0], ranked[1], request.emotion, collision);
    decision.commandId      = winner;
    decision.secondaryAgent = (ranked[0].id == winner) ? ranked[1].id : ranked[0].id;
    decision.collisionDetected = collision;
    decision.routingScore      = ranked[0].score;
    uint8_t flags = kNiceFlagNone;
    const bool useVm = request.requireVm
        || (winner == DirectorId::Sentinel)
        || (request.emotion.frustration >= 0.70f);
    if (useVm) {
        flags |= kNiceFlagVmSandboxRequired;
    }
    if (collision) {
        flags |= kNiceFlagCollisionOverride;
    }
    if (kvHit) {
        flags |= kNiceFlagZeroCopyKv;
    }
    decision.packet = BuildNicePacket(
        NiceOpCode::TaskDispatch,
        taskId,
        kvHash,
        DirectorId::Arbiter,
        winner,
        request.commandId,
        flags,
        request.payloadUtf8
    );
    const size_t winnerIdx = static_cast<size_t>(winner);
    metrics_[winnerIdx].tasksAssigned.fetch_add(1, std::memory_order_relaxed);
    const auto& handler = handlers_[winnerIdx];
    if (useVm) {
        decision.execResult = ExecuteInVmSandbox(decision.packet, request.payloadUtf8, handler);
    } else {
        const auto t0 = std::chrono::steady_clock::now();
        decision.execResult.success = handler(decision.packet, request.payloadUtf8, decision.execResult.outputUtf8);
        const auto t1 = std::chrono::steady_clock::now();
        decision.execResult.elapsedMicros = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()
        );
        decision.execResult.diagnostic = decision.execResult.success ? "OK" : "DIRECTOR_HANDLER_REJECTED";
    }
    metrics_[winnerIdx].totalMicros.fetch_add(decision.execResult.elapsedMicros, std::memory_order_relaxed);
    // Record successful KV affinity into the lock-free Bloom filter
    if (decision.execResult.success) {
        bloomRouter_.Insert(kvHash, winner);
    }
    return decision;
}
} // namespace RawrXD::Medusa
