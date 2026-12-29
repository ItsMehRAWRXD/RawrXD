#include "AdaptiveThroughputLock.hpp"
#include "Deep2GenerationState.hpp"
#include "SequenceExecutionContext.hpp"
#include "KVCacheBank.hpp"
#include <cmath>
#include <thread>
#include <vector>

int main() {
    using rawrxd::adaptive::AdmitNitroBurst;
    using rawrxd::adaptive::NitroBurstRequest;

    const auto four = AdmitNitroBurst({4, 50.0, 150.0, 10000.0});
    if (four.requestedTps != 200.0 || four.grantedTps != 150.0 ||
        std::fabs(four.durationSeconds - (10000.0 / 150.0)) > 1e-9) return 1;
    if (AdmitNitroBurst({8, 50.0, 150.0, 10000.0}).grantedTps != 150.0) return 2;
    if (AdmitNitroBurst({4, 50.0, 0.0, 10000.0}).grantedTps != 0.0) return 3;
    if (AdmitNitroBurst({4, 50.0, -1.0, 10000.0}).grantedTps != 0.0) return 4;
    if (AdmitNitroBurst({0, 50.0, 150.0, 10000.0}).grantedTps != 0.0) return 5;
    if (AdmitNitroBurst({4, -1.0, 150.0, 10000.0}).grantedTps != 0.0) return 6;
    if (AdmitNitroBurst(NitroBurstRequest{4, 50.0, 150.0, 0.0}).grantedTps != 0.0) return 7;
    if (rawrxd::adaptive::EffectiveSharingEfficiency(4, 10.0, 10.0) != 1.0) return 13;
    if (std::fabs(rawrxd::adaptive::EffectiveSharingEfficiency(4, 10.0, 25.0) - 0.5) > 1e-9) return 14;
    if (rawrxd::adaptive::EffectiveSharingEfficiency(1, 10.0, 10.0) != 0.0) return 15;
    if (rawrxd::adaptive::EffectiveSharingEfficiency(4, 0.0, 10.0) != 0.0) return 16;
    const auto regression = rawrxd::adaptive::CalibrateSharing(4, 10.0, 50.0);
    if (regression.rawEfficiency >= 0.0 || regression.boundedEfficiency != 0.0 ||
        regression.measuredSpeedup != 0.2) return 17;
    const auto baseline = rawrxd::adaptive::CalibrateSharing(1, 10.0, 10.0);
    if (!baseline.comparable || baseline.rawEfficiency != 0.0 || baseline.measuredSpeedup != 1.0) return 18;
    const auto stats = rawrxd::adaptive::SummarizeDurations({10.0, 11.0, 9.0, 10.0});
    if (!stats.sufficient || stats.samples != 4 || stats.medianMs != 10.0 || stats.confidence <= 0.0) return 19;
    if (rawrxd::adaptive::SelectGear(100.0, 110.0, 10.0, 20.0, 0.9, 0.8) !=
        rawrxd::adaptive::GearDecision::ShiftUp) return 20;
    if (rawrxd::adaptive::SelectGear(100.0, 101.0, 10.0, 20.0, 0.9, 0.8) !=
        rawrxd::adaptive::GearDecision::Hold) return 21;
    if (rawrxd::adaptive::SelectGear(100.0, 80.0, 10.0, 20.0, 0.9, 0.8) !=
        rawrxd::adaptive::GearDecision::ShiftDown) return 22;
    rawrxd::deep2::SharedSequenceAdmission admission(2);
    if (!admission.admit(1) || !admission.admit(2) || admission.admit(3) || admission.admit(1)) return 23;
    rawrxd::deep2::ResumableSequenceState sequence;
    sequence.sequenceId = 1;
    sequence.modelIdentity = 42;
    sequence.decode.begin(4, 7);
    sequence.tokenHistory.push_back(7);
    sequence.decode.advance(8);
    sequence.tokenHistory.push_back(8);
    if (!sequence.active() || sequence.decode.currentPosition() != 5 ||
        sequence.tokenHistory.size() != 2 || admission.active() != 2) return 24;
    if (!admission.release(1) || !admission.admit(3) || admission.active() != 2) return 25;
    if (!admission.release(2) || !admission.release(3) || admission.active() != 0) return 26;
    rawrxd::deep2::ResumableSequenceState contextState;
    contextState.sequenceId = 7;
    rawrxd::deep2::SequenceExecutionContext context;
    context.sequenceId = 7;
    context.state = &contextState;
    if (context.position() != 0 || context.valid()) return 27;
    auto source = std::make_unique<Deep2::KVCache>();
    if (!source->initialize({1, 16, 1, 4, 1})) return 28;
    Deep2::KVCacheBank bank(1, source->memoryUsed() + 1);
    const auto adopted = bank.adopt(source);
    if (!adopted.valid() || source || !bank.get(adopted)) return 29;
    if (bank.release(adopted) == false || bank.release(adopted)) return 30;
    auto rejected = std::make_unique<Deep2::KVCache>();
    if (!rejected->initialize({1, 16, 1, 4, 1})) return 31;
    Deep2::KVCacheBank tooSmall(1, rejected->memoryUsed() - 1);
    if (tooSmall.adopt(rejected).valid() || !rejected) return 32;
    for (int workers : {1, 2, 4, 8, 16, 32}) {
        rawrxd::adaptive::NitroReservationLedger ledger(std::chrono::seconds(1));
        ledger.UpdateTelemetry(8.0);
        std::vector<std::thread> threads;
        std::vector<uint64_t> ids(static_cast<size_t>(workers));
        for (int i = 0; i < workers; ++i) threads.emplace_back([&, i] {
            ids[static_cast<size_t>(i)] = ledger.Reserve(1.0);
        });
        for (auto& thread : threads) thread.join();
        double reserved = ledger.ReservedCapacity();
        if (reserved > 8.0) return 8;
        for (auto id : ids) if (id) {
            if (!ledger.Consume(id, 1.0) || !ledger.Release(id)) return 9;
        }
        if (ledger.ReservedCapacity() != 0.0) return 10;
    }
    rawrxd::adaptive::NitroReservationLedger ledger(std::chrono::milliseconds(1));
    ledger.UpdateTelemetry(4.0);
    const auto id = ledger.Reserve(3.0);
    if (!id || !ledger.Consume(id, 2.0) || !ledger.Release(id, rawrxd::adaptive::NitroReservationLedger::State::Cancelled)) return 11;
    ledger.UpdateTelemetry(1.0);
    const auto stale = ledger.Reserve(1.0, std::chrono::steady_clock::now() - std::chrono::seconds(1));
    if (stale != 0) return 12;
    return 0;
}
