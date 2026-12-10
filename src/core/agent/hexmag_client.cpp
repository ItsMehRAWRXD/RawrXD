#include "core/agent/hexmag_client.hpp"
#include "core/hexmag_control_plane.hpp"

namespace RawrXD::HexMag {

ClientAskResult HexMagClient::ask(const std::string& prompt,
                                  const std::string& context) const {
    ClientAskResult result;
    const AskResult response = askWithAutoStart(prompt, context);
    result.ask.success = response.success;
    result.ask.answer = response.answer;
    result.ask.error = response.error;
    result.ask.needInput = response.needInput;
    result.ask.claimState = response.claimState;
    result.ask.selectedCandidate = response.selectedCandidate;
    result.event.ok = response.success;
    result.event.data = response.answer;
    result.event.error = response.error;
    result.clientSuccess = response.success;
    result.finalAuthority = response.emittedFinal;
    result.trace.id = identity();
    result.trace.diagnostic = response.error;
    result.trace.masmSubmitCalled = response.agentsSpawned != 0;
    if (response.needInput)
        result.trace.events.push_back({HX_EVT_NEED_INPUT, "need_input"});
    if (response.emittedFinal)
        result.trace.events.push_back({HX_EVT_ANSWER_FINAL, "answer.final"});
    return result;
}

} // namespace RawrXD::HexMag
