// net/NetworkSession.hpp
//
// Authoritative race server: input replication, prediction and
// reconciliation, interpolation, lag compensation, reconnect and
// spectator support.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "track/track_data.h"

namespace kartgib {

class KartState;

class NetworkSession {
public:
    // Authoritative race server: input replication, prediction and
    // reconciliation, interpolation, lag compensation, reconnect and
    // spectator support.

    bool Connect(const std::string& address, uint16_t port);  // Connect to the race server
    void SendInput(uint32_t kart_id, const KartState::InputState& input);  // Send local input to the server
    void Poll(float delta);  // Receive and apply remote state
    void Resimulate(uint32_t kart_id, uint32_t from_frame);  // Reconcile a predicted kart against the authoritative state
};

} // namespace kartgib
