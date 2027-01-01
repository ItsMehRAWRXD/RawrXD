#pragma once

// Native RawrXD provider selector.
// Genesis Standalone is the default and never calls external providers.
// RawrXD Hybrid is explicit and fail-closed: missing, unauthenticated, or
// over-limit providers are listed with their real status and cannot run.

#include <string>
#include <vector>

namespace rawrxd {
namespace providers {

enum class Mode {
    GenesisStandalone = 0,
    Hybrid = 1
};

enum class ProviderId {
    Genesis = 0,
    CursorCli,
    CodexCli,
    OllamaLocal,
    OllamaCloud,
    Deep2,
    Strata,
    Count
};

enum class Status {
    Ready = 0,
    Missing,
    Unauthenticated,
    OverLimit,
    Unavailable
};

struct Probe {
    ProviderId id = ProviderId::Genesis;
    Status status = Status::Missing;
    std::string identity;
    std::string detail;
    std::string endpoint;
    bool costKnown = false;
    std::string cost;
    std::string credits;
};

struct CatalogRow {
    ProviderId provider = ProviderId::Genesis;
    Status status = Status::Missing;
    std::string breadcrumb;
    std::string identifier;
    bool ollamaModel = false;
};

struct AdmitResult {
    bool admitted = false;
    ProviderId provider = ProviderId::Genesis;
    Status status = Status::Missing;
    std::string requestId;
    std::string reason;
};

struct RequestRecord {
    std::string requestId;
    Mode mode = Mode::GenesisStandalone;
    ProviderId provider = ProviderId::Genesis;
    std::string identity;
    bool costKnown = false;
    std::string cost;
    std::string credits;
    bool genesisReconstructedLater = false;
    bool admitted = false;
    std::string outcome;
};

Mode currentMode();
void setMode(Mode mode);
bool hybridActive();
ProviderId selectedProvider();
void setSelectedProvider(ProviderId id);
void setSelectedIdentifier(const std::string& identifier);
// CREDIT_SPEND_AUTHORIZED=0: paid cloud generate remains withheld.
const std::string& selectedIdentifier();

const char* modeName(Mode mode);
const char* providerName(ProviderId id);
const char* statusName(Status status);

Probe probe(ProviderId id);
std::vector<Probe> probeAll();
std::vector<CatalogRow> catalogForCurrentMode();

AdmitResult admit(ProviderId id);
AdmitResult admitSelected();
void record(const RequestRecord& rec);
void markGenesisReconstructed(const std::string& requestId);
const std::vector<RequestRecord>& requestLog();
std::string nextRequestId();
std::string formatCatalogLine(const CatalogRow& row);
std::string formatProbeLine(const Probe& probe);

// Hybrid CLI execution uses the official installed binary only.
// Returns false and a fail-closed reason when the CLI cannot run.
bool runOfficialCli(ProviderId id, const std::string& prompt, std::string& output, std::string& error);

}  // namespace providers
}  // namespace rawrxd
