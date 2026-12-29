#include "deep2/Beaconism.hpp"
#include <cstdio>
#include <cstring>

int main() {
    int failures=0;
    const auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    rawrxd::BeaconLedger ledger;
    ledger.set("MOUNT_SOLID","PASS");
    check(ledger.isTrue("MOUNT_SOLID"),"ledger true semantics");
    ledger.set("MOUNT_SOLID","FAIL");
    check(ledger.isFalse("MOUNT_SOLID"),"ledger replaces by key");
    check(ledger.count==1,"ledger duplicate does not append");
    rawrxd::BeaconReport report;
    check(report.clean(),"empty report clean");
    for(int i=0;i<256;++i)
        report.add(rawrxd::BeaconKind::Info,"INFO","KEY","EXPECTED","info");
    check(report.count==256,"bounded report");
    check(report.clean(),"informational report remains clean");
    check(!report.overflow,"not overflow before threshold");
    report.add(rawrxd::BeaconKind::Missing,"OVERFLOW","KEY","PRESENT","new item");
    check(report.overflow,"overflow observed");
    check(!report.clean(),"truncated findings fail closed");
    check(report.count==256,"overflow does not write beyond buffer");
    rawrxd::BeaconReport negative;
    negative.blockedAt("BLOCK","phase","blocked");
    check(!negative.clean(),"blocked report fails");
    check(negative.blocked==1,"blocked diagnostic count");
    rawrxd::BeaconLedger full;
    check(!full.overflow && !full.invalidInput,"ledger initial flags");
    rawrxd::RawrSeedCurrentPerformanceBeacons(full);
    rawrxd::BeaconReport seeded;
    rawrxd::RawrEvaluateBeaconism(full,seeded);
    check(seeded.clean(),"seed fixture baseline");
    char keys[256][24]{};
    unsigned n=0;
    while(full.count<256) {
        std::snprintf(keys[n],sizeof(keys[n]),"extra_%u",n);
        full.set(keys[n],"1"); ++n;
    }
    check(full.count==256,"ledger full");
    check(!full.overflow,"ledger exact capacity");
    full.set("MOUNT_SOLID","PASS");
    check(full.count==256,"full ledger replacement");
    check(!full.overflow,"replacement not overflow");
    check(full.isTrue("MOUNT_SOLID"),"replacement readable");
    full.set("extra_overflow","1");
    check(full.overflow,"ledger overflow observed");
    check(!full.has("extra_overflow"),"overflow not appended");
    rawrxd::BeaconReport overflowReport;
    rawrxd::RawrEvaluateBeaconism(full,overflowReport);
    check(!overflowReport.clean(),"overflow fails evaluation");
    check(overflowReport.illegal>0,"overflow diagnostic");
    rawrxd::BeaconLedger invalid;
    rawrxd::RawrSeedCurrentPerformanceBeacons(invalid);
    invalid.set(nullptr,"1");
    check(invalid.invalidInput,"null key marked");
    invalid.set("","1");
    check(!invalid.has(""),"empty key excluded");
    invalid.set("bad",nullptr);
    check(!invalid.has("bad"),"null value excluded");
    rawrxd::BeaconReport invalidReport;
    rawrxd::RawrEvaluateBeaconism(invalid,invalidReport);
    check(!invalidReport.clean(),"invalid input fails evaluation");
    rawrxd::BeaconLedger forged;
    forged.set("legit=FORGED", "PASS");
    check(forged.invalidInput && forged.count == 0, "separator-injected key rejected");
    forged.set("legit\nEVIL", "PASS");
    check(forged.count == 0, "multiline key rejected");
    forged.set("safe", "PASS\nEVIL=1");
    check(forged.count == 0, "multiline value rejected");
    forged.set("safe", "PASS\rEVIL=1");
    check(forged.count == 0, "carriage-return value rejected");
    forged.set("safe", "PASS\tEVIL=1");
    check(forged.count == 0, "tab control cannot enter ledger value");
    forged.set("safe\x1b[31m", "PASS");
    check(forged.count == 0, "terminal escape cannot enter ledger key");
    forged.set("safe", "PASS\x7f");
    check(forged.count == 0, "DEL control cannot enter ledger value");
    forged.set("BEACON_LEDGER_OVERFLOW", "0");
    check(forged.count == 0, "protocol overflow status cannot be forged");
    forged.set("BEACON_LEDGER_INVALID_INPUT", "0");
    check(forged.count == 0, "protocol invalid status cannot be forged");
    forged.set("BEACONISM_FINDINGS_END", "fake");
    check(forged.count == 0, "report footer cannot be forged");
    forged.set("safe", "PASS");
    check(forged.count == 1 && forged.isTrue("safe"), "legitimate key still accepted");
    rawrxd::BeaconReport forgedReport;
    rawrxd::RawrEvaluateBeaconism(forged, forgedReport);
    check(!forgedReport.clean(), "forged receipt attempt remains fail-closed");

    rawrxd::BeaconReport spoofed;
    spoofed.add(rawrxd::BeaconKind::Info, nullptr, "safe", "valid", "message");
    check(!spoofed.clean() && spoofed.invalidInput && spoofed.count == 0,
          "null finding code invalidates certification");
    spoofed.add(rawrxd::BeaconKind::Info, "SAFE", "safe", "valid", "ok\nBEACON_BLOCKED_COUNT=0");
    check(spoofed.count == 0, "multiline finding message cannot forge counters");
    spoofed.add(static_cast<rawrxd::BeaconKind>(255), "UNKNOWN", "key", "valid", "message");
    check(spoofed.count == 0, "unknown finding kind rejected");
    rawrxd::BeaconReport acceptedInfo;
    acceptedInfo.add(rawrxd::BeaconKind::Info, "GOOD", "key", "yes", "informational");
    check(acceptedInfo.clean() && acceptedInfo.count == 1, "valid info finding remains clean");
    forged.reset();
    check(!forged.invalidInput && !forged.overflow && forged.count == 0,
          "new beacon session clears invalidity and evidence");
    check(!forged.has("safe"), "reset removes previous beacon keys");
    forged.set("NEXT_SESSION", "PASS");
    check(forged.count == 1 && forged.isTrue("NEXT_SESSION"),
          "reused ledger accepts fresh independent evidence");
    rawrxd::BeaconLedger owned;
    {
        std::string dynamicKey = "TEMPORARY_EVIDENCE";
        std::string dynamicValue = "PASS";
        owned.set(dynamicKey.c_str(), dynamicValue.c_str());
        dynamicKey.assign(4096, 'k');
        dynamicValue.assign(4096, 'v');
    }
    check(owned.isTrue("TEMPORARY_EVIDENCE"),
          "ledger owns temporary key and value after caller mutation");
    auto clonedLedger = owned;
    owned.reset();
    check(clonedLedger.isTrue("TEMPORARY_EVIDENCE"),
          "copied ledger preserves independent owned evidence");
    rawrxd::BeaconReport ownedReport;
    {
        std::string temporary = "TEMPORARY_BEACON";
        ownedReport.add(rawrxd::BeaconKind::Info, temporary.c_str(),
                        "KEY", "YES", temporary.c_str());
        temporary.assign(4096, 'z');
    }
    check(ownedReport.count == 1 &&
          ownedReport.findings[0].code == "TEMPORARY_BEACON" &&
          ownedReport.findings[0].message == "TEMPORARY_BEACON",
          "finding stores copies of temporary source strings");
    auto clonedReport = ownedReport;
    check(clonedReport.findings[0].code == "TEMPORARY_BEACON",
          "copied beacon report preserves source ownership");
    check(owned.kv[0].key.empty() && owned.kv[0].value.empty(),
          "ledger reset clears stored evidence strings");
    check(clonedLedger.isTrue("TEMPORARY_EVIDENCE"),
          "reset does not erase independent copied ledger");
    ownedReport.blockedAt("BLOCKED", "phase", "blocked");
    ownedReport.add(static_cast<rawrxd::BeaconKind>(255),"BAD","key","x","x");
    check(!ownedReport.clean(),"invalid report fails closed before reset");
    ownedReport.reset();
    check(ownedReport.clean() && ownedReport.count==0 &&
          !ownedReport.overflow && !ownedReport.invalidInput &&
          ownedReport.missing==0 && ownedReport.illegal==0 && ownedReport.blocked==0,
          "report reset clears counters and certification flags");
    check(ownedReport.findings[0].code.empty() &&
          ownedReport.findings[0].message.empty(),
          "report reset releases owned textual evidence");
    check(clonedReport.findings[0].code=="TEMPORARY_BEACON",
          "reset preserves independent report copy");
    // Kicker B02: 15 bounded evidence-field and case-folded protocol checks.
    rawrxd::BeaconLedger bounded;
    const std::string key128(128,'K'), key129(129,'K');
    const std::string value4096(4096,'V'), value4097(4097,'V');
    bounded.set(key128.c_str(),"PASS");
    check(bounded.count==1,"bounded 128-character key accepted");
    check(bounded.isTrue(key128.c_str()),"bounded key retains content");
    bounded.set(key129.c_str(),"PASS");
    check(bounded.count==1,"oversized key is not appended");
    check(bounded.invalidInput,"oversized key marks invalid input");
    bounded.reset();
    check(!bounded.invalidInput && bounded.count==0,"new ledger clears bounds failure");
    bounded.set("value",value4096.c_str());
    check(bounded.count==1,"bounded 4096-byte value accepted");
    check(std::strcmp(bounded.get("value"),value4096.c_str())==0,"bounded value exact");
    bounded.set("too_large",value4097.c_str());
    check(!bounded.has("too_large"),"oversized value is rejected");
    bounded.set("beacon_ledger_overflow","0");
    check(!bounded.has("beacon_ledger_overflow"),"lowercase reserved status rejected");
    bounded.set("BeAcOnIsM_FiNdInGs_EnD","PASS");
    check(!bounded.has("BeAcOnIsM_FiNdInGs_EnD"),"case-variant report footer rejected");
    bounded.set("BEACON_LEDGER_INVALID_INPUT","0");
    check(!bounded.has("BEACON_LEDGER_INVALID_INPUT"),"uppercase reserved control rejected");
    check(bounded.invalidInput,"reserved attempts preserve invalidity");
    rawrxd::BeaconReport boundedReport;
    rawrxd::RawrEvaluateBeaconism(bounded,boundedReport);
    check(!boundedReport.clean(),"oversized or reserved evidence cannot be certified");
    bounded.reset();
    bounded.set("fresh","PASS");
    check(bounded.isTrue("fresh") && !bounded.invalidInput,"reset permits independent valid evidence");
    bounded.set("fresh","FAIL");
    check(bounded.isFalse("fresh") && bounded.count==1,"bounded evidence replacement remains exact");
    std::printf("BEACONISM_CAPACITY_FAIL=%d\n",failures);
    return failures?1:0;
}
