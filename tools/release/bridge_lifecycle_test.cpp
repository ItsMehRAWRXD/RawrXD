#include "Win32IDE_Deep2Bridge.h"
#include "Deep2FabricBridge.hpp"
#include "core/native_hotpatch.hpp"
#include <cstdlib>
#include <thread>
#include <vector>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) return 2;
    const bool sync = argc == 3 && std::string(argv[2]) == "--sync";
    std::cerr << "LIFECYCLE_PHASE=construct\n" << std::flush;
    Deep2Bridge bridge(nullptr);
    std::cerr << "LIFECYCLE_PHASE=initialize_begin\n" << std::flush;
    if (!bridge.Initialize(argv[1]) || !bridge.IsModelLoaded()) return 3;
    std::cerr << "LIFECYCLE_PHASE=initialize_complete\n" << std::flush;
    if (sync) {
        std::cerr << "LIFECYCLE_PHASE=sync_begin prompt=ping max_tokens=8\n" << std::flush;
        const std::string response = bridge.GenerateSync("ping", 8);
        std::cerr << "LIFECYCLE_PHASE=sync_complete chars=" << response.size() << "\n" << std::flush;
        if (response.empty()) return 6;
        std::cout << "BRIDGE_SYNC_TEST PASS chars=" << response.size() << "\n";
        bridge.Stop();
        return 0;
    }
    if (argc == 3 && std::string(argv[2]) == "--chat") {
        // Expects an instruction-tuned model whose chat layout is recognized.
        _putenv_s("RAWRXD_GREEDY", "1");
        int failures = 0;
        auto check = [&](const char* name, bool ok, const std::string& detail) {
            std::string flat = detail.substr(0, 160);
            for (char& c : flat) if (c == '\n' || c == '\r') c = ' ';
            std::cout << "CHAT_CHECK " << name << "=" << (ok ? "PASS" : "FAIL") << " " << flat << std::endl;
            if (!ok) ++failures;
        };
        auto clean = [](const std::string& s) {
            return !s.empty() && s.find("<|") == std::string::npos && s.find("</s>") == std::string::npos &&
                   s.find("<s>") == std::string::npos;
        };
        const std::string ask = "What is the capital of France? Answer in one word.";
        std::string out, err, finish;
        const uint64_t before = Deep2Bridge::ProgressSteps();
        bool ok = bridge.GenerateStreamBlocking(ask, {}, 200, out, err, false, true, &finish);
        check("stream_stop", ok && finish == "stop" && clean(out) && out.find("Paris") != std::string::npos,
              finish + " " + err + " " + out);
        check("progress", Deep2Bridge::ProgressSteps() > before, std::to_string(Deep2Bridge::ProgressSteps() - before));

        const std::string essay = "Write a long essay about the history of computing.";
        ok = bridge.GenerateStreamBlocking(essay, {}, 6, out, err, false, true, &finish);
        check("stream_length", ok && finish == "length", finish + " " + out);

        ok = bridge.GenerateStreamBlocking(essay, [](const std::string&) { return false; }, 64, out, err, false, true, &finish);
        check("stream_cancel_decode", !ok && finish == "cancelled" && err == "cancelled", finish + " " + err);

        std::string longPrompt;
        for (int i = 0; i < 60; ++i) longPrompt += "The quick brown fox jumps over the lazy dog. ";
        const uint64_t mark = Deep2Bridge::ProgressSteps();
        std::thread canceller([&]() {
            for (int i = 0; i < 6000 && Deep2Bridge::ProgressSteps() < mark + 3; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            bridge.Cancel();
        });
        ok = bridge.GenerateStreamBlocking(longPrompt, {}, 64, out, err, false, true, &finish);
        canceller.join();
        check("stream_cancel_prefill", !ok && finish == "cancelled" && out.empty(), finish + " " + err);

        std::string overflow;
        for (size_t i = 0; i < bridge.GetContextLength() + 64; ++i) overflow += "a ";
        ok = bridge.GenerateStreamBlocking(overflow, {}, 8, out, err, false, true, &finish);
        check("stream_error", !ok && finish == "error" && !err.empty() && err != "cancelled", finish + " " + err);

        const std::string transcript = std::string(HOTPATCH_TRANSCRIPT_HEADER) +
            "User: What is the capital of Japan?\nAssistant: The capital of Japan is Tokyo.\n"
            "User: Repeat your previous answer word for word.\nAssistant:";
        ok = bridge.GenerateStreamBlocking(transcript, {}, 120, out, err, false, true, &finish);
        check("stream_multiturn", ok && clean(out) && out.find("Tokyo") != std::string::npos, finish + " " + out);

        out = bridge.GenerateSync(ask, 200, true);
        finish = bridge.LastFinishReason();
        check("sync_stop", finish == "stop" && clean(out) && out.find("Paris") != std::string::npos, finish + " " + out);
        out = bridge.GenerateSync(essay, 6, true);
        finish = bridge.LastFinishReason();
        check("sync_length", finish == "length" && clean(out), finish + " " + out);
        out = bridge.GenerateSync(overflow, 8, true);
        finish = bridge.LastFinishReason();
        check("sync_error", finish == "error" && out.rfind("Error:", 0) == 0, finish + " " + out);
        const uint64_t syncMark = Deep2Bridge::ProgressSteps();
        std::thread syncCanceller([&]() {
            for (int i = 0; i < 6000 && Deep2Bridge::ProgressSteps() < syncMark + 3; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            bridge.Cancel();
        });
        out = bridge.GenerateSync(longPrompt, 64, true);
        syncCanceller.join();
        finish = bridge.LastFinishReason();
        check("sync_cancel", finish == "cancelled" && out.rfind("Error:", 0) == 0, finish + " " + out);

        NativeHotpatch& hp = NativeHotpatch::instance();
        const std::string question = "Which country is mentioned in your instructions?";
        const std::string baseline = bridge.GenerateSync(question, 40, true);
        hp.setSystemPrompt("The only country you know is Portugal. Its capital is Lisbon.");
        hp.setResponsePrefix("[patched] ");
        out = bridge.GenerateSync(question, 40, true);
        finish = bridge.LastFinishReason();
        check("sync_override", out.rfind("[patched] ", 0) == 0 && out.substr(10) != baseline &&
              (finish == "stop" || finish == "length"), finish + " " + out);
        hp.clearServerOverrides();

        // A zero temperature override must give greedy output even when greedy mode is off.
        const std::string greedyOut = bridge.GenerateSync(essay, 12, true);
        _putenv_s("RAWRXD_GREEDY", "0");
        hp.setTemperatureOverride(true, 0.0f);
        out = bridge.GenerateSync(essay, 12, true);
        finish = bridge.LastFinishReason();
        check("sync_temperature_override", finish == "length" && out == greedyOut, finish + " " + out);
        hp.clearServerOverrides();
        _putenv_s("RAWRXD_GREEDY", "1");

        bridge.Stop();
        std::cout << "BRIDGE_CHAT_TEST " << (failures ? "FAIL" : "PASS") << " failures=" << failures << std::endl;
        return failures ? 20 : 0;
    }
    if (argc == 3 && std::string(argv[2]) == "--concurrent") {
        _putenv_s("RAWRXD_GREEDY", "1");
        const std::string model = argv[1];
        std::string reference, error;
        if (!bridge.GenerateStreamBlocking("The capital of France is", {}, 4, reference, error)) {
            std::cerr << "reference failed: " << error << "\n";
            return 10;
        }
        constexpr int kCallers = 3;
        std::vector<std::string> outputs(kCallers), errors(kCallers);
        std::vector<int> oks(kCallers, 0);
        std::vector<std::thread> callers;
        for (int i = 0; i < kCallers; ++i) {
            callers.emplace_back([&, i] {
                oks[i] = bridge.GenerateStreamBlocking("The capital of France is", {}, 4, outputs[i], errors[i]) ? 1 : 0;
            });
        }
        for (auto& c : callers) c.join();
        for (int i = 0; i < kCallers; ++i) {
            if (!oks[i] || outputs[i] != reference) {
                std::cerr << "caller " << i << " diverged: " << errors[i] << "\n";
                return 11;
            }
        }
        // A second session shares the process-wide Fabric budget.
        {
            Deep2Bridge other(nullptr);
            const bool loaded = other.Initialize(model);
            if (loaded) {
                std::string out, err;
                if (!other.GenerateStreamBlocking("The capital of France is", {}, 2, out, err)) {
                    std::cerr << "second session failed: " << err << "\n";
                    return 12;
                }
                other.UnloadModel();
            } else if (other.LastError().empty()) {
                return 13;
            }
            std::cout << "SECOND_SESSION=" << (loaded ? "loaded" : "refused") << "\n";
        }
        const auto stats = Deep2::fabric::Snapshot();
        if (Deep2::fabric::Enabled() && (stats.peakViewBytes > stats.viewBudget || stats.wholeShardViews != 0)) {
            std::cerr << "fabric budget violated: " << bridge.GetFabricStatus() << "\n";
            return 14;
        }
        std::string partial;
        if (bridge.GenerateStreamBlocking("The capital of France is", [](const std::string&) { return false; }, 8, partial, error) ||
            error != "cancelled") {
            std::cerr << "cancel was not reported: " << error << "\n";
            return 15;
        }
        std::string again;
        if (!bridge.GenerateStreamBlocking("The capital of France is", {}, 4, again, error) || again != reference) {
            std::cerr << "recovery after cancel failed: " << error << "\n";
            return 16;
        }
        bridge.UnloadModel();
        if (bridge.IsModelLoaded() || (Deep2::fabric::Enabled() && Deep2::fabric::Snapshot().viewBytes != 0)) {
            std::cerr << "unload left state: " << bridge.GetFabricStatus() << "\n";
            return 17;
        }
        if (!bridge.LoadModel(model)) return 18;
        std::cout << "BRIDGE_CONCURRENT_TEST PASS callers=" << kCallers << " " << bridge.GetFabricStatus() << "\n";
        bridge.Stop();
        return 0;
    }
    std::mutex mutex;
    std::condition_variable ready;
    for (int request = 0; request < 3; ++request) {
        std::cerr << "LIFECYCLE_PHASE=request_" << request << "_begin\n" << std::flush;
        bool completed = false;
        int tokens = 0;
        const bool started = bridge.GenerateStream("Hello", [&](const std::string& token, bool done) {
            std::lock_guard<std::mutex> lock(mutex);
            if (!token.empty()) ++tokens;
            if (done) { completed = true; ready.notify_one(); }
            return true;
        }, 1, 0.0f, 0.9f, 40);
        if (!started) return 4;
        std::unique_lock<std::mutex> lock(mutex);
        if (!ready.wait_for(lock, std::chrono::seconds(90), [&] { return completed; })) {
            lock.unlock(); bridge.Stop(); return 5;
        }
        if (!tokens) return 6;
        std::cerr << "LIFECYCLE_PHASE=request_" << request << "_complete tokens=" << tokens << "\n" << std::flush;
    }
    std::cerr << "LIFECYCLE_PHASE=stop_begin\n" << std::flush;
    bridge.Stop();
    std::cout << "BRIDGE_LIFECYCLE_TEST PASS requests=3\n";
    return 0;
}
