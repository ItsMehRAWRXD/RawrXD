// ============================================================================
// deep2_openai_server_main.cpp
// Standalone executable: Deep2 OpenAI-compatible local model server
//
// Usage:
//   deep2_server.exe --model F:\models\qwen2.5-coder-32b-q4_k_m.gguf [--port 11436]
//
// Environment:
//   DEEP2_MODEL_PATH    default model to load
//   DEEP2_SERVER_PORT   default port (default 11436)
//   DEEP2_MAX_SEQ_LEN   context window size (default 4096)
// ============================================================================

#include "deep2_openai_server.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <csignal>
#include <cstdlib>
#include <thread>
#include <chrono>
#ifdef _WIN32
#include <windows.h>
#endif

// Product floor env (same contract as lavapath/ProductStreamerPrep host floor).
// Tip GPU forward greedily EOS-collapses TinyLlama chat → empty message.content.
static void ApplyOpenAiHostDecodeFloor() {
#ifdef _WIN32
    auto sete = [](const char* k, const char* v) { _putenv_s(k, v); };
#else
    auto sete = [](const char* k, const char* v) { setenv(k, v, 1); };
#endif
    const char* allowGpu = std::getenv("RAWRXD_ALLOW_GPU");
    if (allowGpu && allowGpu[0] == '1') {
        std::fprintf(stderr,
                     "[server] RAWRXD_ALLOW_GPU=1 — skipping HOST_DECODE floor "
                     "(GPU path may EOS-collapse; PROMOTE=0)\n");
        return;
    }
    sete("RAWRXD_HOST_DECODE", "1");
    sete("DEEP2_DUALSTICK_ARM", "0");
    sete("DEEP2_GPU_POLICY", "CPU");
    sete("DEEP2_GPU_FWD", "0");
    sete("RAWRXD_GPU_FWD", "0");
    sete("DEEP2_LIVE_PATH", "0");
    sete("RAWRXD_LIVE_PATH", "0");
    sete("DEEP2_LIVE_POLICY", "OFF");
    sete("DEEP2_LIVE_MECH", "none");
    sete("DEEP2_MARS", "0");
    sete("DEEP2_MINIMAL_ENHANCE", "1");
    std::fprintf(stderr,
                 "[server] PRODUCT_HOST_DECODE_FLOOR=1 DUALSTICK_ARM=0 "
                 "GPU_POLICY=CPU WHY=EOS_COLLAPSE_ON_GPU_FORWARD\n");
}

static Deep2::OpenAIServer* g_server = nullptr;

static void signalHandler(int sig) {
    std::fprintf(stderr, "\n[server] Caught signal %d, shutting down...\n", sig);
    if (g_server) g_server->stop();
}

#ifdef _WIN32
static LONG WINAPI UnhandledExceptionFilterFunc(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    fprintf(stderr, "D2LOAD_UNHANDLED_EXCEPTION=1\n");
    fprintf(stderr, "EXCEPTION_CODE=0x%08X\n", (unsigned int)code);
    fprintf(stderr, "EXCEPTION_ADDRESS=%p\n", ep->ExceptionRecord->ExceptionAddress);
    fprintf(stderr, "THREAD_ID=%lu\n", GetCurrentThreadId());
    if (code == 0xC0000005) {
        fprintf(stderr, "ACCESS_VIOLATION=1\n");
    }
    fflush(stderr);
    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

static void printUsage(const char* prog) {
    std::fprintf(stderr,
        "Deep2 OpenAI-Compatible Local Model Server\n"
        "\n"
        "Usage: %s [options]\n"
        "\n"
        "Options:\n"
        "  --model <path>    Path to GGUF model file (required)\n"
        "  --port  <n>       HTTP port (default: 11436)\n"
        "  --threads <n>    CPU thread count (default: auto)\n"
        "  --vulkan          Enable Vulkan GPU acceleration (verified at load)\n"
        "  --cpu             Force CPU-only (default when --vulkan is omitted)\n"
        "  --help            Show this message\n"
        "\n"
        "Environment:\n"
        "  DEEP2_MODEL_PATH  Default model path\n"
        "  DEEP2_SERVER_PORT Default port\n"
        "\n"
        "Examples:\n"
        "  %s --model F:\\\\models\\\\Qwen2.5-Coder-32B-Q4_K_M.gguf\n"
        "  %s --model C:\\\\models\\\\model.gguf --port 8080 --vulkan\n",
        prog, prog, prog);
}

extern "C" const char* Deep2_EngineBuildStamp();

int main(int argc, char** argv) {
    const char* prog = (argc > 0) ? argv[0] : "deep2_server";
    // P0 provenance: build identity in the startup output so a run can be
    // matched to the exact binary (stale-executable detection).
    std::fprintf(stderr, "[server] build=%s %s exe=%s engine=%s\n", __DATE__,
                 __TIME__, prog, Deep2_EngineBuildStamp());
    std::fflush(stderr);

    std::string modelPath;
    uint16_t    port = 11436;
    bool        vulkan = false;
    bool        cpu = false;
    int         numThreads = 0;

    // Environment defaults
    if (const char* envModel = std::getenv("DEEP2_MODEL_PATH")) {
        modelPath = envModel;
    }
    if (const char* envPort = std::getenv("DEEP2_SERVER_PORT")) {
        port = static_cast<uint16_t>(std::atoi(envPort));
    }

    // Parse args
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            modelPath = argv[++i];
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            numThreads = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--vulkan") == 0) {
            vulkan = true;
        } else if (std::strcmp(argv[i], "--cpu") == 0) {
            cpu = true;
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            printUsage(prog);
            return 0;
        } else {
            std::fprintf(stderr, "[server] Unknown option: %s\n", argv[i]);
            printUsage(prog);
            return 1;
        }
    }

    if (modelPath.empty()) {
        std::fprintf(stderr, "[server] ERROR: --model is required\n");
        printUsage(prog);
        return 1;
    }

    if (cpu && vulkan) {
        std::fprintf(stderr,
            "[server] ERROR: --cpu and --vulkan are mutually exclusive\n");
        return 1;
    }

    std::fprintf(stderr,
        "=============================================\n"
        "  Deep2 OpenAI-Compatible Local Model Server\n"
        "=============================================\n");

    // Resolve device policy BEFORE model open so the engine selects the GPU
    // during loadModel (enabling Vulkan after load is too late — the engine has
    // already chosen CPU_NATIVE). Default (no explicit GPU request) keeps the
    // conservative CPU host-decode floor (Tip GPU forward can greedily EOS-collapse
    // chat to EOS-only). An explicit --vulkan honors the GPU request via the
    // documented RAWRXD_ALLOW_GPU escape hatch; the floor then becomes a no-op.
    // This does NOT remove the conservative default for normal invocations.
    if (vulkan) {
#ifdef _WIN32
        _putenv_s("RAWRXD_ALLOW_GPU", "1");
#else
        setenv("RAWRXD_ALLOW_GPU", "1", 1);
#endif
        std::fprintf(stderr,
            "[server] --vulkan: explicit GPU request; bypassing CPU host-decode floor\n");
    }
    ApplyOpenAiHostDecodeFloor();

    fprintf(stderr, "D2LOAD_S00_SERVER_LOAD_ENTER\n"); fflush(stderr);
    fprintf(stderr, "D2LOAD_S01_ENGINE_EXISTS\n"); fflush(stderr);
    Deep2::OpenAIServer server;
    fprintf(stderr, "D2LOAD_S02_ENGINE_CREATE_ENTER\n"); fflush(stderr);
    g_server = &server;
    fprintf(stderr, "D2LOAD_S03_ENGINE_CREATE_PASS\n"); fflush(stderr);

    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);

    // Apply the device policy to the engine BEFORE loadModel so device selection
    // happens with Vulkan enabled. (enableVulkan after load is too late: the
    // engine already picked CPU_NATIVE during load, so --vulkan was a no-op.)
    if (vulkan) {
        server.engine().enableVulkan(true);
        std::fprintf(stderr,
            "[server] enableVulkan(true) applied BEFORE loadModel\n");
    }

    // Load model
    std::fprintf(stderr, "[server] Loading model: %s\n", modelPath.c_str());
    fprintf(stderr, "D2LOAD_S04_ENGINE_LOAD_ENTER\n"); fflush(stderr);
    bool ok = server.loadModel(modelPath);
    fprintf(stderr, "D2LOAD_S05_ENGINE_LOAD_RETURN ok=%d\n", ok ? 1 : 0); fflush(stderr);
    if (!ok) {
        fprintf(stderr, "D2LOAD_S06_MODEL_LOAD_RETURNED_FALSE\n"); fflush(stderr);
        std::fprintf(stderr, "[server] FATAL: Could not load model.\n");
        return 1;
    }
    fprintf(stderr, "D2LOAD_S06_MODEL_LOAD_PASS\n"); fflush(stderr);

    // Verify the ACTUAL backend when GPU was explicitly requested.
    // Fail closed: never silently serve on CPU when --vulkan was asked for.
    if (vulkan) {
        Deep2::Deep2Engine& eng = server.engine();
        const unsigned ndev = eng.vulkanDeviceCount();
        std::fprintf(stderr,
            "[server] GPU_VERIFY requested=1 vulkanEnabled=%d vulkanInitialized=%d devices=%u\n",
            (int)eng.isVulkanEnabled(), (int)eng.isVulkanInitialized(), ndev);
        if (ndev == 0) {
            std::fprintf(stderr,
                "[server] FATAL: GPU_INIT_FAILED - --vulkan requested but no Vulkan "
                "device was opened; refusing silent CPU fallback (fail-closed).\n");
            return 1;
        }
        std::fprintf(stderr,
            "[server] Vulkan GPU acceleration verified: %u device(s) opened.\n", ndev);
    }

    // Set thread count
    if (numThreads > 0) {
        // Note: engine config already applied in loadModel; this would require re-init
        // For now just log it
        std::fprintf(stderr, "[server] Thread count override requested: %d\n", numThreads);
    }

    // Logging callback
    server.setRequestLogCallback([](const std::string& method,
                                    const std::string& path,
                                    int statusCode,
                                    double elapsedMs) {
        std::fprintf(stderr, "[%s %s] %d  %.2f ms\n",
                     method.c_str(), path.c_str(), statusCode, elapsedMs);
    });

    // Start server
    fprintf(stderr, "D2LOAD_S07_LISTEN_ENTER port=%u\n", (unsigned int)port); fflush(stderr);
    if (!server.run(port)) {
        fprintf(stderr, "D2LOAD_S08_LISTEN_FAIL\n"); fflush(stderr);
        std::fprintf(stderr, "[server] FATAL: Could not start server on port %d\n", port);
        return 1;
    }
    fprintf(stderr, "D2LOAD_S08_LISTEN_PASS\n"); fflush(stderr);

    std::fprintf(stderr,
        "[server] Ready.   Endpoint: http://127.0.0.1:%d/v1/chat/completions\n"
        "[server] Press Ctrl+C to stop.\n",
        port);

    // Block until stopped
    while (server.isRunning()) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    std::fprintf(stderr, "[server] Shutdown complete.\n");
    return 0;
}
