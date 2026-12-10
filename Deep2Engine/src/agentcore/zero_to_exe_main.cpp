// Command line front end for the zero-to-EXE pipeline.
//
// Usage:
//   rawrxd-zero-to-exe --prompt "Build a ..." --out <dir> [--model <name>]
//                       [--ollama <url>] [--receipt <file>]
//                       [--prompt-file <file>] [--max-repairs <n>]
//
// The exit code is 0 only when the whole workflow succeeded: the project was
// generated, it compiled, the executable was launched, and the running
// application was verified. Everything that happened is written to the receipt
// as JSON.

#include "zero_to_exe.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace fs = std::filesystem;

namespace {

void printUsage()
{
    std::cout << "rawrxd-zero-to-exe - generate, build, run and verify a Windows executable\n"
                 "\n"
                 "  --prompt <text>        the request to fulfil\n"
                 "  --prompt-file <path>   read the request from a file instead\n"
                 "  --out <dir>            directory to write the generated project into\n"
                 "  --model <name>         model to use (default deepseek-coder-v2:16b)\n"
                 "  --ollama <url>         model server (default http://127.0.0.1:11434)\n"
                 "  --receipt <file>       write the JSON receipt here\n"
                 "  --ledger <file>        append-only mutation ledger\n"
                 "  --telemetry <file>     append-only repair telemetry\n"
                 "  --receipt-log <file>   append-only tool receipt log\n"
                 "  --max-repairs <n>      repair rounds before giving up (default 4)\n"
                 "  --inject-fault        inject a compile error after generation, to exercise the repair path\n"
                 "  --run-timeout <ms>     how long the executable may run (default 30000)\n"
                 "  --quiet                only print the final status line\n";
}

bool readFile(const std::string& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    out = buffer.str();
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    rawrxd::agentcore::PipelineOptions options;
    std::string promptFile;
    std::string receiptPath;
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "missing value for " << name << "\n";
                std::exit(2);
            }
            return argv[++i];
        };

        if (arg == "--prompt") {
            options.prompt = next("--prompt");
        } else if (arg == "--prompt-file") {
            promptFile = next("--prompt-file");
        } else if (arg == "--out") {
            options.outputDir = next("--out");
        } else if (arg == "--model") {
            options.model = next("--model");
        } else if (arg == "--ollama") {
            options.ollamaEndpoint = next("--ollama");
        } else if (arg == "--receipt") {
            receiptPath = next("--receipt");
        } else if (arg == "--ledger") {
            options.ledgerPath = next("--ledger");
        } else if (arg == "--telemetry") {
            options.telemetryPath = next("--telemetry");
        } else if (arg == "--receipt-log") {
            options.receiptLogPath = next("--receipt-log");
        } else if (arg == "--max-repairs") {
            options.maxRepairRounds = std::atoi(next("--max-repairs").c_str());
        } else if (arg == "--inject-fault") {
            options.injectFault = true;
        } else if (arg == "--run-timeout") {
            options.runTimeoutMs = std::atoi(next("--run-timeout").c_str());
        } else if (arg == "--quiet") {
            quiet = true;
        } else if (arg == "--help" || arg == "-h") {
            printUsage();
            return 0;
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            printUsage();
            return 2;
        }
    }

    if (!promptFile.empty()) {
        if (!readFile(promptFile, options.prompt)) {
            std::cerr << "could not read the prompt file: " << promptFile << "\n";
            return 2;
        }
    }

    if (options.prompt.empty()) {
        std::cerr << "a prompt is required (--prompt or --prompt-file)\n";
        return 2;
    }
    if (options.outputDir.empty()) {
        std::cerr << "an output directory is required (--out)\n";
        return 2;
    }

    std::error_code ec;
    fs::create_directories(options.outputDir, ec);

    if (!options.ledgerPath.empty()) {
        options.ledgerPath = (fs::path(options.outputDir) / options.ledgerPath).string();
    }
    if (!options.telemetryPath.empty()) {
        options.telemetryPath = (fs::path(options.outputDir) / options.telemetryPath).string();
        // The telemetry file is created up front, so a run that needed no
        // repair still leaves the evidence behind. An empty file means "no
        // repair round was needed", which is a result rather than a gap.
        std::ofstream telemetry(options.telemetryPath, std::ios::binary | std::ios::app);
        if (!telemetry) {
            std::cerr << "could not create the repair telemetry file: " << options.telemetryPath << "\n";
            return 2;
        }
    }
    if (!options.receiptLogPath.empty()) {
        options.receiptLogPath = (fs::path(options.outputDir) / options.receiptLogPath).string();
    }

    rawrxd::agentcore::ZeroToExePipeline pipeline(options);
    const rawrxd::agentcore::PipelineResult result = pipeline.run();

    const std::string receipt = rawrxd::agentcore::renderReceipt(result);
    if (!receiptPath.empty()) {
        const fs::path target = fs::absolute(fs::path(receiptPath), ec);
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        if (out) {
            out << receipt << "\n";
        } else {
            std::cerr << "could not write the receipt to " << target.string() << "\n";
        }
    } else {
        std::cout << receipt << "\n";
    }

    if (!quiet) {
        for (const rawrxd::agentcore::StepRecord& step : result.steps) {
            std::cout << (step.ok ? "[ ok ] " : "[fail] ") << step.name << " : " << step.detail << "\n";
        }
    }

    if (result.success) {
        std::cout << "ZERO-TO-EXE OK " << result.executablePath << " sha256=" << result.executableSha256 << "\n";
        return 0;
    }

    std::cout << "ZERO-TO-EXE FAILED stage=" << result.failedStage
              << " class=" << rawrxd::agentcore::failureClassName(result.failureClass)
              << " error=" << result.error << "\n";
    return 1;
}
