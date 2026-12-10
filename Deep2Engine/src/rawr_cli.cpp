// The rawr command line.
//
// `rawr run <model> "<prompt>"` resolves a local model, loads it into the
// certified Deep2 ROM inference path, generates text and exits cleanly.
// `rawr list` / `rawr show` describe the models on this machine.
//
// Every command returns a stable exit code:
//   0  ok
//   1  the requested work could not be completed
//   2  usage error (bad flags, missing argument)

#include "core/ModelShow.hpp"
#include "core/RunCommand.hpp"

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>


namespace fs = std::filesystem;

#if defined(RAWRXD_HAS_EXTENSION_RUNTIME)
namespace RawrXD { namespace CLI { bool handlePluginCommand(const std::string&); } }
#endif

namespace {

void PrintUsage() {
    std::cout <<
        "usage: rawr <command> [options]\n"
        "\n"
        "commands:\n"
        "  list            list the models that can be resolved\n"
        "  show <model>    describe a model (metadata, quantization, memory)\n"
        "  run <model> \"<prompt>\"\n"
        "                  generate a response and exit\n"
        "\n"
        "run options:\n"
        "  --gpu           require GPU execution; fail if no device\n"
        "  --cpu           force CPU execution\n"
        "  --ctx N         request an N-token context window\n"
        "  --max-tokens N  maximum generated tokens (default 32)\n"
        "  --temperature N sampling temperature (0 = greedy, default 0)\n"
        "  --top-k N       top-k filtering (0 = disabled)\n"
        "  --top-p N       nucleus sampling (default 1.0 = disabled)\n"
        "  --json          structured generation result on stdout\n"
        "  --agent         autonomous task mode (plan, tools, verify)\n"
        "  --stats         show decode TPS and memory telemetry\n"
        "  --max-steps N   agent: maximum steps (default 64)\n"
        "  --workspace PATH agent: workspace root (default cwd)\n"
        "\n"
        "a model is a path, a file in a model directory, or a name such as qwen3:8b.\n";
}

// Every model that the resolver can find, with where it was found.
void ListModels() {
    const deep2::ModelShow::SearchPaths& paths = deep2::ModelShow::GetSearchPaths();
    std::cout << "model directories\n";
    std::error_code ec;
    for (const std::string& dir : paths.modelDirs) {
        const bool there = fs::is_directory(dir, ec);
        std::cout << "  " << dir << (there ? "" : "  (not present)") << "\n";
    }
    if (!paths.ollamaHome.empty()) {
        const fs::path manifests = fs::path(paths.ollamaHome) / "models" / "manifests" /
                                   "registry.ollama.ai" / "library";
        std::cout << "ollama manifest store\n  " << manifests
                  << (fs::is_directory(manifests, ec) ? "" : "  (not present)") << "\n";
        if (fs::is_directory(manifests, ec)) {
            for (const auto& entry : fs::directory_iterator(manifests, ec)) {
                if (ec) break;
                if (!entry.is_directory()) continue;
                std::vector<std::string> tags;
                for (const auto& tag : fs::directory_iterator(entry.path(), ec)) {
                    if (ec) break;
                    if (tag.is_regular_file()) tags.push_back(tag.path().filename().string());
                }
                std::cout << "  " << entry.path().filename().string();
                for (const std::string& t : tags) std::cout << ":" << t;
                std::cout << "\n";
            }
        }
    }
    std::cout << "\n";
}

bool ReadNumber(const char* option, const char* value, uint32_t& out) {
    char* end = nullptr;
    const unsigned long long number = std::strtoull(value, &end, 10);
    if (end == value || (end && *end != '\0')) {
        std::cerr << "rawr run: " << option << " needs a number: " << value << "\n";
        return false;
    }
    out = static_cast<uint32_t>(number);
    return true;
}

bool ReadFloat(const char* option, const char* value, float& out) {
    char* end = nullptr;
    const double number = std::strtod(value, &end);
    if (end == value || (end && *end != '\0')) {
        std::cerr << "rawr run: " << option << " needs a number: " << value << "\n";
        return false;
    }
    out = static_cast<float>(number);
    return true;
}

int RunCommand(int argc, char** argv, int argStart) {
    deep2::RunOptions options;
    bool temperatureGiven = false;

    for (int i = argStart; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--tokens" || arg == "--max-tokens") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: " << arg << " needs a number\n";
                return 2;
            }
            if (!ReadNumber("--tokens", argv[++i], options.maxTokens)) return 2;
        } else if (arg == "--device") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --device needs a name\n";
                return 2;
            }
            const std::string device = argv[++i];
            if (device == "cpu") {
                options.gpu = false;
            } else if (device == "gpu") {
                options.gpu = true;
            } else {
                std::cerr << "rawr run: the device must be cpu or gpu: " << device << "\n";
                return 2;
            }
        } else if (arg == "--cpu") {
            options.gpu = false;
        } else if (arg == "--gpu") {
            options.gpu = true;
        } else if (arg == "--context" || arg == "--ctx") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: " << arg << " needs a number\n";
                return 2;
            }
            if (!ReadNumber("--context", argv[++i], options.context)) return 2;
        } else if (arg == "--temperature") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --temperature needs a number\n";
                return 2;
            }
            if (!ReadFloat("--temperature", argv[++i], options.temperature)) return 2;
            temperatureGiven = true;
        } else if (arg == "--top-k") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --top-k needs a number\n";
                return 2;
            }
            uint32_t k = 0;
            if (!ReadNumber("--top-k", argv[++i], k)) return 2;
            options.topK = static_cast<int32_t>(k);
        } else if (arg == "--top-p") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --top-p needs a number\n";
                return 2;
            }
            if (!ReadFloat("--top-p", argv[++i], options.topP)) return 2;
        } else if (arg == "--seed") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --seed needs a number\n";
                return 2;
            }
            if (!ReadNumber("--seed", argv[++i], options.seed)) return 2;
        } else if (arg == "--chat") {
            options.chat = true;
        } else if (arg == "--interactive" || arg == "-i") {
            options.interactive = true;
        } else if (arg == "--json") {
            options.json = true;
        } else if (arg == "--stats") {
            options.quiet = false;
        } else if (arg == "--quiet") {
            options.quiet = true;
        } else if (arg == "--trace") {
            options.trace = true;
        } else if (arg == "--receipt") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --receipt needs a path\n";
                return 2;
            }
            options.receiptPath = argv[++i];
        } else if (arg == "--agent") {
            options.agent = true;
        } else if (arg == "--max-steps") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --max-steps needs a number\n";
                return 2;
            }
            if (!ReadNumber("--max-steps", argv[++i], options.maxSteps)) return 2;
        } else if (arg == "--workspace") {
            if (i + 1 >= argc) {
                std::cerr << "rawr run: --workspace needs a path\n";
                return 2;
            }
            options.workspace = argv[++i];
        } else if (!arg.empty() && arg[0] != '-') {
            if (options.model.empty()) {
                options.model = arg;
            } else if (options.prompt.empty()) {
                options.prompt = arg;
            } else {
                std::cerr << "rawr run: unexpected argument '" << arg << "'\n";
                return 2;
            }
        } else {
            std::cerr << "rawr run: unknown option '" << arg << "'\n";
            return 2;
        }
    }

    if (options.model.empty()) {
        std::cerr << "rawr run: a model must be named\n";
        return 2;
    }

    // A run is greedy unless a temperature says otherwise, and a greedy run
    // is the one a receipt can attest to.
    options.greedy = !temperatureGiven || options.temperature <= 0.0f;

    return deep2::RunModel(options);
}

int ShowCommand(int argc, char** argv) {
    deep2::ModelShow::CliOptions options;
    std::string requested;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--modelfile") options.modelfile = true;
        else if (arg == "--parameters") options.parameters = true;
        else if (arg == "--template") options.templateOnly = true;
        else if (arg == "--system") options.system = true;
        else if (arg == "--fit") options.fit = true;
        else if (arg == "--max-context") options.maxContext = true;
        else if (arg == "--gpu-residency") options.gpuResidency = true;
        else if (arg == "--shards") options.shards = true;
        else if (arg == "--json") options.json = true;
        else if (arg == "--vram-budget" && i + 1 < argc) {
            const std::string value = argv[++i];
            double number = 0.0;
            char unit = 'B';
            const size_t used = std::sscanf(value.c_str(), "%lf%c", &number, &unit);
            if (used >= 1 && number > 0.0) {
                double bytes = number;
                switch (unit) {
                    case 'B': break;
                    case 'K': case 'k': bytes *= 1024.0; break;
                    case 'M': case 'm': bytes *= 1024.0 * 1024.0; break;
                    case 'G': case 'g': bytes *= 1024.0 * 1024.0 * 1024.0; break;
                    case 'T': case 't': bytes *= 1024.0 * 1024.0 * 1024.0 * 1024.0; break;
                    default: break;
                }
                options.vramBudgetBytes = static_cast<uint64_t>(bytes);
            } else {
                std::cerr << "rawr show: the budget could not be read: " << value << "\n";
                return 2;
            }
        }
        else if (!arg.empty() && arg[0] != '-') requested = arg;
    }
    if (requested.empty()) {
        std::cerr << "rawr show: a model must be named\n";
        return 2;
    }
    const deep2::ModelShow::Resolved resolved = deep2::ModelShow::Resolve(requested);
    if (!resolved.found) {
        std::cerr << "rawr show: " << resolved.reason << "\n";
        return 1;
    }
    const deep2::ModelShowResult result = deep2::ModelShow::Describe(resolved);
    if (!result.metadataValid) {
        std::cerr << "rawr show: the model could not be read: " << resolved.path << "\n";
        return 1;
    }
    std::cout << deep2::ModelShow::ToCliText(result, options);
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        PrintUsage();
        return 2;
    }
    const std::string command = argv[1];

    if (command == "list" || command == "--list" || command == "ls") {
        ListModels();
        return 0;
    }

    if (command == "show" || command == "--show") {
        return ShowCommand(argc, argv);
    }

    if (command == "run" || command == "--run") {
        if (argc < 3) {
            std::cerr << "rawr run: a model must be named\n";
            return 2;
        }
        return RunCommand(argc, argv, 2);
    }


    // VS Code extension management. The implementation lives in the shared
    // extension runtime, which the IDE links as well, so an extension
    // installed from here is visible to the IDE and the other way round.
    if (command == "plugin" || command == "extension" || command == "ext") {
        std::string rest;
        for (int i = 2; i < argc; ++i) {
            if (i > 2) rest += " ";
            rest += argv[i];
        }
#if defined(RAWRXD_HAS_EXTENSION_RUNTIME)
        RawrXD::CLI::handlePluginCommand(rest);
#else
        std::cerr << "rawr: extension runtime not available in this build\n";
#endif
        return 0;
    }

    if (command == "--help" || command == "-h" || command == "help") {
        PrintUsage();
        return 0;
    }

    std::cerr << "rawr: unknown command '" << command << "'\n";
    PrintUsage();
    return 2;
}
