#include "repair.h"
#include <filesystem>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

int main(int argc, char** argv) {
    try {
        if (argc < 3) {
            std::cerr << "usage: rawr-ipa-repair inspect <app-root>\n";
            std::cerr << "       rawr-ipa-repair repair <app-root>\n";
            std::cerr << "       rawr-ipa-repair pack <app-root> <output.ipa>\n";
            return 2;
        }

        std::string cmd = argv[1];
        fs::path root = argv[2];

        if (cmd == "inspect") {
            UnsignedAppRepairEngine engine(root);
            auto r = engine.inspect();
            std::cout << "=== IPA Repair Inspection ===\n";
            std::cout << "Bundle Path: " << r.bundlePath << "\n";
            std::cout << "Bundle ID: " << (r.bundleIdentifier.empty() ? "<missing>" : r.bundleIdentifier) << "\n";
            std::cout << "Executable: " << (r.bundleExecutable.empty() ? "<missing>" : r.bundleExecutable) << "\n";
            std::cout << "Executable Found: " << (r.executableFound ? "yes" : "no") << "\n";
            std::cout << "Missing Code Signature: " << (r.missingCodeSignature ? "yes" : "no") << "\n";
            std::cout << "Missing MobileProvision: " << (r.missingMobileprovision ? "yes" : "no") << "\n";
            std::cout << "Missing Code Resources: " << (r.missingCodeResources ? "yes" : "no") << "\n";
            std::cout << "Structurally Complete: " << (r.structurallyComplete ? "yes" : "no") << "\n";
            for (const auto& e : r.errors) std::cout << "ERROR: " << e << "\n";
            for (const auto& w : r.warnings) std::cout << "WARN: " << w << "\n";
            return r.structurallyComplete ? 0 : 3;
        }

        if (cmd == "repair") {
            UnsignedAppRepairEngine engine(root);
            auto r = engine.repair();
            std::cout << "=== IPA Repair Applied ===\n";
            for (const auto& rep : r.repairs) std::cout << "REPAIRED: " << rep << "\n";
            for (const auto& e : r.errors) std::cout << "ERROR: " << e << "\n";
            for (const auto& w : r.warnings) std::cout << "WARN: " << w << "\n";
            std::cout << "Structurally Complete: " << (r.structurallyComplete ? "yes" : "no") << "\n";
            std::cout << "Missing Code Signature: " << (r.missingCodeSignature ? "yes (needs Move 06-08)" : "no") << "\n";
            std::cout << "Missing MobileProvision: " << (r.missingMobileprovision ? "yes (needs Move 09)" : "no") << "\n";
            std::cout << "Missing Code Resources: " << (r.missingCodeResources ? "yes (needs Move 10)" : "no") << "\n";
            return r.structurallyComplete ? 0 : 3;
        }

        if (cmd == "pack" && argc == 4) {
            UnsignedAppRepairEngine engine(root);
            if (engine.packIPA(argv[3])) {
                std::cout << "PACKAGED: " << argv[3] << " (unsigned, structurally repaired)\n";
                return 0;
            }
            std::cerr << "ERROR: failed to package IPA\n";
            return 4;
        }

        std::cerr << "unknown command: " << cmd << "\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 4;
    }
}
