// The certification harness.
//
// This is the program that runs the certification gates. The gates
// themselves are in src/core/CertificationGates.cpp, so that the tool and
// the gates share one implementation and cannot drift apart.
//
//   rom_cert llama-parity <model.gguf> "<prompt>" [cpu|gpu] [<steps> [<receipt.json>]]
//   rom_cert generate    <model.gguf> "<prompt>" [tokens] [cpu|gpu] [receipt.json]
//
// The gates fail closed. They return:
//
//   0   the check passed and the receipt was written
//   1   the check failed, and the reason is in the output
//   3   the run threw, and the exception is in the output
//   77  there is no model, so the check could not run
//
// A gate that dies without saying why is a gate that cannot be trusted, so
// the exception is caught here and reported rather than left to terminate
// the process with a status code that names nothing.

#include "core/CertificationGates.hpp"

#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: rom_cert <llama-parity|generate> <model.gguf> [args]\n";
        return 2;
    }
    const std::string cmd = argv[1];
    try {
        if (cmd == "llama-parity") return deep2::cert::RunLlamaParity(argc, argv);
        if (cmd == "generate")    return deep2::cert::RunGenerate(argc, argv);
        if (cmd == "admit")      return deep2::cert::RunAdmission(argc, argv);
    } catch (const std::bad_alloc&) {
        std::cerr << "[ROM-CERT] the run ran out of memory: " << cmd << "\n";
        return 3;
    } catch (const std::exception& e) {
        std::cerr << "[ROM-CERT] the run threw: " << cmd << ": " << e.what() << "\n";
        return 3;
    } catch (...) {
        std::cerr << "[ROM-CERT] the run threw an unknown exception: " << cmd << "\n";
        return 3;
    }
    std::cerr << "unknown command: " << cmd << "\n";
    std::cerr << "usage: rom_cert <llama-parity|generate> <model.gguf> [args]\n";
    return 2;
}