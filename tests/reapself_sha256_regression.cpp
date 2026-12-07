#include "deep2_sha256.hpp"
#include <array>
#include <cstring>
#include <iostream>
#include <string>

int main() {
    const auto empty = deep2::sha256_bytes("", 0);
    if (deep2::hex32(empty) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
        std::cerr << "SHA256 empty known-answer test failed\n";
        return 1;
    }
    const char abc[] = "abc";
    const auto value = deep2::sha256_bytes(abc, 3);
    if (deep2::hex32(value) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        std::cerr << "SHA256 abc known-answer test failed\n";
        return 2;
    }
    deep2::Sha256 streamed;
    streamed.update("a", 1);
    streamed.update("b", 1);
    streamed.update("c", 1);
    if (deep2::hex32(streamed.finish()) != deep2::hex32(value)) {
        std::cerr << "SHA256 streaming equivalence failed\n";
        return 3;
    }
    std::cout << "REAPSELF_SHA256_KAT_PASS\n";
    return 0;
}
