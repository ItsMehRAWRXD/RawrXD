#include "deep2_sha256.hpp"
#include <array>
#include <algorithm>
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
    const char altered[] = "abd";
    const auto alteredValue = deep2::sha256_bytes(altered, 3);
    if (deep2::hex32(alteredValue) == deep2::hex32(value)) {
        std::cerr << "SHA256 single-byte corruption was not detected\\n";
        return 4;
    }
    deep2::Sha256 chunked;
    const std::string multi = "REAPSELF streaming digest regression across chunk boundaries";
    for (size_t offset = 0; offset < multi.size();) {
        const size_t take = (std::min)(size_t(7), multi.size() - offset);
        chunked.update(multi.data() + offset, take);
        offset += take;
    }
    const auto oneShot = deep2::sha256_bytes(multi.data(), multi.size());
    if (deep2::hex32(chunked.finish()) != deep2::hex32(oneShot)) {
        std::cerr << "SHA256 multi-chunk digest mismatch\\n";
        return 5;
    }
    std::cout << "REAPSELF_SHA256_KAT_PASS\n";
    return 0;
}
