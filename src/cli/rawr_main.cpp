#include "rawr_genesis.hpp"
#include <windows.h>

int wmain(int argc, wchar_t** argv) {
    if (argc != 4 || lstrcmpW(argv[1], L"run") != 0 || lstrcmpW(argv[2], L"genesis") != 0)
        return 2;
    return RunGenesisCommand(argv[3]);
}
