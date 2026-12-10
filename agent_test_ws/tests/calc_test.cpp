#include <cstdio>

#include "calc.h"

int main() {
    if (add(2, 3) != 5) {
        std::printf("FAIL: add(2,3) != 5\n");
        return 1;
    }
    std::printf("PASS: add(2,3) == 5\n");
    return 0;
}
