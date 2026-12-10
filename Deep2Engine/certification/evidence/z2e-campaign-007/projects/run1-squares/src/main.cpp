#include <iostream>
#include "squares.h"

int main() {
    std::cout << "RAWRXD SQUARES ";
    for (int i = 1; i <= 5; ++i) {
        std::cout << squares::calculate_square(i);
        if (i < 5) {
            std::cout << "\"\"";
        }
    }
    std::cout << std::endl;
    return 0;
}
