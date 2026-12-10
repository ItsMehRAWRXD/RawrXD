#include <iostream>
#include <string>
#include <vector>
#include <windows.h>

int main() {
    std::vector<int> numbers = {1, 2, 3, 4, 5};
    for (int number : numbers) {
        int square = number * number;
        std::cout << "RAWRXD SQUARES " << number << std::endl;
    }
    return 0;
}
