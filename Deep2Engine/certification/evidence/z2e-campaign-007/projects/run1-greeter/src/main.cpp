#include <iostream>
#include "greeter.h"

int main() {
    std::string greeting = greet();
    std::cout << greeting << std::endl;
    return 0;
}
