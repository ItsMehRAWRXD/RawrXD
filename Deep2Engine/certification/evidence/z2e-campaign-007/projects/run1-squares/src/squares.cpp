#include "squares.h"
#include <string>

namespace squares {
    std::string calculate_square(int number) {
        return std::to_string(number * number);
    }
}
