#include "squares.h"
#include <string>
#include <sstream>

namespace squares {

int square(int n) {
    return n * n;
}

std::string format_squares() {
    std::ostringstream oss;
    oss << "1";
    for (int i = 2; i <= 5; ++i) {
        oss << "\"" << square(i) << "\"";
    }
    return oss.str();
}

} // namespace squares
