#include "squares.h"
#include <sstream>

namespace squares {

    int square(int num) {
        return num * num;
    }

    std::string generateSquares() {
        std::ostringstream oss;
        for (int i = 1; i <= 5; ++i) {
            oss << square(i);
            if (i < 5) {
                oss << "\"\"";
            }
        }
        return oss.str();
    }

} // namespace squares
