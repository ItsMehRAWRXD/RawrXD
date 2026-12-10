#include <iostream>
#include <vector>
#include "squares.cpp"

int main()
{
    std::vector<int> numbers = { 1, 2, 3, 4, 5 };
    for (int i = 0; i < numbers.size(); i++)
    {
        std::cout << "RAWRXD SQUARES " << numbers[i] << std::endl;
        std::cout << squares(numbers[i]) << std::endl;
    }
    return 0;
}
