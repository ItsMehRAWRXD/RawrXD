#include <iostream>
#include "squares.h"

int calculateSquares(int n)
{
    int square;
    for (int i = 1; i <= n; i++)
    {
        square = i * i;
        std::wcout << L"RAWRXD SQUARES " << i << L"\"" << i << L"^2 = " << square << L"\"\n";
    }
    return 0;
}
