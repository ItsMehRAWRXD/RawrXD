#include <iostream>
#include <vector>
#include <string>
#include <windows.h>

int main()
{
    int n = 5;
    std::vector<std::wstring> output;

    for (int i = 1; i <= n; i++)
    {
        int square = i * i;
        std::wstring line = L"RAWRXD SQUARES " + std::to_wstring(i) + L"\"" + std::to_wstring(i) + L"^2 = " + std::to_wstring(square) + L"\"";
        output.push_back(line);
    }

    for (const auto& line : output)
    {
        wprintf(L"%s\n", line.c_str());
    }

    return 0;
}
