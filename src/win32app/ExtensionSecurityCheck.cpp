// ExtensionSecurityCheck.cpp — Extension Security Check (Batch 5 X06)
#include "ExtensionSecurityCheck.h"
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>

#pragma comment(lib, "wintrust.lib")

namespace ExtensionSecurity {

bool CheckExtensionSignature(const std::string& extensionPath) {
    if (extensionPath.empty()) return false;
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    std::wstring wide;
    if (!extensionPath.empty()) {
        const int n = MultiByteToWideChar(CP_UTF8, 0, extensionPath.c_str(), -1, nullptr, 0);
        if (n > 0) {
            wide.resize(static_cast<size_t>(n - 1));
            MultiByteToWideChar(CP_UTF8, 0, extensionPath.c_str(), -1, &wide[0], n);
        }
    }
    file.pcwszFilePath = wide.c_str();
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &file;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG status = WinVerifyTrust(nullptr, &policy, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);
    return status == ERROR_SUCCESS;
}

bool ScanForMaliciousPatterns(const std::string& content) {
    std::string lower;
    lower.reserve(content.size());
    for (unsigned char c : content) lower.push_back(static_cast<char>(std::tolower(c)));
    static constexpr const char* blocked[] = {
        "invoke-expression", "downloadstring", "encodedcommand",
        "frombase64string", "rundll32", "regsvr32", "powershell -enc",
        "curl http://", "curl https://", "wget http://", "wget https://"
    };
    for (const char* pattern : blocked) {
        if (lower.find(pattern) != std::string::npos) return true;
    }
    return false;
}

bool PromptUserApproval(const std::string& action) {
    int result = MessageBoxA(NULL,
        ("Security approval required: " + action).c_str(),
        "Extension Security",
        MB_ICONQUESTION | MB_YESNO);
    return result == IDYES;
}

}
