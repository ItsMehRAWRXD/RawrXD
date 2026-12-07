#include "Win32TerminalManager.h"
#include <condition_variable>
#include <chrono>
#include <mutex>
#include <cstdio>
#include <string>

int main() {
    std::mutex mutex;
    std::condition_variable changed;
    std::string output, errors;
    bool finished=false;
    int exitCode=-1;
    Win32TerminalManager terminal;
    terminal.onOutput=[&](const std::string& s) {
        std::lock_guard<std::mutex> lock(mutex);
        output+=s;
        changed.notify_all();
    };
    terminal.onError=[&](const std::string& s) {
        std::lock_guard<std::mutex> lock(mutex);
        errors+=s;
        changed.notify_all();
    };
    terminal.onFinished=[&](int code) {
        std::lock_guard<std::mutex> lock(mutex);
        exitCode=code;
        finished=true;
        changed.notify_all();
    };
    if (!SetEnvironmentVariableW(L"RAWRXD_TERMINAL_FORCE_PIPE", L"1")) return 1;
    wchar_t systemDirectory[MAX_PATH]{};
    const UINT len=GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (!len || len>=MAX_PATH) return 1;
    const std::wstring command=std::wstring(L"\"")+systemDirectory+
        L"\\cmd.exe\" /d /c \"echo RAWRXD_TERMINAL_OUT & echo RAWRXD_TERMINAL_ERR 1>&2 & exit /b 7\"";
    const int bytes=WideCharToMultiByte(CP_UTF8,0,command.data(),
        static_cast<int>(command.size()),nullptr,0,nullptr,nullptr);
    if (bytes<=0) return 1;
    std::string utf8(static_cast<size_t>(bytes),'\0');
    if (!WideCharToMultiByte(CP_UTF8,0,command.data(),static_cast<int>(command.size()),
                             utf8.data(),bytes,nullptr,nullptr)) return 1;
    if (!terminal.startCommandLine(Win32TerminalManager::CommandPrompt,utf8)) return 1;
    bool success;
    {
        std::unique_lock<std::mutex> lock(mutex);
        success=changed.wait_for(lock,std::chrono::seconds(15),[&] {
            return finished && output.find("RAWRXD_TERMINAL_OUT")!=std::string::npos
                && errors.find("RAWRXD_TERMINAL_ERR")!=std::string::npos;
        }) && exitCode==7 && terminal.lastExitCode()==7;
    }
    terminal.stop();
    if (!success) {
        std::fprintf(stderr,"Terminal stdout/stderr/exit regression failed\n");
        return 1;
    }
    std::puts("Terminal stdout/stderr/exit regression PASS");
    return 0;
}
