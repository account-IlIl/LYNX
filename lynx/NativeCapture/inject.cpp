// Suspended-launch injector: starts the game suspended, injects the capture
// hook DLL via a remote LoadLibraryW thread, resumes the process, then waits
// for the DLL's done-marker file. The game is left running afterwards.

#define NOMINMAX
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <string>
#include <iostream>
#include <fstream>

static std::string GetArg(int argc, char** argv, const std::string& key) {
    for (int i = 1; i + 1 < argc; i++) if (key == argv[i]) return argv[i + 1];
    return "";
}

static std::string DirName(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? std::string(".") : path.substr(0, p);
}

int main(int argc, char** argv) {
    std::string exe = GetArg(argc, argv, "--launch-exe");
    std::string dll = GetArg(argc, argv, "--dll");
    std::string outPath = GetArg(argc, argv, "--out");
    std::string resolverRva = GetArg(argc, argv, "--resolver-rva");
    std::string bpRva = GetArg(argc, argv, "--bp-rva");
    std::string bpRvas = GetArg(argc, argv, "--bp-rvas");
    if (bpRvas.empty()) bpRvas = bpRva;
    std::string initRva = GetArg(argc, argv, "--init-rva");
    std::string sizeHint = GetArg(argc, argv, "--size-hint");
    std::string module = GetArg(argc, argv, "--module");
    std::string resolverSteal = GetArg(argc, argv, "--resolver-steal");
    std::string initSteal = GetArg(argc, argv, "--init-steal");
    int timeoutSec = 240;
    if (std::string s = GetArg(argc, argv, "--timeout"); !s.empty()) timeoutSec = atoi(s.c_str());

    if (exe.empty() || dll.empty() || outPath.empty()) {
        std::cerr << "ERR --launch-exe --dll --out required\n"; return 2;
    }
    std::string donePath = outPath + ".done";
    std::string logPath = outPath + ".log";
    std::string configPath = outPath + ".config";
    DeleteFileA(donePath.c_str());
    DeleteFileA(outPath.c_str());

    {
        std::ofstream cfg(configPath);
        cfg << "module=" << (module.empty() ? "GameAssembly.dll" : module) << "\n";
        cfg << "out_path=" << outPath << "\n";
        cfg << "done_path=" << donePath << "\n";
        cfg << "log_path=" << logPath << "\n";
        if (!resolverRva.empty()) cfg << "resolver_rva=" << resolverRva << "\n";
        if (!bpRvas.empty()) cfg << "bp_rvas=" << bpRvas << "\n";
        else if (!bpRva.empty()) cfg << "bp_rva=" << bpRva << "\n";
        if (!initRva.empty()) cfg << "init_rva=" << initRva << "\n";
        if (!sizeHint.empty()) cfg << "size_hint=" << sizeHint << "\n";
        if (!resolverSteal.empty()) cfg << "resolver_steal=" << resolverSteal << "\n";
        if (!initSteal.empty()) cfg << "init_steal=" << initSteal << "\n";
        cfg << "timeout_sec=" << (timeoutSec - 20 > 30 ? timeoutSec - 20 : timeoutSec) << "\n";
    }
    // The in-process DLL finds its config next to itself if env var unavailable;
    // injector also sets it for the child via process environment block inheritance:
    // simpler & robust: copy config next to DLL as capture_config.txt too.
    {
        std::string dllCfg = DirName(dll) + "\\capture_config.txt";
        std::ifstream src(configPath); std::ofstream dst(dllCfg);
        dst << src.rdbuf();
    }

    STARTUPINFOA si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::string cmdLine = "\"" + exe + "\"";
    std::string cwd = DirName(exe);
    if (!CreateProcessA(nullptr, (LPSTR)cmdLine.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, cwd.c_str(), &si, &pi)) {
        std::cerr << "ERR CreateProcess failed: " << GetLastError() << "\n"; return 2;
    }
    std::cout << "launched suspended pid=" << pi.dwProcessId << std::endl;

    auto fail = [&](const char* msg) {
        std::cerr << "ERR " << msg << " (err=" << GetLastError() << ")\n";
        CloseHandle(pi.hProcess);
        return 1;
    };

    // Resume first: LoadLibrary inside a still-suspended process fails because
    // the loader/CRT are not initialized yet. Injection happens ~1s in, well
    // before GameAssembly.dll/il2cpp_init (~5s after launch).
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    Sleep(1000);

    std::wstring dllWide(dll.begin(), dll.end());
    LPVOID remoteStr = VirtualAllocEx(pi.hProcess, nullptr, (dllWide.size() + 1) * sizeof(wchar_t), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteStr) return fail("VirtualAllocEx");
    if (!WriteProcessMemory(pi.hProcess, remoteStr, dllWide.c_str(), (dllWide.size() + 1) * sizeof(wchar_t), nullptr)) return fail("WriteProcessMemory(dll path)");
    HMODULE kern = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(kern, "LoadLibraryW");
    HANDLE th = CreateRemoteThread(pi.hProcess, nullptr, 0, loadLib, remoteStr, 0, nullptr);
    if (!th) return fail("CreateRemoteThread");
    DWORD waitRes = WaitForSingleObject(th, 60000);
    DWORD exitCode = 0;
    GetExitCodeThread(th, &exitCode);
    CloseHandle(th);
    VirtualFreeEx(pi.hProcess, remoteStr, 0, MEM_RELEASE);
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "LoadLibrary wait=%lu hModule=0x%08lX", waitRes, exitCode);
    std::cout << tmp << std::endl;
    if (waitRes != WAIT_OBJECT_0 || exitCode == 0) {
        return fail("LoadLibrary in target failed");
    }
    std::cout << "resumed; waiting for done marker (timeout " << timeoutSec << "s)..." << std::endl;

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeoutSec * 1000;
    std::string result;
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesA(donePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::ifstream df(donePath);
            std::getline(df, result);
            break;
        }
        // also notice process death
        if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
            DWORD ec = 0; GetExitCodeProcess(pi.hProcess, &ec);
            std::cerr << "ERR target exited early (exit=" << ec << ")\n";
            CloseHandle(pi.hProcess);
            return 1;
        }
        Sleep(250);
    }
    CloseHandle(pi.hProcess);
    if (result.rfind("OK ", 0) == 0 || result.rfind("OK", 0) == 0) {
        std::cout << result << std::endl;
        return 0;
    }
    std::cerr << "ERR capture did not succeed. done-marker: " << (result.empty() ? "(none)" : result) << "\n";
    std::cerr << "hook log: " << logPath << "\n";
    return 1;
}
