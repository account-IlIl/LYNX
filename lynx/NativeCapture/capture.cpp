// LiveCapture: launch a Steam IL2CPP game under a debugger, breakpoint the
// metadata loader, and dump the decrypted global-metadata buffer at the moment
// it exists (return of the load function / il2cpp_init). Detaches afterwards;
// the game keeps running.
//
// Why: some games (e.g. CPM2) decrypt metadata per-section / free or scramble
// the contiguous buffer after init, so no plaintext buffer exists post-startup.
// Catching the loader return captures it while it is alive.

#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <map>
#include <vector>
#include <algorithm>
#include <iostream>
#include <fstream>

#pragma comment(lib, "psapi.lib")

static HANDLE g_hProc = nullptr;
static DWORD g_pid = 0;
static std::string g_outPath;
static std::string g_gameAssemblyName = "GameAssembly.dll";
static std::string g_gameAssemblyPath; // on-disk file, for export parsing
static uint64_t g_resolverRva = 0x73BC90;
static uint64_t g_sizeHint = 0;        // on-disk (encrypted) metadata size, 0 = unknown
static uint64_t g_gaBase = 0;
static uint64_t g_initRva = 0;

static void Log(const std::string& s) { std::cout << s << std::endl; }

static bool ReadMem(uint64_t addr, void* buf, size_t len) {
    SIZE_T got = 0;
    return ReadProcessMemory(g_hProc, (LPCVOID)addr, buf, len, &got) && got == len;
}

// Reads len bytes, zero-filling gaps. Returns bytes actually read.
static size_t ReadMemLoose(uint64_t addr, std::vector<uint8_t>& out, size_t len) {
    out.assign(len, 0);
    const size_t blk = 0x1000;
    size_t done = 0, real = 0;
    std::vector<uint8_t> tmp(blk);
    while (done < len) {
        size_t want = std::min(blk, len - done);
        SIZE_T got = 0;
        if (ReadProcessMemory(g_hProc, (LPCVOID)(addr + done), tmp.data(), want, &got) && got) {
            memcpy(out.data() + done, tmp.data(), got);
            real += got;
        }
        done += want;
    }
    return real;
}

static int PairCount(int version) {
    int n = 20;
    if (version <= 24) n += 1;
    n += 2;
    if (version >= 19 && version <= 24) n += 2;
    if (version >= 19) n += 1;
    if (version >= 20) n += 1;
    if (version >= 21 && version <= 27) n += 2;
    if (version >= 29) n += 2;
    if (version >= 22) n += 2;
    if (version >= 23) n += 1;
    if (version >= 27) n += 1;
    if (version >= 24) n += 1;
    return n;
}

struct HeaderInfo {
    bool valid = false;
    int version = 0;
    uint64_t computedSize = 0;
    uint32_t sanity = 0;
    std::string why;
};

// Validates a candidate header at addr. If requireMagic, sanity must match.
static HeaderInfo ValidateAt(uint64_t addr, bool requireMagic) {
    HeaderInfo h;
    std::vector<uint8_t> hdr;
    if (ReadMemLoose(addr, hdr, 4096) < 512) { h.why = "unreadable"; return h; }
    auto rd32 = [&](size_t o) { return *(const uint32_t*)(hdr.data() + o); };
    auto rdi32 = [&](size_t o) { return *(const int32_t*)(hdr.data() + o); };
    h.sanity = rd32(0);
    const uint32_t MAGIC = 0xFAB11BAF;
    if (requireMagic && h.sanity != MAGIC) { h.why = "bad magic"; return h; }
    int version = rdi32(4);
    if (version < 16 || version > 35) { h.why = "version out of range: " + std::to_string(version); return h; }
    h.version = version;
    int pc = PairCount(version);
    int headerBytes = 8 + pc * 8;
    if ((int)hdr.size() < headerBytes) { h.why = "truncated"; return h; }
    uint64_t cap = g_sizeHint ? g_sizeHint : (512ull * 1024 * 1024);
    int nonzero = 0, good = 0;
    uint64_t mx = 0;
    uint32_t strOff = 0; int32_t strSize = -1;
    for (int i = 0; i < pc; i++) {
        uint32_t off = rd32(8 + i * 8);
        int32_t sz = rdi32(12 + i * 8);
        if (i == 2) { strOff = off; strSize = sz; }
        if (sz < 0) { h.why = "negative size pair " + std::to_string(i); return h; }
        if (sz == 0 && off == 0) continue;
        nonzero++;
        uint64_t end = (uint64_t)off + (uint64_t)sz;
        if (off < (uint32_t)(headerBytes - 8) || end > cap) continue;
        good++; mx = std::max(mx, end);
    }
    if (nonzero < 8) { h.why = "too few sections"; return h; }
    if (good < nonzero * 0.9) { h.why = "section bounds fail"; return h; }
    if (mx < (uint64_t)headerBytes + 0x1000) { h.why = "size implausibly small"; return h; }
    if (strSize < 64 || strOff == 0) { h.why = "string heap missing"; return h; }
    // string heap printable sample
    std::vector<uint8_t> sample;
    ReadMemLoose(addr + strOff, sample, 512);
    int printable = 0;
    for (uint8_t b : sample) if (b == 0 || (b >= 0x20 && b < 0x7F)) printable++;
    if (!sample.empty() && printable < (int)sample.size() * 0.95) { h.why = "string heap not text"; return h; }
    h.valid = true;
    h.computedSize = mx;
    if (g_sizeHint && g_sizeHint >= mx && g_sizeHint - mx < 4ull * 1024 * 1024) h.computedSize = g_sizeHint;
    h.why = "ok v" + std::to_string(version) + " size=" + std::to_string(h.computedSize);
    return h;
}

static bool DumpBuffer(uint64_t addr, const HeaderInfo& h, bool patchMagic) {
    std::ofstream f(g_outPath, std::ios::binary);
    if (!f) { Log("ERR cannot open output " + g_outPath); return false; }
    const size_t blk = 1024 * 1024;
    uint64_t total = h.computedSize;
    size_t zeroFilled = 0;
    for (uint64_t done = 0; done < total; done += blk) {
        size_t want = (size_t)std::min<uint64_t>(blk, total - done);
        std::vector<uint8_t> buf;
        size_t got = ReadMemLoose(addr + done, buf, want);
        zeroFilled += want - got;
        f.write((const char*)buf.data(), want);
    }
    f.close();
    if (patchMagic) {
        // Patch sanity/version into a header that was scrambled after init.
        std::fstream pf(g_outPath, std::ios::binary | std::ios::in | std::ios::out);
        uint32_t magic = 0xFAB11BAF;
        pf.seekp(0); pf.write((const char*)&magic, 4);
        int32_t ver = h.version;
        pf.seekp(4); pf.write((const char*)&ver, 4);
    }
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "WROTE %s (%llu bytes, %s%s, zeroFilled=%zu)",
             g_outPath.c_str(), (unsigned long long)h.computedSize, h.why.c_str(),
             patchMagic ? ", magic/version patched" : "", zeroFilled);
    Log(tmp);
    return true;
}

// Full-memory magic scan (fallback, used at il2cpp_init return).
static bool ScanForMetadata() {
    const uint8_t pat[4] = { 0xAF, 0x1B, 0xB1, 0xFA };
    uint64_t addr = 0;
    const uint64_t maxAddr = 0x00007FFF'FFFFFFFFull;
    std::vector<uint8_t> buf;
    buf.resize(8 * 1024 * 1024);
    while (addr < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(g_hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) break;
        uint64_t regionBase = (uint64_t)mbi.BaseAddress;
        uint64_t regionSize = (uint64_t)mbi.RegionSize;
        if (regionSize == 0) break;
        bool readable = mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_NOACCESS) && !(mbi.Protect & PAGE_GUARD);
        uint32_t p = mbi.Protect & 0xFF;
        readable = readable && (p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                                 p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY);
        if (readable) {
            uint64_t pos = regionBase, end = regionBase + regionSize;
            size_t carry = 0;
            while (pos < end) {
                size_t want = (size_t)std::min<uint64_t>(buf.size() - 4096, end - pos);
                std::vector<uint8_t> chunk;
                size_t got = ReadMemLoose(pos, chunk, want);
                if (got == 0) { pos += want; carry = 0; continue; }
                // build search window = carry tail + chunk: simple approach, search chunk with overlap handled by re-reading header at hits via RPM
                const uint8_t* data = chunk.data();
                size_t n = chunk.size();
                for (size_t i = 0; i + 4 <= n; i++) {
                    if (memcmp(data + i, pat, 4) != 0) continue;
                    uint64_t cand = pos + i;
                    if (cand & 3) continue;
                    HeaderInfo h = ValidateAt(cand, true);
                    if (h.valid) {
                        char tmp[256];
                        snprintf(tmp, sizeof(tmp), "scan found metadata @0x%llX (%s)", (unsigned long long)cand, h.why.c_str());
                        Log(tmp);
                        return DumpBuffer(cand, h, false);
                    }
                }
                (void)carry;
                pos += want;
            }
        }
        uint64_t next = regionBase + regionSize;
        if (next <= addr) break;
        addr = next;
    }
    return false;
}

// ---------- breakpoints ----------
enum BpKind { BP_ResolverEntry, BP_ResolverReturn, BP_InitEntry, BP_InitReturn };
struct Bp { uint8_t orig = 0; BpKind kind = BP_ResolverEntry; };
static std::map<uint64_t, Bp> g_bps;
static std::map<DWORD, uint64_t> g_reinsert; // tid -> addr to re-arm after single-step

static bool WriteByte(uint64_t addr, uint8_t b) {
    DWORD oldProt = 0;
    if (!VirtualProtectEx(g_hProc, (LPVOID)addr, 1, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    SIZE_T w = 0;
    BOOL ok = WriteProcessMemory(g_hProc, (LPVOID)addr, &b, 1, &w);
    FlushInstructionCache(g_hProc, (LPCVOID)addr, 1);
    DWORD tmp = 0;
    VirtualProtectEx(g_hProc, (LPVOID)addr, 1, oldProt, &tmp);
    return ok && w == 1;
}

static bool SetBP(uint64_t addr, BpKind kind) {
    if (g_bps.count(addr)) return true;
    uint8_t orig = 0;
    if (!ReadMem(addr, &orig, 1)) return false;
    if (!WriteByte(addr, 0xCC)) return false;
    g_bps[addr] = Bp{ orig, kind };
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "BP set @0x%llX kind=%d orig=0x%02X", (unsigned long long)addr, (int)kind, orig);
    Log(tmp);
    return true;
}

static void RemoveBP(uint64_t addr) {
    auto it = g_bps.find(addr);
    if (it == g_bps.end()) return;
    WriteByte(addr, it->second.orig);
    g_bps.erase(it);
}

static bool GetCtx(DWORD tid, CONTEXT& ctx) {
    HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!h) return false;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER;
    BOOL ok = GetThreadContext(h, &ctx);
    CloseHandle(h);
    return ok != FALSE;
}

static bool SetCtx(DWORD tid, CONTEXT& ctx) {
    HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!h) return false;
    BOOL ok = SetThreadContext(h, &ctx);
    CloseHandle(h);
    return ok != FALSE;
}

// ---------- process helpers ----------
static DWORD FindProcessByName(const std::string& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
    DWORD found = 0;
    if (Process32First(snap, &pe)) {
        do {
            std::string exe = pe.szExeFile;
            std::string want = name;
            if (want.size() > 4 && _stricmp(want.c_str() + want.size() - 4, ".exe") == 0) want.resize(want.size() - 4);
            std::string have = exe;
            if (have.size() > 4 && _stricmp(have.c_str() + have.size() - 4, ".exe") == 0) have.resize(have.size() - 4);
            if (_stricmp(have.c_str(), want.c_str()) == 0) { found = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

// parse il2cpp_init RVA from on-disk GameAssembly PE exports
static uint64_t ParseExportRva(const std::string& path, const std::string& func) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return 0;
    std::vector<uint8_t> d((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (d.size() < 0x100) return 0;
    auto u16 = [&](size_t o) { return *(uint16_t*)(d.data() + o); };
    auto u32 = [&](size_t o) { return *(uint32_t*)(d.data() + o); };
    size_t pe = u32(0x3C);
    size_t opt = pe + 24;
    uint16_t nsec = u16(pe + 6);
    uint16_t optSize = u16(pe + 20);
    struct Sec { uint32_t va, vs, rp, rs; };
    std::vector<Sec> secs;
    size_t soff = opt + optSize;
    for (int i = 0; i < nsec; i++) {
        size_t o = soff + i * 40;
        secs.push_back({ u32(o + 12), u32(o + 8), u32(o + 20), u32(o + 16) });
    }
    auto r2o = [&](uint32_t rva) -> size_t {
        for (auto& s : secs) if (s.va <= rva && rva < s.va + std::max(s.vs, s.rs)) return s.rp + (rva - s.va);
        return rva;
    };
    size_t dd = opt + 112;
    size_t eo = r2o(u32(dd));
    uint32_t nnames = u32(eo + 24);
    size_t addrNames = r2o(u32(eo + 32)), addrOrds = r2o(u32(eo + 36)), addrFuncs = r2o(u32(eo + 28));
    for (uint32_t i = 0; i < nnames; i++) {
        size_t no = r2o(u32(addrNames + i * 4));
        std::string name((const char*)d.data() + no);
        if (name == func) {
            uint16_t ord = u16(addrOrds + i * 2);
            return u32(addrFuncs + ord * 4);
        }
    }
    return 0;
}

static uint64_t FindModuleBase(DWORD pid, const std::string& modName) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return 0;
    HMODULE mods[1024];
    DWORD needed = 0;
    uint64_t base = 0;
    if (EnumProcessModulesEx(h, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        for (size_t i = 0; i < needed / sizeof(HMODULE); i++) {
            char name[MAX_PATH] = {};
            if (GetModuleBaseNameA(h, mods[i], name, MAX_PATH) &&
                _stricmp(name, modName.c_str()) == 0) { base = (uint64_t)mods[i]; break; }
        }
    }
    CloseHandle(h);
    return base;
}

static std::string GetArg(int argc, char** argv, const std::string& key) {
    for (int i = 1; i + 1 < argc; i++) if (key == argv[i]) return argv[i + 1];
    return "";
}

static bool HasArg(int argc, char** argv, const std::string& key) {
    for (int i = 1; i < argc; i++) if (key == argv[i]) return true;
    return false;
}

int main(int argc, char** argv) {
    std::string appid = GetArg(argc, argv, "--steam-appid");
    std::string procName = GetArg(argc, argv, "--process");
    std::string launchExe = GetArg(argc, argv, "--launch");
    g_outPath = GetArg(argc, argv, "--out");
    g_gameAssemblyPath = GetArg(argc, argv, "--gameassembly-path");
    if (std::string s = GetArg(argc, argv, "--resolver-rva"); !s.empty()) g_resolverRva = strtoull(s.c_str(), nullptr, 0);
    if (std::string s = GetArg(argc, argv, "--size-hint"); !s.empty()) g_sizeHint = strtoull(s.c_str(), nullptr, 0);
    std::string mod = GetArg(argc, argv, "--module");
    if (!mod.empty()) g_gameAssemblyName = mod;
    int timeoutSec = 180;
    if (std::string s = GetArg(argc, argv, "--timeout"); !s.empty()) timeoutSec = atoi(s.c_str());
    if (g_outPath.empty()) { std::cerr << "ERR --out <metadata-out-path> required\n"; return 2; }
    if (procName.empty() && appid.empty() && launchExe.empty()) {
        std::cerr << "ERR specify --steam-appid <id> (with --process <name>) or --launch <exe>\n"; return 2;
    }

    if (!g_gameAssemblyPath.empty()) {
        g_initRva = ParseExportRva(g_gameAssemblyPath, "il2cpp_init");
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "il2cpp_init RVA=0x%llX resolver RVA=0x%llX", (unsigned long long)g_initRva, (unsigned long long)g_resolverRva);
        Log(tmp);
    }

    if (HasArg(argc, argv, "--kill-existing") && !procName.empty()) {
        DWORD old = FindProcessByName(procName);
        if (old) {
            Log("killing existing process pid=" + std::to_string(old));
            HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, old);
            if (h) { TerminateProcess(h, 0); WaitForSingleObject(h, 10000); CloseHandle(h); }
        }
    }

    DWORD pid = 0;
    if (!launchExe.empty()) {
        STARTUPINFOA si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessA(nullptr, (LPSTR)launchExe.c_str(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
            std::cerr << "ERR CreateProcess failed: " << GetLastError() << "\n"; return 2;
        }
        pid = pi.dwProcessId;
        // Keep handles; main thread stays suspended until debugger continues it.
        g_hProc = pi.hProcess;
        Log("launched (suspended) pid=" + std::to_string(pid));
        // fallthrough to DebugActiveProcess below with g_hProc already set
        if (!DebugActiveProcess(pid)) { std::cerr << "ERR DebugActiveProcess failed: " << GetLastError() << "\n"; return 2; }
        CloseHandle(pi.hThread);
    } else {
        if (!appid.empty()) {
            std::string url = "steam://run/" + appid;
            ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            Log("steam launch: " + url);
        }
        // poll for process
        ULONGLONG deadline = GetTickCount64() + 60000;
        while (GetTickCount64() < deadline) {
            pid = FindProcessByName(procName);
            if (pid) break;
            Sleep(200);
        }
        if (!pid) { std::cerr << "ERR process not found: " << procName << "\n"; return 2; }
        Log("attaching to pid=" + std::to_string(pid));
        g_pid = pid;
        if (!DebugActiveProcess(pid)) { std::cerr << "ERR DebugActiveProcess failed: " << GetLastError() << "\n"; return 2; }
        g_hProc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!g_hProc) { std::cerr << "ERR OpenProcess failed: " << GetLastError() << "\n"; return 2; }
    }
    g_pid = pid;

    Log("debugger attached, waiting for breakpoints...");
    ULONGLONG endTime = GetTickCount64() + (ULONGLONG)timeoutSec * 1000;
    bool bpsSet = false;
    bool done = false;
    std::map<DWORD, BpKind> entryKindByTid;
    std::map<DWORD, uint64_t> returnAddrByTid;
    ULONGLONG lastPoll = 0;

    auto trySetBreakpoints = [&]() {
        if (bpsSet) return;
        uint64_t base = 0;
        if (g_gaBase) base = g_gaBase;
        else {
            base = FindModuleBase(g_pid, g_gameAssemblyName);
            if (base) g_gaBase = base;
        }
        if (!base) return;
        char tmp[160];
        snprintf(tmp, sizeof(tmp), "%s base=0x%llX", g_gameAssemblyName.c_str(), (unsigned long long)base);
        Log(tmp);
        if (g_resolverRva) SetBP(base + g_resolverRva, BP_ResolverEntry);
        if (g_initRva) SetBP(base + g_initRva, BP_InitEntry);
        bpsSet = true;
    };

    while (!done && GetTickCount64() < endTime) {
        DEBUG_EVENT de{};
        if (!WaitForDebugEvent(&de, 250)) {
            if (GetTickCount64() - lastPoll > 500) { lastPoll = GetTickCount64(); trySetBreakpoints(); }
            continue;
        }
        DWORD cont = DBG_CONTINUE;
        switch (de.dwDebugEventCode) {
        case LOAD_DLL_DEBUG_EVENT: {
            if (!bpsSet && de.u.LoadDll.lpBaseOfDll) {
                char name[1024] = {};
                uint32_t n = GetMappedFileNameA(g_hProc, de.u.LoadDll.lpBaseOfDll, name, (uint32_t)(sizeof(name) - 1));
                if (n && std::string(name).find(g_gameAssemblyName) != std::string::npos) {
                    g_gaBase = (uint64_t)de.u.LoadDll.lpBaseOfDll;
                    trySetBreakpoints();
                }
            }
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            const EXCEPTION_RECORD& er = de.u.Exception.ExceptionRecord;
            if (er.ExceptionCode == EXCEPTION_BREAKPOINT) {
                uint64_t addr = (uint64_t)er.ExceptionAddress;
                DWORD tid = de.dwThreadId;
                auto it = g_bps.find(addr);
                if (it != g_bps.end() && (it->second.kind == BP_ResolverEntry || it->second.kind == BP_InitEntry)) {
                    BpKind entryKind = it->second.kind;
                    CONTEXT ctx{};
                    if (GetCtx(tid, ctx)) {
                        uint64_t retAddr = 0;
                        ReadMem(ctx.Rsp, &retAddr, 8);
                        Log("entry BP hit kind=" + std::to_string((int)entryKind) + " ret=0x" + std::to_string(retAddr));
                        RemoveBP(addr); // restore original byte
                        ctx.Rip = addr;
                        ctx.EFlags |= 0x100; // trap flag: single-step the restored instruction
                        g_reinsert[tid] = addr;
                        entryKindByTid[tid] = entryKind;
                        returnAddrByTid[tid] = retAddr;
                        SetBP(retAddr, entryKind == BP_ResolverEntry ? BP_ResolverReturn : BP_InitReturn);
                        SetCtx(tid, ctx);
                    }
                } else if (it != g_bps.end() && (it->second.kind == BP_ResolverReturn || it->second.kind == BP_InitReturn)) {
                    BpKind kind = it->second.kind;
                    CONTEXT ctx{};
                    GetCtx(tid, ctx);
                    RemoveBP(addr);
                    ctx.Rip = addr;
                    ctx.EFlags &= ~0x100ull;
                    SetCtx(tid, ctx);
                    if (kind == BP_ResolverReturn) {
                        uint64_t rax = ctx.Rax;
                        char tmp[256];
                        snprintf(tmp, sizeof(tmp), "resolver returned RAX=0x%llX", (unsigned long long)rax);
                        Log(tmp);
                        HeaderInfo h = ValidateAt(rax, false);
                        Log("validate(RAX, relaxed): " + h.why + " sanity=0x" + std::to_string(h.sanity));
                        if (h.valid) {
                            bool patch = h.sanity != 0xFAB11BAF;
                            if (DumpBuffer(rax, h, patch)) done = true;
                        } else {
                            Log("RAX not a metadata header; falling back to init-return scan");
                            if (ScanForMetadata()) done = true;
                        }
                    } else {
                        Log("il2cpp_init returned; scanning memory for metadata");
                        if (ScanForMetadata()) done = true;
                    }
                }
            } else if (er.ExceptionCode == EXCEPTION_SINGLE_STEP) {
                DWORD tid = de.dwThreadId;
                auto it = g_reinsert.find(tid);
                if (it != g_reinsert.end()) {
                    WriteByte(it->second, 0xCC);
                    g_reinsert.erase(it);
                    CONTEXT ctx{};
                    if (GetCtx(tid, ctx)) { ctx.EFlags &= ~0x100ull; SetCtx(tid, ctx); }
                }
            } else {
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            Log("target exited");
            done = false;
            GetTickCount64(); // no-op
            // exit loop via timeout check below
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
            goto finish;
        default:
            break;
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }

finish:
    // restore any all remaining BP bytes
    for (auto& kv : g_bps) WriteByte(kv.first, kv.second.orig);
    g_bps.clear();
    DebugActiveProcessStop(g_pid);
    if (g_hProc) CloseHandle(g_hProc);
    if (done) { Log("SUCCESS"); return 0; }
    std::cerr << "ERR capture failed (timeout or target exit)\n";
    return 1;
}
