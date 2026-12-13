// Injected hook DLL: inline-hooks the IL2CPP metadata resolver (and optionally
// il2cpp_init) inside the target, captures the decrypted metadata buffer at the
// moment the loader returns it, writes it to disk, and signals completion via
// a done-marker file. No debugger is attached (BeingDebugged stays 0).
//
// Config (key=value lines) is read from the path in env var LIVECAPTURE_CONFIG
// if set by the injector via a config file it writes; fallback: config.txt
// next to this DLL.

#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <fstream>

static std::string g_moduleName = "GameAssembly.dll";
static std::string g_outPath;
static std::string g_donePath;
static std::string g_logPath;
static uint64_t g_resolverRva = 0;
static uint64_t g_initRva = 0;
static uint64_t g_sizeHint = 0;
static int g_timeoutSec = 180;
static volatile LONG g_done = 0;
static HMODULE g_self = nullptr;

static HANDLE g_logFile = INVALID_HANDLE_VALUE;

static void LogLine(const std::string& s) {
    OutputDebugStringA(s.c_str());
    std::string line = "[" + std::to_string(GetTickCount64()) + "] " + s + "\r\n";
    if (g_logFile != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(g_logFile, line.data(), (DWORD)line.size(), &w, nullptr);
    } else if (!g_logPath.empty()) {
        std::ofstream f(g_logPath, std::ios::app);
        if (f) f << line;
    }
}

// ---------- safe memory ----------
static bool SafeRead(const void* src, void* dst, size_t len) {
    __try {
        memcpy(dst, src, len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static size_t ReadLoose(const uint8_t* addr, std::vector<uint8_t>& out, size_t len) {
    out.assign(len, 0);
    size_t real = 0;
    for (size_t i = 0; i < len; i += 0x1000) {
        size_t want = std::min<size_t>(0x1000, len - i);
        if (SafeRead(addr + i, out.data() + i, want)) real += want;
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

static HeaderInfo ValidateAt(const uint8_t* addr, bool requireMagic) {
    HeaderInfo h;
    std::vector<uint8_t> hdr;
    if (ReadLoose(addr, hdr, 4096) < 512) { h.why = "unreadable"; return h; }
    auto rd32 = [&](size_t o) { return *(const uint32_t*)(hdr.data() + o); };
    auto rdi32 = [&](size_t o) { return *(const int32_t*)(hdr.data() + o); };
    h.sanity = rd32(0);
    const uint32_t MAGIC = 0xFAB11BAF;
    if (requireMagic && h.sanity != MAGIC) { h.why = "bad magic"; return h; }
    int storedVersion = rdi32(4);

    // Struct sizes per version (from upstream Il2CppDumper MetadataClass gates).
    auto methodDefSize = [](int v) {
        int s = 4 * 6 + 8;                    // name,decl,ret,paramStart,genericCtnr,token + flags/iflags/slot/paramCount
        if (v >= 31) s += 4;                  // returnParameterToken
        if (v <= 24) s += 4 * 6;              // customAttrIdx + method/invoker/delegateWrapper/rgctxStart/rgctxCount
        return s;
    };
    auto imageDefSize = [](int v) {
        int s = 4 * 5;                        // name,asm,typeStart,typeCount,entryPoint
        if (v >= 24) s += 4 * 2;              // exportedTypeStart/Count
        if (v >= 19) s += 4;                  // token
        if (v >= 24) s += 4 * 2;              // customAttributeStart/Count (24.1+ approx)
        return s;
    };
    auto assemblyDefSize = [](int v) {
        int s = 4;                            // imageIndex
        if (v >= 24) s += 4;                  // token (24.1+)
        if (v <= 24) s += 4;                  // customAttributeIndex (<=24)
        if (v >= 20) s += 4 * 2;              // referencedAssemblyStart/Count
        s += 44;                              // AssemblyNameDefinition (no hashValueIndex)
        if (v <= 24) s += 4;                  // hashValueIndex (<=24.3 approx)
        return s;
    };
    auto typeDefSize = [](int v) {
        int s = 16 * 4 + 8 * 2 + 4;           // 16 dwords + 8 shorts + bitfield
        if (v >= 19) s += 4;                  // token
        if (v <= 24) s += 4;                  // byrefTypeIndex (<=24.5)
        if (v <= 24) s += 4 * 2;              // rgctxStart/rgctxCount (<=24.1 approx)
        if (v <= 24) s += 4;                  // customAttributeIndex (<=24)
        if (v > 22 && v <= 24) s += 4 * 2;    // delegateWrapper/marshaling (<=22) approx: skip
        return s;
    };

    // Score a specific version's pair layout. Returns score <0 on failure.
    // Several layouts share pair counts (e.g. v27/v29/v31 all have 31 pairs);
    // divisibility + image-sample + contiguity discriminate them.
    auto tryVersion = [&](int version, HeaderInfo& out) -> double {
        int pc = PairCount(version);
        uint64_t cap = g_sizeHint ? g_sizeHint : (512ull * 1024 * 1024);
        struct P { uint32_t off; int32_t sz; };
        std::vector<P> pairs;
        int nonzero = 0, good = 0;
        uint64_t mx = 0;
        for (int i = 0; i < pc; i++) {
            uint32_t off = rd32(8 + i * 8);
            int32_t sz = rdi32(12 + i * 8);
            pairs.push_back({ off, sz });
            if (sz < 0) { out.why = "negative size pair " + std::to_string(i); return -1; }
            if (sz == 0 && off == 0) continue;
            nonzero++;
            uint64_t end = (uint64_t)off + (uint64_t)sz;
            if ((uint64_t)off < (uint64_t)(8 + pc * 8 - 8) || end > cap) continue;
            good++; mx = std::max(mx, end);
        }
        if (nonzero < 8) { out.why = "too few sections"; return -1; }
        if (good < nonzero * 0.9) { out.why = "section bounds fail"; return -1; }
        if (mx < (uint64_t)(8 + pc * 8) + 0x1000) { out.why = "size implausibly small"; return -1; }
        uint32_t strOff = pairs[2].off; int32_t strSize = pairs[2].sz;
        if (strSize < 64 || strOff == 0) { out.why = "string heap missing"; return -1; }
        std::vector<uint8_t> sample;
        ReadLoose(addr + strOff, sample, 512);
        int printable = 0;
        for (uint8_t b : sample) if (b == 0 || (b >= 0x20 && b < 0x7F)) printable++;
        if (!sample.empty() && printable < (int)sample.size() * 0.95) { out.why = "string heap not text"; return -1; }

        double score = 1.0;
        // contiguity: sections laid out back-to-back in pair order
        int cont = 0, adj = 0;
        for (size_t i = 0; i + 1 < pairs.size(); i++) {
            if ((pairs[i].off == 0 && pairs[i].sz == 0) || (pairs[i+1].off == 0 && pairs[i+1].sz == 0)) continue;
            adj++;
            if ((uint64_t)pairs[i+1].off == (uint64_t)pairs[i].off + (uint32_t)pairs[i].sz) cont++;
        }
        if (adj) score += (double)cont / adj;
        // divisibility bonuses
        if (pairs[5].sz > 0 && pairs[5].sz % methodDefSize(version) == 0) score += 3.0;
        int imgIdx = 20 + (version <= 24 ? 1 : 0);
        if (pairs[imgIdx].sz > 0 && pairs[imgIdx].sz % imageDefSize(version) == 0) score += 2.0;
        if (pairs[imgIdx + 1].sz > 0 && pairs[imgIdx + 1].sz % assemblyDefSize(version) == 0) score += 2.0;
        if (pairs[19].sz > 0 && pairs[19].sz % typeDefSize(version) == 0) score += 1.0;
        // image[0] + typeDef[0] sanity with this version's images index
        {
            std::vector<uint8_t> im;
            ReadLoose(addr + pairs[imgIdx].off, im, 16);
            if (im.size() >= 16) {
                uint32_t nameIdx = *(uint32_t*)im.data();
                int32_t asmIdx = *(int32_t*)(im.data() + 4);
                uint32_t typeCount = *(uint32_t*)(im.data() + 12);
                if (nameIdx >= (uint32_t)strSize || asmIdx < 0 || asmIdx > 4096 || typeCount == 0 || typeCount > 10000000)
                    return -1;
                score += 2.0;
            }
            std::vector<uint8_t> td;
            ReadLoose(addr + pairs[19].off, td, 4);
            if (td.size() >= 4 && *(uint32_t*)td.data() >= (uint32_t)strSize) return -1;
        }
        out.valid = true;
        out.version = version;
        out.computedSize = mx;
        if (g_sizeHint && g_sizeHint >= mx && g_sizeHint - mx < 4ull * 1024 * 1024) out.computedSize = g_sizeHint;
        out.why = "ok v" + std::to_string(version) + " size=" + std::to_string(out.computedSize);
        return score;
    };

    if (storedVersion >= 16 && storedVersion <= 35 && tryVersion(storedVersion, h) >= 0) return h;
    if (!requireMagic) {
        double bestScore = -1;
        HeaderInfo best;
        for (int v = 16; v <= 35; v++) {
            if (v == storedVersion) continue;
            HeaderInfo cand = h;
            cand.valid = false;
            double sc = tryVersion(v, cand);
            if (sc > bestScore) { bestScore = sc; best = cand; }
        }
        if (bestScore >= 0) {
            best.sanity = h.sanity;
            best.why += " (sanity/version scrambled; version detected by scoring)";
            return best;
        }
        h.why = "no version layout validates (stored version=" + std::to_string(storedVersion) + ")";
        return h;
    }
    h.why = "version out of range: " + std::to_string(storedVersion);
    return h;
}

static bool DumpBuffer(const uint8_t* addr, const HeaderInfo& h, bool patchMagic, const char* source) {
    if (InterlockedCompareExchange(&g_done, 1, 0) != 0) return false; // another thread claimed it
    std::ofstream f(g_outPath, std::ios::binary);
    if (!f) { LogLine("ERR cannot open output " + g_outPath); return false; }
    const size_t blk = 1024 * 1024;
    size_t zeroFilled = 0;
    for (uint64_t done = 0; done < h.computedSize; done += blk) {
        size_t want = (size_t)std::min<uint64_t>(blk, h.computedSize - done);
        std::vector<uint8_t> buf;
        size_t got = ReadLoose(addr + done, buf, want);
        zeroFilled += want - got;
        f.write((const char*)buf.data(), want);
    }
    f.close();
    if (patchMagic) {
        std::fstream pf(g_outPath, std::ios::binary | std::ios::in | std::ios::out);
        uint32_t magic = 0xFAB11BAF;
        pf.seekp(0); pf.write((const char*)&magic, 4);
        int32_t ver = h.version;
        pf.seekp(4); pf.write((const char*)&ver, 4);
    }
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "DUMPPED via %s: %s (%llu bytes, %s%s, zeroFilled=%zu)",
             source, g_outPath.c_str(), (unsigned long long)h.computedSize, h.why.c_str(),
             patchMagic ? ", magic/version patched" : "", zeroFilled);
    LogLine(tmp);
    if (!g_donePath.empty()) {
        std::ofstream df(g_donePath);
        df << "OK " << tmp << "\n";
    }
    return true;
}

// ---------- inline hook ----------
struct Hook {
    uint8_t* target = nullptr;
    uint8_t* trampoline = nullptr;
    std::vector<uint8_t> origBytes;
    size_t stolen = 0;
    bool installed = false;

    bool Install(uint8_t* fn, size_t hookLen) {
        // stolen = instructions covering >= hookLen bytes; caller computed via table below passed in origBytes sizing.
        // Here: stolen given by member pre-set from InstallWithSteal.
        (void)fn; (void)hookLen;
        return false;
    }
};

// Suspend every other thread so a multi-byte patch cannot be observed torn
// by a thread entering the function concurrently.
static std::vector<HANDLE> SuspendOtherThreads() {
    std::vector<HANDLE> hs;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return hs;
    DWORD pid = GetCurrentProcessId();
    DWORD me = GetCurrentThreadId();
    THREADENTRY32 te{}; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != me) {
                HANDLE h = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (h) { SuspendThread(h); hs.push_back(h); }
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return hs;
}

static void ResumeThreads(std::vector<HANDLE>& hs) {
    for (HANDLE h : hs) { ResumeThread(h); CloseHandle(h); }
    hs.clear();
}

// Generic installer: caller provides stolen length (validated by disassembly offline).
static bool InstallHook(uint8_t* target, size_t stolen, void* hookFn, uint8_t*& trampOut, std::vector<uint8_t>& origOut) {
    if (!target || stolen < 12) return false;
    uint8_t* tramp = (uint8_t*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return false;
    auto suspended = SuspendOtherThreads();
    origOut.assign(target, target + stolen);
    memcpy(tramp, target, stolen);
    {
        char hx[256] = {};
        for (size_t i = 0; i < stolen && i < 16; i++) sprintf_s(hx + strlen(hx), sizeof(hx) - strlen(hx), "%02X ", origOut[i]);
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "hook target=%p stolen=%zu tramp=%p bytes: %s", (void*)target, stolen, (void*)tramp, hx);
        LogLine(tmp);
    }
    // trampoline: mov rax, target+stolen ; jmp rax
    uint8_t* p = tramp + stolen;
    p[0] = 0x48; p[1] = 0xB8;
    uint64_t back = (uint64_t)(target + stolen);
    memcpy(p + 2, &back, 8);
    p[10] = 0xFF; p[11] = 0xE0;
    trampOut = tramp;

    DWORD oldProt = 0;
    if (!VirtualProtect(target, stolen, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    uint8_t patch[16];
    patch[0] = 0x48; patch[1] = 0xB8;
    uint64_t hookAddr = (uint64_t)hookFn;
    memcpy(patch + 2, &hookAddr, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;
    for (size_t i = 12; i < stolen; i++) patch[i] = 0x90; // nop pad
    memcpy(target, patch, stolen);
    FlushInstructionCache(GetCurrentProcess(), target, stolen);
    DWORD tmp = 0;
    VirtualProtect(target, stolen, oldProt, &tmp);
    ResumeThreads(suspended);
    return true;
}

static void RemoveHook(uint8_t* target, const std::vector<uint8_t>& orig) {
    if (!target || orig.empty()) return;
    auto suspended = SuspendOtherThreads();
    DWORD oldProt = 0;
    if (VirtualProtect(target, orig.size(), PAGE_EXECUTE_READWRITE, &oldProt)) {
        memcpy(target, orig.data(), orig.size());
        FlushInstructionCache(GetCurrentProcess(), target, orig.size());
        DWORD tmp = 0;
        VirtualProtect(target, orig.size(), oldProt, &tmp);
    }
    ResumeThreads(suspended);
}

// ---------- hooks ----------
using ResolverFn = void* (__fastcall*)(void*);
using InitFn = void (__fastcall*)(const char*);
static uint8_t* g_resolverTramp = nullptr;
static uint8_t* g_initTramp = nullptr;
static uint8_t* g_resolverTarget = nullptr;
static uint8_t* g_initTarget = nullptr;
static std::vector<uint8_t> g_resolverOrig, g_initOrig;

static bool ScanForMetadata() {
    const uint8_t pat[4] = { 0xAF, 0x1B, 0xB1, 0xFA };
    HANDLE self = GetCurrentProcess();
    uint64_t addr = 0;
    const uint64_t maxAddr = 0x00007FFF'FFFFFFFFull;
    while (addr < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(self, (LPCVOID)addr, &mbi, sizeof(mbi))) break;
        uint64_t base = (uint64_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;
        if (size == 0) break;
        bool readable = mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_NOACCESS) && !(mbi.Protect & PAGE_GUARD);
        uint32_t p = mbi.Protect & 0xFF;
        readable = readable && (p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                                 p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY);
        if (readable) {
            std::vector<uint8_t> buf;
            size_t got = ReadLoose((const uint8_t*)base, buf, (size_t)size);
            if (got > 0) {
                for (size_t i = 0; i + 4 <= buf.size(); i++) {
                    if (memcmp(buf.data() + i, pat, 4) != 0) continue;
                    uint64_t cand = base + i;
                    if (cand & 3) continue;
                    HeaderInfo h = ValidateAt((const uint8_t*)cand, true);
                    if (h.valid) {
                        char tmp[256];
                        snprintf(tmp, sizeof(tmp), "scan found metadata @0x%llX", (unsigned long long)cand);
                        LogLine(tmp);
                        return DumpBuffer((const uint8_t*)cand, h, false, "memory-scan@il2cpp_init-return");
                    }
                }
            }
        }
        uint64_t next = base + size;
        if (next <= addr) break;
        addr = next;
    }
    return false;
}

static void* __fastcall HookResolver(void* a1) {
    OutputDebugStringA("HookResolver entered\n");
    void* r = ((ResolverFn)g_resolverTramp)(a1);
    LogLine("HookResolver trampoline returned");
    if (GetEnvironmentVariableA("LIVECAPTURE_SKIP_VALIDATE", nullptr, 0) > 0) return r;
    if (!g_done && r) {
        HeaderInfo h = ValidateAt((const uint8_t*)r, false);
        char tmp[384];
        snprintf(tmp, sizeof(tmp), "resolver returned %p validate(relaxed): %s sanity=0x%08X", r, h.why.c_str(), h.sanity);
        LogLine(tmp);
        if (h.valid) DumpBuffer((const uint8_t*)r, h, h.sanity != 0xFAB11BAF, "resolver-return");
        else if (!g_done) {
            LogLine("resolver validation failed; scanning memory as fallback");
            ScanForMetadata();
        }
    }
    return r;
}

// ---- INT3 + VEH capture at the wrapper's post-loader-call site ----
// The loader function executes completely untouched; a single 0xCC byte at the
// instruction right after the loader call catches RAX (returned header ptr).
static uint8_t* g_bpAddr = nullptr;
static uint8_t g_bpOrig = 0;
static volatile LONG g_bpActive = 0;

static bool PatchByte(uint8_t* addr, uint8_t b) {
    DWORD oldProt = 0;
    if (!VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    *addr = b;
    FlushInstructionCache(GetCurrentProcess(), addr, 1);
    DWORD tmp = 0;
    VirtualProtect(addr, 1, oldProt, &tmp);
    return true;
}

static volatile LONG g_haveCapture = 0;
static uint8_t* g_capturedRax = nullptr;

static std::vector<uint64_t> g_bpSites; // absolute VAs, up to 4 (DR0..DR3)

static LONG CALLBACK VehHandler(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* ctx = ep->ContextRecord;
    uint64_t dr[4] = { ctx->Dr0, ctx->Dr1, ctx->Dr2, ctx->Dr3 };
    int hitSlot = -1;
    for (int i = 0; i < 4; i++)
        if ((ctx->Dr6 & (1ull << i)) && ctx->Rip == dr[i] && dr[i] != 0) hitSlot = i;
    if (hitSlot < 0) return EXCEPTION_CONTINUE_SEARCH;
    ctx->Dr0 = ctx->Dr1 = ctx->Dr2 = ctx->Dr3 = 0;
    ctx->Dr7 &= ~0x55ull; // disable L0..L3
    g_capturedRax = (uint8_t*)ctx->Rax; // defer validate+dump to worker thread
    InterlockedExchange(&g_haveCapture, 1);
    char tmp[160];
    snprintf(tmp, sizeof(tmp), "HWBP hit slot=%d addr=0x%llX RAX=%p", hitSlot,
             (unsigned long long)dr[hitSlot], (void*)g_capturedRax);
    LogLine(tmp);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static std::set<DWORD> g_armedThreads;

// Sets a hardware execute breakpoint (DR0) on the capture address in every
// current thread of this process. No code bytes are modified.
static void ArmHwBreakpoint() {
    DWORD pid = GetCurrentProcessId();
    DWORD me = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{}; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            DWORD tid = te.th32ThreadID;
            if (te.th32OwnerProcessID != pid || tid == me || g_armedThreads.count(tid)) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
            if (!h) continue;
            SuspendThread(h);
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &ctx)) {
                ctx.Dr6 = 0;
                uint64_t* drs[4] = { &ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3 };
                for (int slot = 0; slot < 4; slot++) {
                    ctx.Dr7 &= ~(1ull << (slot * 2));                              // clear L
                    ctx.Dr7 &= ~(0x3ull << (16 + slot * 4));                       // clear R/W
                    ctx.Dr7 &= ~(0x3ull << (18 + slot * 4));                       // clear LEN
                    if (slot < (int)g_bpSites.size()) {
                        *drs[slot] = g_bpSites[slot];
                        ctx.Dr7 |= (1ull << (slot * 2));                           // enable L, exec, len=1
                    }
                }
                ctx.Dr7 &= ~(1ull << 13);                                          // GD off
                if (SetThreadContext(h, &ctx)) g_armedThreads.insert(tid);
            }
            ResumeThread(h);
            CloseHandle(h);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

// Clears DR0 breakpoints from all threads (cleanup on timeout).
static void DisarmHwBreakpoint() {
    DWORD pid = GetCurrentProcessId();
    DWORD me = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{}; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            DWORD tid = te.th32ThreadID;
            if (te.th32OwnerProcessID != pid || tid == me) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
            if (!h) continue;
            SuspendThread(h);
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &ctx)) {
                bool ours = false;
                for (uint64_t s : g_bpSites)
                    if (ctx.Dr0 == s || ctx.Dr1 == s || ctx.Dr2 == s || ctx.Dr3 == s) ours = true;
                if (ours) {
                    ctx.Dr0 = ctx.Dr1 = ctx.Dr2 = ctx.Dr3 = 0;
                    ctx.Dr7 &= ~0x55ull;
                    SetThreadContext(h, &ctx);
                }
            }
            ResumeThread(h);
            CloseHandle(h);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static void __fastcall HookInit(const char* name) {
    ((InitFn)g_initTramp)(name);
    if (!g_done) {
        LogLine("il2cpp_init returned; scanning memory for metadata");
        if (ScanForMetadata()) { /* done */ }
    }
}

// ---------- config / worker ----------
static std::map<std::string, std::string> ReadConfig() {
    std::map<std::string, std::string> cfg;
    char envPath[1024] = {};
    std::string path;
    if (GetEnvironmentVariableA("LIVECAPTURE_CONFIG", envPath, sizeof(envPath))) path = envPath;
    if (path.empty()) {
        char dllPath[1024] = {};
        GetModuleFileNameA(g_self, dllPath, sizeof(dllPath));
        path = dllPath;
        size_t pos = path.find_last_of("\\/");
        path = (pos == std::string::npos) ? "capture_config.txt" : path.substr(0, pos + 1) + "capture_config.txt";
    }
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        cfg[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return cfg;
}

static DWORD WINAPI Worker(LPVOID) {
    auto cfg = ReadConfig();
    auto getS = [&](const char* k, const std::string& dflt) {
        auto it = cfg.find(k); return it == cfg.end() ? dflt : it->second;
    };
    g_moduleName = getS("module", g_moduleName);
    g_outPath = getS("out_path", "");
    g_donePath = getS("done_path", "");
    g_logPath = getS("log_path", g_outPath + ".log");
    if (std::string s = getS("resolver_rva", "0"); !s.empty()) g_resolverRva = strtoull(s.c_str(), nullptr, 0);
    uint64_t bpRva = 0;
    if (std::string s = getS("bp_rva", "0"); !s.empty()) bpRva = strtoull(s.c_str(), nullptr, 0);
    std::vector<uint64_t> bpRvas;
    {
        std::string list = getS("bp_rvas", "");
        if (list.empty() && bpRva) list = getS("bp_rva", "");
        size_t start = 0;
        while (start < list.size()) {
            size_t comma = list.find(',', start);
            std::string tok = list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            if (!tok.empty()) bpRvas.push_back(strtoull(tok.c_str(), nullptr, 0));
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }
    if (std::string s = getS("init_rva", "0"); !s.empty()) g_initRva = strtoull(s.c_str(), nullptr, 0);
    if (std::string s = getS("size_hint", "0"); !s.empty()) g_sizeHint = strtoull(s.c_str(), nullptr, 0);
    if (std::string s = getS("timeout_sec", "180"); !s.empty()) g_timeoutSec = atoi(s.c_str());
    size_t resolverSteal = (size_t)atoi(getS("resolver_steal", "17").c_str());
    size_t initSteal = (size_t)atoi(getS("init_steal", "16").c_str());

    if (!g_logPath.empty()) {
        g_logFile = CreateFileA(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    LogLine("worker start out=" + g_outPath);

    uint64_t deadline = GetTickCount64() + (uint64_t)g_timeoutSec * 1000;
    HMODULE mod = nullptr;
    while (GetTickCount64() < deadline) {
        mod = GetModuleHandleA(g_moduleName.c_str());
        if (mod) break;
        Sleep(25);
    }
    if (!mod) {
        LogLine("timeout waiting for module " + g_moduleName);
        if (!g_donePath.empty()) { std::ofstream df(g_donePath); df << "FAIL module timeout\n"; }
        return 0;
    }
    uint8_t* base = (uint8_t*)mod;
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "module %s @%p", g_moduleName.c_str(), (void*)base);
    LogLine(tmp);

    if (!bpRvas.empty()) {
        for (uint64_t rva : bpRvas) g_bpSites.push_back((uint64_t)base + rva);
        g_bpAddr = (uint8_t*)g_bpSites[0];
        AddVectoredExceptionHandler(1, &VehHandler);
        ArmHwBreakpoint();
        InterlockedExchange(&g_bpActive, 1);
        char tmp2[256];
        snprintf(tmp2, sizeof(tmp2), "HWBP capture armed at %zu site(s), first=0x%llX",
                 g_bpSites.size(), (unsigned long long)g_bpSites[0]);
        LogLine(tmp2);
    }
    if (bpRvas.empty() && g_resolverRva) {
        g_resolverTarget = base + g_resolverRva;
        if (InstallHook(g_resolverTarget, resolverSteal, (void*)&HookResolver, g_resolverTramp, g_resolverOrig))
            LogLine("resolver hook installed");
        else LogLine("resolver hook FAILED");
    }
    if (g_initRva) {
        g_initTarget = base + g_initRva;
        if (InstallHook(g_initTarget, initSteal, (void*)&HookInit, g_initTramp, g_initOrig))
            LogLine("il2cpp_init hook installed");
        else LogLine("il2cpp_init hook FAILED");
    }

    while (!g_done && GetTickCount64() < deadline) {
        if (g_haveCapture && !g_done) {
            uint8_t* rax = g_capturedRax;
            HeaderInfo h = rax ? ValidateAt(rax, false) : HeaderInfo{};
            char tmp[384];
            snprintf(tmp, sizeof(tmp), "worker processing capture RAX=%p validate: %s sanity=0x%08X",
                     (void*)rax, h.why.c_str(), h.sanity);
            LogLine(tmp);
            if (h.valid) DumpBuffer(rax, h, h.sanity != 0xFAB11BAF, "wrapper-int3");
            else {
                LogLine("RAX validation failed; scanning memory as fallback");
                ScanForMetadata();
            }
            break;
        }
        static uint64_t lastArm = 0;
        if (!g_bpSites.empty() && GetTickCount64() - lastArm > 500) { lastArm = GetTickCount64(); ArmHwBreakpoint(); }
        // Fallback: periodically scan own memory for a contiguous plaintext buffer
        // (covers games where the loader-return site was missed but the buffer
        // exists transiently after init).
        static uint64_t lastScan = 0;
        if (!g_done && GetTickCount64() - lastScan > 8000) {
            lastScan = GetTickCount64();
            LogLine("periodic memory scan fallback...");
            ScanForMetadata();
        }
        Sleep(20);
        static uint64_t lastBeat = 0;
        if (GetTickCount64() - lastBeat > 2000) { lastBeat = GetTickCount64(); LogLine("worker waiting..."); }
    }

    if (g_bpAddr) DisarmHwBreakpoint();
    RemoveHook(g_resolverTarget, g_resolverOrig);
    RemoveHook(g_initTarget, g_initOrig);

    if (!g_done && !g_donePath.empty()) {
        // only write FAIL marker if dump didn't already write OK
        if (GetFileAttributesA(g_donePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::ofstream df(g_donePath); df << "FAIL timeout (hooks removed, no dump)\n";
        }
    }
    LogLine(g_done ? "worker done OK" : "worker done FAIL");
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        HANDLE th = CreateThread(nullptr, 0, &Worker, nullptr, 0, nullptr);
        if (th) CloseHandle(th);
    }
    return TRUE;
}
