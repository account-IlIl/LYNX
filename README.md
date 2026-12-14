<p align="center"><img src="lynx/assets/logo.png" width="200" alt="LYNX"></p>

# LYNX — live IL2CPP metadata dumping for encrypted games

LYNX recovers decrypted Unity IL2CPP metadata (`global-metadata.dat`) from
running games whose on-disk metadata is encrypted, then feeds it plus
`GameAssembly.dll` to Il2CppDumper for a full dump (`dump.cs`, `script.json`,
IDA/Ghidra scripts, dummy DLLs).

**All source lives under [`lynx/`](lynx/)** — this root README is just the
front door, same pattern as KYRO (`kyro-cleaner/`). Open `lynx/` for the C#
CLI, the native HWBP capture, the vendored Il2CppDumper, and the Flet GUI.

## Quick start

Build the CLI (from the repo root):

```
dotnet build lynx\LiveIl2CppExtractor\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64
```

Then either drive it directly — point it at any game (exe, folder,
`GameAssembly.dll`, or `global-metadata.dat`) and everything else resolves
automatically:

```
LiveIl2CppExtractor --game "E:\path\to\game"          (attach if running, else launch)
LiveIl2CppExtractor --process "GameName" [--wait 120]
LiveIl2CppExtractor --pid 12345
LiveIl2CppExtractor --native-capture --game "E:\SteamLibrary\steamapps\common\CPM2"
```

— or launch the GUI, which wraps the same CLI with live output:

```
cd lynx
run-gui.bat            (Windows, cmd — auto-installs Flet deps)
.\run-gui.ps1          (Windows, PowerShell)
python gui.py
```

Requires .NET 8+ runtime (roll-forward enabled). Run elevated if
`OpenProcess` fails with Access Denied. Full build/run/GUI details:
[`lynx/`](lynx/) below and the in-tree docs.

## Two recovery strategies

1. **Live memory scan (default)** — attaches read-only, scans committed
   readable memory for the decrypted `Il2CppGlobalMetadata` buffer (magic
   `AF 1B B1 FA`), validates the version-specific header, writes
   `global-metadata.dat` + `GameAssembly.dll`, then runs Il2CppDumper.
   Works when the runtime keeps a contiguous plaintext buffer (the common
   case). `--metadata-address 0x...` dumps a known buffer directly.

2. **Native capture (CPM2-class protection)** — some games never keep a
   contiguous plaintext buffer (sanity/version overwritten, sections
   scattered). LYNX relaunches the game with an injected DLL that sets
   **hardware breakpoints (DR0–DR3)** on instructions right after
   metadata-loader calls, reads the header pointer from `RAX` in a VEH
   handler, dumps the buffer, detects the true version by scored layout
   validation, and patches sanity/version in the output. Loader sites are
   auto-discovered (string xref → instruction after the call);
   `--analyze-game` previews them, `--bp-rva 0x...` overrides manually.
   Successful captures save a profile (GameAssembly SHA-256 → sites +
   version) under `profiles/` next to the exe. No debugger attached, no
   code bytes patched; any running instance is killed first.

## Repo layout

- `README.md` + `LICENSE` — front door (this file).
- `lynx/` — everything else:
  - `LiveIl2CppExtractor/` — C# tool: memory reader, magic scanner, header
    validator (incl. scrambled-header version scoring), PE reconstruction,
    Il2CppDumper driver, native-capture orchestration.
  - `NativeCapture/` — C++ injector + hook DLL (HWBP capture), plus the
    earlier debugger-based `capture.cpp` (kept for reference).
  - `Il2CppDumper/` — pristine upstream clone (vendored flat).
  - `gui.py`, `requirements-gui.txt`, `run-gui.bat` / `run-gui.ps1` — Flet
    GUI shell over the CLI (live scan / native capture / diagnose /
    analyze / self-test, folder + file pickers, streaming log).

Outputs land under `output/<timestamp>/` per run: `global-metadata.dat`,
`GameAssembly.dll`, `metadata-info.json` / `capture-info.json`, and `dump/`.
