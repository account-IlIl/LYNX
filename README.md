# LYNX — live IL2CPP metadata dumping for encrypted games

Point the tool at any game — exe, folder, `GameAssembly.dll`, or
`global-metadata.dat` — with `--game <path>`; everything else (exe, module,
metadata hint, Steam app id) is resolved automatically. `--analyze-game`
shows the resolution and auto-discovered loader sites without launching.

Two recovery strategies, depending on how the game protects its metadata:

## 1. Live memory scan (default)

```
LiveIl2CppExtractor --game "E:\path\to\game"          (attach if running, else launch)
LiveIl2CppExtractor --process "GameName" [--wait 120]
LiveIl2CppExtractor --pid 12345
LiveIl2CppExtractor --launch "E:\path\game.exe" --wait 180
```

Attaches read-only (`OpenProcess`/`VirtualQueryEx`/`ReadProcessMemory`), scans
committed readable memory for the decrypted `Il2CppGlobalMetadata` buffer
(magic `AF 1B B1 FA`), validates the version-specific header (section bounds,
string heap, first image/type definitions), writes `global-metadata.dat` +
`GameAssembly.dll`, then runs Il2CppDumper. Works when the runtime keeps a
contiguous plaintext buffer (the common case). `--metadata-address 0x...`
dumps a known buffer directly (also handles scrambled sanity/version).

## 2. Native capture (CPM2-class protection)

Some games (e.g. **Car Parking Multiplayer 2**) never keep a contiguous
plaintext buffer: the loader memory-maps the decrypted file with its
sanity/version overwritten (`JNTM`/custom tag) and sections scattered, so no
magic exists in memory at any point after startup. For those:

```
LiveIl2CppExtractor --native-capture --game "E:\SteamLibrary\steamapps\common\CPM2"
```

This relaunches the game with an injected DLL (`NativeCapture/`) that sets
**hardware breakpoints (DR0–DR3)** on instructions right after metadata-loader
calls, reads the returned header pointer from `RAX` in a VEH handler, dumps the
buffer, detects the true metadata version by scored layout validation, and
patches sanity/version in the output. The breakpoint sites are discovered
automatically: the tool xrefs the `"global-metadata.dat"` string in
GameAssembly and takes the instruction after the following call
(`--analyze-game` previews them; `--bp-rva 0x...` overrides manually).
Successful captures save a profile (GameAssembly SHA-256 → sites + version)
under `profiles/` next to the exe, reused on later runs of the same binary.
No debugger is attached and no code bytes are patched — CPM2's protection
kills processes that do either. Any running instance is killed first.
`inject.exe`/`capture_hook.dll` are built automatically with MSVC `cl.exe`
(VS2022 BuildTools C++ workload) when missing; see `NativeCapture/`.

> Direct exe launch needs `steam_appid.txt` next to the game exe —
> `--steam-appid <id>` creates it when missing. A `steam_appid.txt` with
> `4252340` was left in your CPM2 folder during development of this tool.

## Build

```
dotnet build LiveIl2CppExtractor\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64
dotnet build Il2CppDumper\Il2CppDumper\Il2CppDumper.csproj -c Release -f net8.0
LiveIl2CppExtractor --selftest   # scanner self-test (fabricated buffer)
```

Requires .NET 8+ runtime (roll-forward to newer runtimes is enabled).
Run elevated if `OpenProcess` fails with Access Denied.

## Outputs (per run, under `output/<timestamp>/`)

- `global-metadata.dat` — decrypted metadata (magic/version restored)
- `GameAssembly.dll` — copied from disk (or reconstructed from memory with `--module-from-memory`)
- `metadata-info.json` / `capture-info.json` — addresses, version, section table
- `dump/` — Il2CppDumper output (`dump.cs`, `script.json`, IDA/Ghidra scripts, dummy DLLs)

## GUI (Flet)

`gui.py` is a Flet desktop shell over the CLI — no logic duplicated, every
button builds the matching CLI args, streams stdout/stderr live, and reports
exit code + output dir. Install deps once (`pip install -r requirements-gui.txt`,
or just run the launcher which does it):

```
run-gui.bat            (Windows, cmd)
.\run-gui.ps1          (Windows, PowerShell)
python gui.py          (manual)   /   flet run gui.py
```

Modes in the GUI map 1:1 to the CLI: **Live scan** (`--game`/`--process`/
`--pid`/`--launch` + `--wait`/`--poll`), **Native capture**
(`--native-capture --game` + optional `--bp-rva` + `--capture-timeout`),
**Diagnose** (`--diagnose`, optional `--probe`), **Analyze game**
(`--analyze-game`, no launch), **Self-test**. The GUI auto-locates
`LiveIl2CppExtractor.exe` under `LiveIl2CppExtractor\bin\x64\Release\net8.0\`;
point `LYNX_EXE` env var at a custom build if needed. Run elevated if
`OpenProcess` fails with Access Denied — same as the CLI.

## Layout

- `LiveIl2CppExtractor/` — C# tool: process memory reader, magic scanner,
  header validator (incl. scrambled-header version scoring), PE module
  reconstruction, Il2CppDumper driver, native-capture orchestration.
- `NativeCapture/` — C++ injector + hook DLL (HWBP capture), plus
  `capture.cpp`, an earlier debugger-based variant (kept for reference;
  CPM2's anti-debug kills it, the injection path does not).
- `Il2CppDumper/` — pristine upstream clone.
- `gui.py` + `requirements-gui.txt` + `run-gui.bat`/`run-gui.ps1` — Flet GUI shell (see above).
