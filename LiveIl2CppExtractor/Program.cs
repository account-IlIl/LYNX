using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace LiveIl2CppExtractor;

internal static class Program
{
    private static int Main(string[] args)
    {
        var opt = ParseArgs(args);
        if (opt.Help) { Usage(); return 0; }

        try
        {
            if (opt.SelfTest) return SelfTest();

            string outDir = opt.Out ?? Path.Combine(Directory.GetCurrentDirectory(),
                "output", DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            Directory.CreateDirectory(outDir);
            Console.WriteLine($"output dir: {outDir}");

            if (opt.AnalyzeGame) return RunAnalyzeGame(opt);

            if (opt.NativeCapture) return RunNativeCapture(opt, outDir);

            if (opt.Game != null && opt.Pid == null && opt.ProcessName == null && opt.Launch == null)
            {
                var gi0 = ResolveGameInfo(opt);
                Console.WriteLine($"game: exe={gi0.ExePath}");
                EnsureSteamAppIdFile(gi0.GameDir, gi0.SteamAppId);
                opt.MetadataHint ??= gi0.MetadataHint;
                string exeName = Path.GetFileNameWithoutExtension(gi0.ExePath);
                if (Process.GetProcessesByName(exeName).Length > 0)
                {
                    Console.WriteLine($"game already running ({exeName}); attaching");
                    opt.ProcessName = exeName;
                }
                else opt.Launch = gi0.ExePath;
            }

            int pid = ResolvePid(opt, out Process? launched);
            using var proc = Process.GetProcessById(pid);
            Console.WriteLine($"attached: {proc.ProcessName} (pid {pid})");

            var mod = ModuleDumper.FindModule(proc, opt.Module);
            if (mod == null)
            {
                if (opt.WaitSeconds > 0)
                {
                    Console.WriteLine($"[!] {opt.Module} not loaded yet, waiting up to {opt.WaitSeconds}s...");
                    mod = WaitForModule(proc, opt.Module, opt.WaitSeconds);
                }
                if (mod == null)
                    throw new InvalidOperationException(
                        $"{opt.Module} not loaded in pid {pid}. Is this an IL2CPP build, and has it finished loading? " +
                        $"Modules seen: {ListModuleNames(proc)}");
            }
            Console.WriteLine($"module: {mod.Name} base=0x{mod.Base:X} size=0x{mod.Size:X} file={mod.FilePath}");

            string? hintPath = opt.MetadataHint ?? ModuleDumper.FindMetadataHint(mod);
            long? sizeHint = null;
            if (hintPath != null && File.Exists(hintPath))
            {
                sizeHint = new FileInfo(hintPath).Length;
                byte[] head = new byte[4];
                using (var fs = File.OpenRead(hintPath)) fs.ReadExactly(head);
                bool encrypted = !head.AsSpan().SequenceEqual(MetadataScanner.Magic);
                Console.WriteLine($"on-disk metadata: {hintPath} ({sizeHint.Value / 1024.0:F0} KiB) — {(encrypted ? "ENCRYPTED (bad magic), live dump required" : "plaintext")}; using its size as a hint");
            }

            using var mem = new ProcessMemory(pid);

            if (opt.ProbeAddress is ulong probeAddr)
            {
                int len = opt.ProbeLength;
                byte[] buf = new byte[len];
                mem.Read(probeAddr, buf, 0, len);
                var r = mem.QueryRegion(probeAddr);
                Console.WriteLine($"probe 0x{probeAddr:X} region: {(r == null ? "?" : $"base=0x{r.Value.Base:X} size={r.Value.Size / 1024}KiB protect=0x{r.Value.Protect:X} type=0x{r.Value.Type:X} off={(probeAddr - r.Value.Base) / 1024}KiB")}");
                Console.WriteLine($"mapped file: {mem.GetMappedFileName(probeAddr) ?? "(none)"}");
                for (int i = 0; i < len; i += 16)
                {
                    int n = Math.Min(16, len - i);
                    string hex = Convert.ToHexString(buf.AsSpan(i, n)).PadRight(32);
                    string asc = new string(buf.AsSpan(i, n).ToArray().Select(b => b >= 0x20 && b < 0x7F ? (char)b : '.').ToArray());
                    Console.WriteLine($"  {probeAddr + (ulong)i:X}: {hex}  {asc}");
                }
                if (len >= 8)
                {
                    int ver = BitConverter.ToInt32(buf, 4);
                    Console.WriteLine($"dwords: sanity=0x{BitConverter.ToUInt32(buf, 0):X8} version={ver}");
                    if (ver >= 16 && ver <= 35)
                    {
                        int pc = MetadataScanner.PairCount(ver);
                        Console.WriteLine($"pairs (count={pc} for v{ver}):");
                        for (int i = 0; i < Math.Min(pc, (len - 8) / 8); i++)
                            Console.WriteLine($"  pair[{i,2}] off={BitConverter.ToUInt32(buf, 8 + i * 8),10} size={BitConverter.ToInt32(buf, 12 + i * 8),10}");
                    }
                }
                return 0;
            }

            if (opt.Diagnose)
            {
                Console.WriteLine("[*] diagnose: magic-hit report");
                MetadataScanner.DiagnoseMagic(mem, sizeHint, m => Console.WriteLine(m));
                Console.WriteLine("[*] diagnose: version-dword header scan (magic-agnostic)");
                var hdrs = MetadataScanner.DiagnoseHeaders(mem, sizeHint, m => Console.WriteLine(m));
                foreach (var h in hdrs.Take(5))
                    Console.WriteLine($"[+] header-scan candidate @0x{h.Address:X}: {h.Why}");
                Console.WriteLine("[*] diagnose: string-heap pattern search");
                MetadataScanner.DiagnosePattern(mem, new byte[] { 0, (byte)'m', (byte)'s', (byte)'c', (byte)'o', (byte)'r', (byte)'l', (byte)'i', (byte)'b', 0 },
                    "\\0mscorlib\\0", m => Console.WriteLine(m));
                MetadataScanner.DiagnosePattern(mem, Encoding.ASCII.GetBytes("Assembly-CSharp"),
                    "Assembly-CSharp", m => Console.WriteLine(m));
                return 0;
            }

            MetadataScanner.Candidate? best = null;

            if (opt.MetadataAddress is ulong forced)
            {
                Console.WriteLine($"[*] validating forced metadata address 0x{forced:X}...");
                if (!MetadataScanner.TryValidateAt(mem, forced, sizeHint, out var c))
                    throw new InvalidOperationException($"no valid metadata header at 0x{forced:X}. The buffer may not be decrypted yet, or the address is wrong.");
                best = c;
            }
            else
            {
                var deadline = DateTime.UtcNow.AddSeconds(opt.WaitSeconds);
                while (true)
                {
                    Console.WriteLine("[*] scanning process memory for decrypted Il2CppGlobalMetadata (magic AF 1B B1 FA)...");
                    var sw = Stopwatch.StartNew();
                    var found = MetadataScanner.Scan(mem, sizeHint, msg => Console.WriteLine(msg));
                    sw.Stop();
                    Console.WriteLine($"[*] scan done in {sw.Elapsed.TotalSeconds:F1}s: {found.Count} valid candidate(s)");
                    if (found.Count > 0) { best = found[0]; break; }

                    if (DateTime.UtcNow >= deadline || opt.WaitSeconds == 0)
                        throw new InvalidOperationException(
                            "No valid decrypted metadata found in memory. The game may not have finished il2cpp_init yet " +
                            "(retry with --wait 120 after launch), or metadata has no contiguous plaintext buffer " +
                            "(scrambled sanity/version or per-section decrypt) — use --native-capture --game <path> for those.");
                    Console.WriteLine($"[!] nothing yet, retrying in {opt.PollSeconds}s (deadline {opt.WaitSeconds}s)...");
                    Thread.Sleep(TimeSpan.FromSeconds(opt.PollSeconds));
                    if (proc.HasExited) throw new InvalidOperationException("target process exited while waiting");
                }
            }

            Console.WriteLine($"[+] metadata @ 0x{best!.Address:X}: {best.Why}");
            int xrefs = ModuleDumper.CountPointersTo(mem, mod!, best.Address);
            Console.WriteLine($"[+] pointers to metadata inside {mod!.Name}: {xrefs}" + (xrefs == 0 ? "  (0 is possible for some builds; header validation is the primary check)" : "  (confirms this is the live global metadata)"));

            byte[] data = MetadataScanner.ReadAll(mem, best, out long zeroFilled);
            if (best.Scrambled)
            {
                Console.WriteLine($"[!] header sanity/version were scrambled in memory; patching to magic + v{best.Version} in output");
                MetadataScanner.Magic.CopyTo(data.AsSpan(0, 4));
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(4), best.Version);
            }
            if (!data.AsSpan(0, 4).SequenceEqual(MetadataScanner.Magic))
                throw new InvalidOperationException("internal error: dumped buffer does not start with metadata magic");
            if (zeroFilled > 0)
                Console.WriteLine($"[!] WARNING: {zeroFilled} bytes unreadable during dump were zero-filled — dump may be incomplete");

            string metaOut = Path.Combine(outDir, "global-metadata.dat");
            File.WriteAllBytes(metaOut, data);
            Console.WriteLine($"[+] decrypted metadata written: {metaOut} ({data.Length} bytes)");

            string gaOut = Path.Combine(outDir, "GameAssembly.dll");
            if (opt.ModuleFromMemory) ModuleDumper.DumpModuleFromMemory(mem, mod, gaOut);
            else ModuleDumper.CopyModuleFromDisk(mod, gaOut);

            WriteInfoJson(Path.Combine(outDir, "metadata-info.json"), pid, proc.ProcessName, mod, best, xrefs, metaOut, gaOut);

            if (!opt.NoDump)
            {
                string dumpOut = Path.Combine(outDir, "dump");
                Directory.CreateDirectory(dumpOut);
                RunIl2CppDumper(opt.Dumper, gaOut, metaOut, dumpOut);
                string dumpCs = Path.Combine(dumpOut, "dump.cs");
                Console.WriteLine(File.Exists(dumpCs)
                    ? $"[+] SUCCESS: Il2CppDumper produced {dumpCs} ({new FileInfo(dumpCs).Length / 1024.0:F0} KiB)"
                    : "[!] Il2CppDumper finished but dump.cs not found — check output above (metadata version may exceed upstream support)");
            }
            else
            {
                Console.WriteLine($"[*] --no-dump: run upstream Il2CppDumper manually:\n    Il2CppDumper.exe \"{gaOut}\" \"{metaOut}\" \"{Path.Combine(outDir, "dump")}\"");
            }
            return 0;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"ERROR: {e.Message}");
            return 1;
        }
    }

    private static ModuleInfo? WaitForModule(Process proc, string module, int waitSeconds)
    {
        var deadline = DateTime.UtcNow.AddSeconds(waitSeconds);
        while (DateTime.UtcNow < deadline)
        {
            Thread.Sleep(1000);
            if (proc.HasExited) return null;
            var m = ModuleDumper.FindModule(proc, module);
            if (m != null) return m;
        }
        return null;
    }

    private static string ListModuleNames(Process proc)
    {
        try { return string.Join(", ", proc.Modules.Cast<ProcessModule>().Take(12).Select(m => m.ModuleName)); }
        catch { return "(unavailable)"; }
    }

    private static int ResolvePid(Options opt, out Process? launched)
    {
        launched = null;
        if (opt.Pid is int pid) return pid;

        if (!string.IsNullOrEmpty(opt.Launch))
        {
            var psi = new ProcessStartInfo(opt.Launch) { UseShellExecute = true };
            launched = Process.Start(psi) ?? throw new InvalidOperationException($"failed to launch {opt.Launch}");
            Console.WriteLine($"launched: {opt.Launch} (pid {launched.Id}) — note: launching the .exe directly may bypass Steam init; if the game exits immediately, start it via Steam and use --process instead");
            if (opt.WaitSeconds == 0) opt.WaitSeconds = 120;
            return launched.Id;
        }

        string name = (opt.ProcessName ?? throw new InvalidOperationException("specify --pid, --process <name>, or --launch <exe>")).Replace(".exe", "", StringComparison.OrdinalIgnoreCase);
        var procs = Process.GetProcessesByName(name);
        if (procs.Length == 0)
            throw new InvalidOperationException($"no running process named '{name}'. Start the game first, or use --launch \"path\\to\\game.exe\".");
        if (procs.Length == 1) return procs[0].Id;

        var withModule = procs.Where(p => ModuleDumper.FindModule(p, opt.Module) != null).ToList();
        if (withModule.Count == 1) return withModule[0].Id;
        throw new InvalidOperationException($"multiple '{name}' processes ({string.Join(", ", procs.Select(p => p.Id))}); pick one with --pid");
    }

    private static void WriteInfoJson(string path, int pid, string procName, ModuleInfo mod, MetadataScanner.Candidate best, int xrefs, string metaOut, string gaOut)
    {
        var sb = new StringBuilder();
        sb.AppendLine("{");
        sb.AppendLine($"  \"pid\": {pid},");
        sb.AppendLine($"  \"process\": \"{procName}\",");
        sb.AppendLine($"  \"module\": \"{mod.Name}\", \"moduleBase\": \"0x{mod.Base:X}\", \"moduleFile\": \"{Escape(mod.FilePath ?? "")}\",");
        sb.AppendLine($"  \"metadataAddress\": \"0x{best.Address:X}\", \"metadataVersion\": {best.Version}, \"metadataSize\": {best.ComputedSize},");
        sb.AppendLine($"  \"pointersInModule\": {xrefs},");
        sb.AppendLine($"  \"metadataFile\": \"{Escape(metaOut)}\", \"gameAssemblyFile\": \"{Escape(gaOut)}\",");
        sb.AppendLine($"  \"sections\": [");
        for (int i = 0; i < best.Pairs.Length; i++)
        {
            var (off, sz) = best.Pairs[i];
            sb.AppendLine($"    {{\"index\": {i}, \"offset\": {off}, \"size\": {sz}}}{((i < best.Pairs.Length - 1) ? "," : "")}");
        }
        sb.AppendLine("  ]");
        sb.AppendLine("}");
        File.WriteAllText(path, sb.ToString());
        Console.WriteLine($"[+] info written: {path}");
        static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    // ------------------------------------------------------------ native capture (HWBP + injected DLL)

    private sealed record GameInfo(string GameDir, string ExePath, string GameAssemblyPath, string? MetadataHint, long? SizeHint, string? SteamAppId);

    /// <summary>Resolves a game from --game (exe / folder / GameAssembly.dll / global-metadata.dat), --launch-exe/--launch, or --metadata-hint.</summary>
    private static GameInfo ResolveGameInfo(Options opt)
    {
        string? input = opt.Game ?? opt.CaptureLaunchExe ?? opt.Launch ?? opt.MetadataHint;
        if (string.IsNullOrEmpty(input))
            throw new InvalidOperationException("specify --game <exe|folder|GameAssembly.dll|global-metadata.dat>, --launch-exe <exe>, or --metadata-hint <path>.");
        input = Path.GetFullPath(input);

        string gameDir;
        string? exe = null;
        string? hint = opt.MetadataHint;
        if (File.Exists(input))
        {
            string name = Path.GetFileName(input);
            if (name.Equals("global-metadata.dat", StringComparison.OrdinalIgnoreCase))
            {
                hint ??= input;
                // <game>\*_Data\il2cpp_data\Metadata\global-metadata.dat
                string? d = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(input)) ?? "") ?? "");
                gameDir = d ?? throw new InvalidOperationException($"cannot derive game dir from metadata hint '{input}'");
            }
            else if (name.Equals(opt.Module, StringComparison.OrdinalIgnoreCase))
            {
                gameDir = Path.GetDirectoryName(input)!;
            }
            else if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                exe = input;
                gameDir = Path.GetDirectoryName(input)!;
            }
            else throw new InvalidOperationException($"--game file '{input}' is neither an exe, {opt.Module}, nor global-metadata.dat.");
        }
        else if (Directory.Exists(input))
        {
            gameDir = Path.GetFileName(input).EndsWith("_Data", StringComparison.OrdinalIgnoreCase)
                ? Path.GetDirectoryName(input) ?? input
                : input;
        }
        else throw new FileNotFoundException($"--game path not found: {input}");

        exe ??= FindExeInDir(gameDir, opt)
            ?? throw new InvalidOperationException($"could not locate game exe in '{gameDir}'. Specify --launch-exe explicitly. Exes present: {string.Join(", ", Directory.GetFiles(gameDir, "*.exe").Select(Path.GetFileName))}");

        string gaPath = Path.Combine(gameDir, opt.Module);
        if (!File.Exists(gaPath))
            throw new FileNotFoundException($"{opt.Module} not found in game dir", gaPath);

        hint ??= Directory.GetDirectories(gameDir, "*_Data")
            .Select(d => Path.Combine(d, "il2cpp_data", "Metadata", "global-metadata.dat"))
            .FirstOrDefault(File.Exists);
        long? sizeHint = hint != null && File.Exists(hint) ? new FileInfo(hint).Length : null;
        string? appId = opt.SteamAppId ?? DetectSteamAppId(gameDir);
        return new GameInfo(gameDir, exe, gaPath, hint, sizeHint, appId);
    }

    private static string? FindExeInDir(string gameDir, Options opt)
    {
        if (!string.IsNullOrEmpty(opt.ProcessName))
        {
            string cand = Path.Combine(gameDir, opt.ProcessName.Replace(".exe", "", StringComparison.OrdinalIgnoreCase) + ".exe");
            if (File.Exists(cand)) return cand;
        }
        var dataDirs = Directory.GetDirectories(gameDir, "*_Data");
        foreach (string d in dataDirs)
        {
            string cand = Path.Combine(gameDir, Path.GetFileName(d).Replace("_Data", "") + ".exe");
            if (File.Exists(cand)) return cand;
        }
        var exes = Directory.GetFiles(gameDir, "*.exe")
            .Where(f => !Path.GetFileName(f).Contains("CrashHandler", StringComparison.OrdinalIgnoreCase)).ToList();
        return exes.Count == 1 ? exes[0] : null;
    }

    private static string? DetectSteamAppId(string gameDir)
    {
        try
        {
            string? dir = gameDir;
            for (int depth = 0; depth < 4 && dir != null; depth++)
            {
                string? parent = Path.GetDirectoryName(dir);
                if (parent != null && Path.GetFileName(parent).Equals("common", StringComparison.OrdinalIgnoreCase))
                {
                    string steamapps = Path.GetDirectoryName(parent)!;
                    string folder = Path.GetFileName(gameDir);
                    foreach (string acf in Directory.GetFiles(steamapps, "appmanifest_*.acf"))
                    {
                        string text = File.ReadAllText(acf);
                        var m = Regex.Match(text, "\"installdir\"\\s+\"([^\"]+)\"");
                        if (m.Success && m.Groups[1].Value.Equals(folder, StringComparison.OrdinalIgnoreCase))
                        {
                            var idm = Regex.Match(Path.GetFileName(acf), "appmanifest_(\\d+)\\.acf");
                            if (idm.Success) return idm.Groups[1].Value;
                        }
                    }
                    return null;
                }
                dir = parent;
            }
        }
        catch { /* best effort */ }
        return null;
    }

    private static void EnsureSteamAppIdFile(string gameDir, string? appId)
    {
        if (string.IsNullOrEmpty(appId)) return;
        string p = Path.Combine(gameDir, "steam_appid.txt");
        if (!File.Exists(p))
        {
            File.WriteAllText(p, appId);
            Console.WriteLine($"wrote {p} (direct exe launch requires it)");
        }
    }

    private static string Sha256Hex(string path)
    {
        using var fs = File.OpenRead(path);
        using var sha = System.Security.Cryptography.SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
    }

    private static string ProfilePath(string gaPath) =>
        Path.Combine(AppContext.BaseDirectory, "profiles", Sha256Hex(gaPath) + ".json");

    private static List<ulong>? LoadProfileSites(string gaPath)
    {
        try
        {
            string p = ProfilePath(gaPath);
            if (!File.Exists(p)) return null;
            string text = File.ReadAllText(p);
            var m = Regex.Match(text, "\"bpRvas\"\\s*:\\s*\\[([^\\]]*)\\]");
            if (!m.Success) return null;
            var sites = Regex.Matches(m.Groups[1].Value, "0x[0-9A-Fa-f]+|\\d+")
                .Select(x => x.Value.StartsWith("0x") ? Convert.ToUInt64(x.Value[2..], 16) : ulong.Parse(x.Value)).ToList();
            return sites.Count > 0 ? sites : null;
        }
        catch { return null; }
    }

    private static void SaveProfile(string gaPath, IReadOnlyList<ulong> sites, int version)
    {
        try
        {
            string p = ProfilePath(gaPath);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            string sitesJson = string.Join(", ", sites.Select(s => $"\"0x{s:X}\""));
            File.WriteAllText(p,
                "{\n" +
                $"  \"gameAssemblySha256\": \"{Sha256Hex(gaPath)}\",\n" +
                $"  \"gameAssemblyPath\": \"{gaPath.Replace("\\", "\\\\")}\",\n" +
                $"  \"bpRvas\": [{sitesJson}],\n" +
                $"  \"metadataVersion\": {version}\n" +
                "}\n");
            Console.WriteLine($"[+] profile saved: {p}");
        }
        catch (Exception e) { Console.WriteLine($"[!] could not save profile: {e.Message}"); }
    }

    private static int RunAnalyzeGame(Options opt)
    {
        var gi = ResolveGameInfo(opt);
        Console.WriteLine($"game dir : {gi.GameDir}");
        Console.WriteLine($"exe      : {gi.ExePath}");
        Console.WriteLine($"module   : {gi.GameAssemblyPath}");
        Console.WriteLine($"metadata : {(gi.MetadataHint ?? "(not found)")} ({(gi.SizeHint?.ToString() ?? "?")} bytes)");
        Console.WriteLine($"steam id : {gi.SteamAppId ?? "(unknown)"}");
        Console.WriteLine($"sha256   : {Sha256Hex(gi.GameAssemblyPath)}");
        var profileSites = LoadProfileSites(gi.GameAssemblyPath);
        if (profileSites != null)
            Console.WriteLine($"profile  : {profileSites.Count} saved site(s): {string.Join(", ", profileSites.Select(s => $"0x{s:X}"))}");
        Console.WriteLine("[*] analyzing GameAssembly (string xrefs -> loader calls)...");
        var analysis = GameAssemblyAnalyzer.Analyze(gi.GameAssemblyPath);
        foreach (string n in analysis.Notes) Console.WriteLine($"  {n}");
        Console.WriteLine($"loader return sites ({analysis.LoaderReturnSites.Count}):");
        foreach (ulong s in analysis.LoaderReturnSites) Console.WriteLine($"  0x{s:X}");
        if (analysis.LoaderReturnSites.Count == 0)
            Console.WriteLine("[!] no loader callsite auto-found. Fall back to live scan mode, or find the site manually (xref \"global-metadata.dat\" in a disassembler) and pass --bp-rva.");
        return 0;
    }

    private static int RunNativeCapture(Options opt, string outDir)
    {
        var gi = ResolveGameInfo(opt);
        string launchExe = gi.ExePath;
        string gameDir = gi.GameDir;
        string? hintPath = gi.MetadataHint;
        long? sizeHint = gi.SizeHint;
        string gaPath = gi.GameAssemblyPath;
        Console.WriteLine($"game exe: {launchExe}");
        EnsureSteamAppIdFile(gameDir, gi.SteamAppId);
        if (sizeHint != null) Console.WriteLine($"on-disk metadata (encrypted): {hintPath} ({sizeHint.Value} bytes)");

        // A running instance has already passed the loader; capture needs a fresh start.
        string procName = Path.GetFileNameWithoutExtension(launchExe);
        foreach (var p in Process.GetProcessesByName(procName))
        {
            Console.WriteLine($"killing existing {procName} (pid {p.Id}) so capture can catch the loader return...");
            try { p.Kill(entireProcessTree: true); p.WaitForExit(10000); } catch { /* best effort */ }
        }

        var (injector, hookDll) = LocateOrBuildNativeTools(opt);
        Console.WriteLine($"injector: {injector}\nhook dll: {hookDll}");

        // Resolve loader return sites: explicit --bp-rva > saved profile > auto-analysis.
        List<ulong> sites;
        if (opt.BpRvaExplicit && !string.IsNullOrEmpty(opt.CaptureBpRva))
        {
            sites = Regex.Matches(opt.CaptureBpRva, "0x[0-9A-Fa-f]+|\\d+")
                .Select(x => x.Value.StartsWith("0x") ? Convert.ToUInt64(x.Value[2..], 16) : ulong.Parse(x.Value)).ToList();
            Console.WriteLine($"[*] using explicit bp-rva site(s): {string.Join(", ", sites.Select(s => $"0x{s:X}"))}");
        }
        else if (LoadProfileSites(gaPath) is { } profSites)
        {
            sites = profSites;
            Console.WriteLine($"[*] using profile sites: {string.Join(", ", sites.Select(s => $"0x{s:X}"))}");
        }
        else
        {
            Console.WriteLine("[*] auto-discovering loader return sites in GameAssembly...");
            var analysis = GameAssemblyAnalyzer.Analyze(gaPath);
            foreach (string n in analysis.Notes) Console.WriteLine($"  {n}");
            sites = analysis.LoaderReturnSites.ToList();
            if (sites.Count == 0)
                throw new InvalidOperationException("no loader return site auto-found in GameAssembly (no usable \"global-metadata.dat\" xref). Find the site manually (xref the filename string, take the instruction after the following call) and pass --bp-rva 0x..., or try live scan mode.");
            Console.WriteLine($"[*] auto-discovered site(s): {string.Join(", ", sites.Select(s => $"0x{s:X}"))}");
        }
        var sitesForInject = sites.Take(4).ToList();
        if (sites.Count > 4) Console.WriteLine($"[!] {sites.Count} candidate sites; arming first 4 (HWBP slots). If capture fails, retry with explicit --bp-rva.");

        string metaOut = Path.Combine(outDir, "global-metadata.dat");
        string injectorArgs = $"--launch-exe \"{launchExe}\" --dll \"{hookDll}\" --out \"{metaOut}\" --bp-rvas \"{string.Join(",", sitesForInject.Select(s => $"0x{s:X}"))}\"" +
                              (sizeHint != null ? $" --size-hint {sizeHint}" : "") +
                              $" --timeout {opt.CaptureTimeout}";
        Console.WriteLine($"[*] running native capture:\n    \"{injector}\" {injectorArgs}");
        var psi = new ProcessStartInfo(injector, injectorArgs)
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(injector)! };
        using (var inj = Process.Start(psi)!)
        {
            inj.OutputDataReceived += (_, ev) => { if (ev.Data != null) Console.WriteLine("    | " + ev.Data); };
            inj.ErrorDataReceived += (_, ev) => { if (ev.Data != null) Console.Error.WriteLine("    ! " + ev.Data); };
            inj.BeginOutputReadLine();
            inj.BeginErrorReadLine();
            if (!inj.WaitForExit((opt.CaptureTimeout + 60) * 1000))
            {
                inj.Kill(entireProcessTree: true);
                throw new TimeoutException("native capture injector timed out");
            }
            Console.WriteLine($"[*] injector exit code: {inj.ExitCode}");
        }

        if (!File.Exists(metaOut))
        {
            string log = metaOut + ".log";
            string tail = "(no hook log)";
            if (File.Exists(log))
            {
                try
                {
                    using var fs = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var sr = new StreamReader(fs);
                    var lines = new List<string>();
                    string? l;
                    while ((l = sr.ReadLine()) != null) lines.Add(l);
                    tail = string.Join("\n", lines.TakeLast(15));
                }
                catch (Exception e) { tail = $"(hook log unreadable: {e.Message})"; }
            }
            throw new InvalidOperationException($"native capture produced no metadata file. Hook log tail:\n{tail}");
        }
        byte[] head = new byte[32];
        using (var fs = File.OpenRead(metaOut)) fs.ReadExactly(head);
        if (!head.AsSpan(0, 4).SequenceEqual(MetadataScanner.Magic))
            throw new InvalidOperationException("captured file does not start with metadata magic (capture incomplete?)");
        int version = BitConverter.ToInt32(head, 4);
        Console.WriteLine($"[+] captured metadata v{version}: {metaOut} ({new FileInfo(metaOut).Length} bytes)");

        string gaOut = Path.Combine(outDir, Path.GetFileName(gaPath));
        File.Copy(gaPath, gaOut, overwrite: true);
        Console.WriteLine($"[+] {opt.Module} copied: {gaOut}");

        SaveProfile(gaPath, sitesForInject, version);
        File.WriteAllText(Path.Combine(outDir, "capture-info.json"),
            "{\n" +
            $"  \"method\": \"native HWBP capture (bp-rvas {string.Join(",", sitesForInject.Select(s => $"0x{s:X}"))})\",\n" +
            $"  \"gameExe\": \"{launchExe.Replace("\\", "\\\\")}\",\n" +
            $"  \"metadataVersion\": {version},\n" +
            $"  \"metadataFile\": \"{metaOut.Replace("\\", "\\\\")}\",\n" +
            $"  \"gameAssemblyFile\": \"{gaOut.Replace("\\", "\\\\")}\"\n" +
            "}\n");

        if (!opt.NoDump)
        {
            string dumpOut = Path.Combine(outDir, "dump");
            Directory.CreateDirectory(dumpOut);
            RunIl2CppDumper(opt.Dumper, gaOut, metaOut, dumpOut);
            string dumpCs = Path.Combine(dumpOut, "dump.cs");
            Console.WriteLine(File.Exists(dumpCs)
                ? $"[+] SUCCESS: Il2CppDumper produced {dumpCs} ({new FileInfo(dumpCs).Length / 1024.0:F0} KiB)"
                : "[!] Il2CppDumper finished but dump.cs not found — check output above");
        }
        else
        {
            Console.WriteLine($"[*] --no-dump: run upstream Il2CppDumper manually:\n    Il2CppDumper.exe \"{gaOut}\" \"{metaOut}\" \"{Path.Combine(outDir, "dump")}\"");
        }
        return 0;
    }

    private static string? FindGameExeFromMetadataHint(string hintPath, string? processName)
    {
        try
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(hintPath)); // ...\Metadata
            dir = dir == null ? null : Path.GetDirectoryName(dir);           // il2cpp_data
            dir = dir == null ? null : Path.GetDirectoryName(dir);           // *_Data
            if (dir == null) return null;
            string gameDir = Path.GetDirectoryName(dir)!;
            if (!string.IsNullOrEmpty(processName))
            {
                string cand = Path.Combine(gameDir, processName.Replace(".exe", "", StringComparison.OrdinalIgnoreCase) + ".exe");
                if (File.Exists(cand)) return cand;
            }
            string byData = Path.Combine(gameDir, Path.GetFileName(dir).Replace("_Data", "") + ".exe");
            if (File.Exists(byData)) return byData;
            var exes = Directory.GetFiles(gameDir, "*.exe")
                .Where(f => !Path.GetFileName(f).Contains("CrashHandler", StringComparison.OrdinalIgnoreCase)).ToList();
            return exes.Count == 1 ? exes[0] : null;
        }
        catch { return null; }
    }

    private static IEnumerable<string> SearchRoots()
    {
        var roots = new List<string>();
        string? cwd = Directory.GetCurrentDirectory();
        string? exeDir = AppContext.BaseDirectory;
        foreach (var r in new[] { cwd, exeDir }) if (!string.IsNullOrEmpty(r)) roots.Add(r);
        for (int i = 0; i < 4 && cwd != null; i++)
        {
            cwd = Path.GetDirectoryName(cwd);
            if (cwd != null) roots.Add(cwd);
        }
        return roots.Distinct();
    }

    private static (string Injector, string HookDll) LocateOrBuildNativeTools(Options opt)
    {
        string? injector = opt.Injector ?? SearchRoots().Select(r => Path.Combine(r, "NativeCapture", "inject.exe")).FirstOrDefault(File.Exists);
        string? hookDll = opt.HookDllPath ?? SearchRoots().Select(r => Path.Combine(r, "NativeCapture", "capture_hook.dll")).FirstOrDefault(File.Exists);
        if (injector != null && hookDll != null) return (injector, hookDll);

        string? srcDir = SearchRoots()
            .Select(r => Path.Combine(r, "NativeCapture"))
            .FirstOrDefault(d => File.Exists(Path.Combine(d, "hook_dll.cpp")) && File.Exists(Path.Combine(d, "inject.cpp")));
        if (srcDir == null)
            throw new FileNotFoundException("NativeCapture sources (hook_dll.cpp/inject.cpp) not found. Clone/copy this repo's NativeCapture folder next to the tool, or build manually (see README) and pass --injector/--hook-dll.");

        Console.WriteLine("[*] building native capture tools (inject.exe + capture_hook.dll) with MSVC cl.exe...");
        string? vcvars = FindVcvars();
        if (vcvars == null)
            throw new FileNotFoundException("vcvars64.bat not found (Visual Studio 2022 BuildTools with C++ workload required to build native capture tools). Install it or build NativeCapture manually — see README.");

        string hookCpp = Path.Combine(srcDir, "hook_dll.cpp");
        string injCpp = Path.Combine(srcDir, "inject.cpp");
        string hookOut = Path.Combine(srcDir, "capture_hook.dll");
        string injOut = Path.Combine(srcDir, "inject.exe");
        string cmd = $"\"{vcvars}\" >nul && cl /nologo /O2 /EHsc /std:c++17 /LD \"{hookCpp}\" /Fe:\"{hookOut}\" && cl /nologo /O2 /EHsc /std:c++17 \"{injCpp}\" /Fe:\"{injOut}\"";
        var psi = new ProcessStartInfo("cmd.exe", "/c \"" + cmd + "\"")
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = srcDir };
        using var build = Process.Start(psi)!;
        string o = build.StandardOutput.ReadToEnd(), e = build.StandardError.ReadToEnd();
        if (!build.WaitForExit(600_000)) { build.Kill(entireProcessTree: true); throw new TimeoutException("native capture build timed out"); }
        if (build.ExitCode != 0 || !File.Exists(injOut) || !File.Exists(hookOut))
            throw new InvalidOperationException($"native capture build failed (exit {build.ExitCode}):\n{o}\n{e}");
        Console.WriteLine("[+] native capture tools built");
        return (injOut, hookOut);
    }

    private static string? FindVcvars()
    {
        string[] roots =
        {
            @"C:\Program Files (x86)\Microsoft Visual Studio\2022",
            @"C:\Program Files\Microsoft Visual Studio\2022",
            @"C:\Program Files\Microsoft Visual Studio\18",
            @"C:\Program Files (x86)\Microsoft Visual Studio\18",
        };
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                var hit = Directory.EnumerateFiles(root, "vcvars64.bat", SearchOption.AllDirectories)
                    .FirstOrDefault(p => p.Contains(@"\VC\Auxiliary\Build\"));
                if (hit != null) return hit;
            }
            catch { /* keep searching */ }
        }
        return null;
    }

    // ------------------------------------------------------------ Il2CppDumper driver

    private sealed record DumperLocation(string ExePath, string? ProjectPath);

    private static DumperLocation LocateDumper(string? explicitPath)
    {
        string cwd = Directory.GetCurrentDirectory();
        string exeDir = AppContext.BaseDirectory;
        var candidates = new List<string>();
        if (!string.IsNullOrEmpty(explicitPath)) candidates.Add(explicitPath);
        string[] roots = { cwd, exeDir, Path.Combine(cwd, "Il2CppDumper"), Path.Combine(exeDir, "..", "..", "..", "..") };
        foreach (var r in roots)
        {
            candidates.Add(Path.Combine(r, "Il2CppDumper.exe"));
            candidates.Add(Path.Combine(r, "Il2CppDumper", "Il2CppDumper", "bin", "Release", "net8.0", "Il2CppDumper.exe"));
            candidates.Add(Path.Combine(r, "Il2CppDumper", "Il2CppDumper", "bin", "Debug", "net8.0", "Il2CppDumper.exe"));
            candidates.Add(Path.Combine(r, "Il2CppDumper.exe"));
        }
        foreach (var c in candidates)
        {
            string full = Path.GetFullPath(c);
            if (File.Exists(full)) return new DumperLocation(full, null);
            if (Directory.Exists(full) && File.Exists(Path.Combine(full, "Il2CppDumper.exe")))
                return new DumperLocation(Path.Combine(full, "Il2CppDumper.exe"), null);
        }

        // Build from the cloned upstream tree sitting next to this tool.
        string? proj = null;
        foreach (var r in new[] { cwd, exeDir, Path.GetDirectoryName(exeDir.TrimEnd(Path.DirectorySeparatorChar)) ?? cwd })
        {
            foreach (var guess in new[]
            {
                Path.Combine(r ?? cwd, "Il2CppDumper", "Il2CppDumper", "Il2CppDumper.csproj"),
                Path.Combine(r ?? cwd, "Il2CppDumper.csproj"),
            })
                if (File.Exists(guess)) { proj = Path.GetFullPath(guess); break; }
            if (proj != null) break;
        }
        if (proj == null)
            throw new FileNotFoundException("Il2CppDumper executable not found. Clone https://github.com/Perfare/Il2CppDumper next to this tool (folder 'Il2CppDumper') or pass --dumper <path>.");
        return new DumperLocation("", proj);
    }

    private static void RunIl2CppDumper(string? explicitPath, string gaOut, string metaOut, string dumpOut)
    {
        var loc = LocateDumper(explicitPath);
        string exe = loc.ExePath;
        if (string.IsNullOrEmpty(exe))
        {
            Console.WriteLine($"[*] building Il2CppDumper from {loc.ProjectPath} ...");
            var psi = new ProcessStartInfo("dotnet", $"build \"{loc.ProjectPath}\" -c Release -f net8.0 --nologo -v q")
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            using var build = Process.Start(psi)!;
            string o = build.StandardOutput.ReadToEnd(), e = build.StandardError.ReadToEnd();
            build.WaitForExit(600_000);
            if (build.ExitCode != 0) throw new InvalidOperationException($"dotnet build of Il2CppDumper failed:\n{o}\n{e}");
            string projDir = Path.GetDirectoryName(loc.ProjectPath)!;
            exe = Path.Combine(projDir, "bin", "Release", "net8.0", "Il2CppDumper.exe");
            if (!File.Exists(exe)) throw new FileNotFoundException("built Il2CppDumper.exe not found at " + exe);
        }

        // Upstream ends with "Press any key" when RequireAnyKey=true; flip it in the build output config.
        string cfg = Path.Combine(Path.GetDirectoryName(exe)!, "config.json");
        if (File.Exists(cfg))
        {
            string text = File.ReadAllText(cfg);
            string flipped = Regex.Replace(text, "\"RequireAnyKey\"\\s*:\\s*true", "\"RequireAnyKey\": false");
            if (flipped != text) { File.WriteAllText(cfg, flipped); Console.WriteLine("[*] set RequireAnyKey=false in Il2CppDumper config.json"); }
        }

        Console.WriteLine($"[*] running Il2CppDumper:\n    \"{exe}\" \"{gaOut}\" \"{metaOut}\" \"{dumpOut}\"");
        var p = new ProcessStartInfo(exe, $"\"{gaOut}\" \"{metaOut}\" \"{dumpOut}\"")
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        p.Environment["DOTNET_ROLL_FORWARD"] = "Major"; // upstream targets net8; allow running on newer runtimes
        using var proc = Process.Start(p)!;
        proc.OutputDataReceived += (_, ev) => { if (ev.Data != null) Console.WriteLine("    | " + ev.Data); };
        proc.ErrorDataReceived += (_, ev) => { if (ev.Data != null) Console.Error.WriteLine("    ! " + ev.Data); };
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        if (!proc.WaitForExit(900_000)) { proc.Kill(entireProcessTree: true); throw new TimeoutException("Il2CppDumper timed out after 900s"); }
        Console.WriteLine($"[*] Il2CppDumper exit code: {proc.ExitCode}");
    }

    // ------------------------------------------------------------ self-test

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);

    private static int SelfTest()
    {
        Console.WriteLine("== self-test: fabricate a plaintext metadata buffer in this process and scan for it ==");
        const int version = 29;
        int pairs = MetadataScanner.PairCount(version);
        int headerBytes = 8 + pairs * 8;
        const int total = 16384;
        var buf = new byte[total];
        MetadataScanner.Magic.AsSpan().CopyTo(buf);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4), version);
        void SetPair(int i, uint off, int sz)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8 + i * 8), off);
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(12 + i * 8), sz);
        }
        SetPair(0, 456, 16);                    // stringLiteral
        SetPair(2, (uint)headerBytes, 64);      // string heap
        Encoding.ASCII.GetBytes("\0mscorlib\0System\0FakeGame\0").CopyTo(buf, headerBytes);
        SetPair(19, 384, 88);                   // typeDefinitions
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(384), 10); // typeDef[0].nameIndex -> "System"
        SetPair(18, 472, 32);                   // vtableMethods
        int imgIdx = 20; // v29: no rgctx pair
        SetPair(imgIdx, 320, 40);               // images
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(320), 1);      // nameIndex -> "mscorlib"
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(324), 0);       // assemblyIndex
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(328), 0);       // typeStart
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(332), 1);      // typeCount
        SetPair(imgIdx + 1, 504, 68);           // assemblies
        SetPair(5, 600, 32);                    // methods
        SetPair(10, 700, 32);                   // parameters
        SetPair(11, 800, 32);                   // fields
        SetPair(9, 8192, 64);                   // fieldMarshaledSizes (pushes computed size past the plausibility floor)

        IntPtr alloc = VirtualAlloc(IntPtr.Zero, (UIntPtr)total, 0x3000, 0x04);
        if (alloc == IntPtr.Zero) { Console.Error.WriteLine("VirtualAlloc failed"); return 1; }
        try
        {
            Marshal.Copy(buf, 0, alloc, total);
            int pid = Environment.ProcessId;
            using var mem = new ProcessMemory(pid);
            var found = MetadataScanner.Scan(mem, null, m => Console.WriteLine(m));
            ulong want = (ulong)alloc;
            var hit = found.FirstOrDefault(c => c.Address == want);
            if (hit == null)
            {
                Console.Error.WriteLine($"FAIL: fabricated buffer at 0x{want:X} not found. Candidates: {found.Count}");
                return 1;
            }
            byte[] back = MetadataScanner.ReadAll(mem, hit, out _);
            bool equal = back.AsSpan().SequenceEqual(buf.AsSpan(0, back.Length));
            Console.WriteLine($"candidate @0x{hit.Address:X}: {hit.Why}; byte-identical dump: {equal}");
            Console.WriteLine(equal ? "SELF-TEST PASS" : "SELF-TEST FAIL (bytes differ)");
            return equal ? 0 : 1;
        }
        finally { VirtualFree(alloc, UIntPtr.Zero, 0x8000); }
    }

    // ------------------------------------------------------------ options

    private sealed class Options
    {
        public int? Pid;
        public string? ProcessName;
        public string? Launch;
        public string? Out;
        public string Module = "GameAssembly.dll";
        public string? Dumper;
        public string? MetadataHint;
        public ulong? MetadataAddress;
        public int WaitSeconds;
        public int PollSeconds = 5;
        public bool NoDump;
        public bool ModuleFromMemory;
        public bool SelfTest;
        public bool Diagnose;
        public bool NativeCapture;
        public string? CaptureLaunchExe;
        public string? SteamAppId;
        public string? Game;
        public bool AnalyzeGame;
        public string? CaptureBpRva; // null = auto-discover loader return sites from GameAssembly
        public bool BpRvaExplicit;
        public string? Injector;
        public string? HookDllPath;
        public int CaptureTimeout = 240;
        public ulong? ProbeAddress;
        public int ProbeLength = 512;
        public bool Help;
    }

    private static ulong ParseU64(string s) =>
        s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToUInt64(s[2..], 16) : ulong.Parse(s);

    private static Options ParseArgs(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"missing value for {a}");
            switch (a)
            {
                case "--pid": o.Pid = int.Parse(Next()); break;
                case "--process": o.ProcessName = Next(); break;
                case "--launch": o.Launch = Next(); break;
                case "--out": o.Out = Next(); break;
                case "--module": o.Module = Next(); break;
                case "--dumper": o.Dumper = Next(); break;
                case "--metadata-hint": o.MetadataHint = Next(); break;
                case "--metadata-address": o.MetadataAddress = ParseU64(Next()); break;
                case "--wait": o.WaitSeconds = int.Parse(Next()); break;
                case "--poll": o.PollSeconds = int.Parse(Next()); break;
                case "--no-dump": o.NoDump = true; break;
                case "--module-from-memory": o.ModuleFromMemory = true; break;
                case "--selftest": o.SelfTest = true; break;
                case "--diagnose": o.Diagnose = true; break;
                case "--native-capture": o.NativeCapture = true; break;
                case "--launch-exe": o.CaptureLaunchExe = Next(); break;
                case "--steam-appid": o.SteamAppId = Next(); break;
                case "--bp-rva": o.CaptureBpRva = Next(); o.BpRvaExplicit = true; break;
                case "--game": o.Game = Next(); break;
                case "--analyze-game": o.AnalyzeGame = true; break;
                case "--injector": o.Injector = Next(); break;
                case "--hook-dll": o.HookDllPath = Next(); break;
                case "--capture-timeout": o.CaptureTimeout = int.Parse(Next()); break;
                case "--probe": { o.ProbeAddress = ParseU64(args[++i]); if (i + 1 < args.Length && int.TryParse(args[i + 1], out int pl)) { o.ProbeLength = pl; i++; } break; }
                case "-h": case "--help": case "/?": o.Help = true; break;
                default: throw new ArgumentException($"unknown argument {a} (see --help)");
            }
        }
        return o;
    }

    private static void Usage()
    {
        Console.WriteLine("""
            LiveIl2CppExtractor — dump IL2CPP metadata from a RUNNING game, then run Il2CppDumper

            Built for games whose on-disk global-metadata.dat is encrypted (bad magic bytes
            for online dumpers). Unity decrypts metadata into process memory at startup;
            this tool finds that plaintext buffer, writes it out, and feeds it + GameAssembly
            to upstream Il2CppDumper.

            USAGE
              LiveIl2CppExtractor --process "Car Parking 2" [--wait 120]
              LiveIl2CppExtractor --pid 12345
              LiveIl2CppExtractor --launch "E:\path\game.exe" --wait 180
              LiveIl2CppExtractor --process "Car Parking 2" --no-dump   (only extract files)

            OPTIONS
              --pid <n>                 attach by PID
              --process <name>          attach by process name (without .exe)
              --launch <exe>            start the game and dump once metadata appears
              --wait <seconds>          keep polling for GameAssembly/metadata up to N s
              --poll <seconds>          seconds between scans while waiting (default 5)
              --out <dir>               output dir (default ./output/<timestamp>)
              --module <name>           IL2CPP module name (default GameAssembly.dll)
              --module-from-memory      reconstruct GameAssembly.dll from the live image
                                        instead of copying the on-disk file
              --dumper <path>           Il2CppDumper.exe path (auto-detected/built by default)
              --no-dump                 extract only; don't run Il2CppDumper
              --metadata-hint <path>    on-disk global-metadata.dat used only as a size hint
                                        (auto-detected next to GameAssembly.dll by default)
              --metadata-address <0x..> skip scanning; validate/dump this exact address
              --selftest                scan this process for a fabricated metadata buffer
              --diagnose                report magic/version header hits in the target (troubleshooting)
              --native-capture          for games with NO contiguous plaintext metadata after startup
                                        (scrambled sanity/version, per-section decrypt): relaunch the game
                                        with an injected hook DLL that hardware-breakpoints the metadata
                                        loader's return site and dumps the buffer. Needs --launch-exe or
                                        --metadata-hint, and --bp-rva (default 0x78A70C = CPM2 GameAssembly).
                                        Kills any running instance first. Builds inject.exe/capture_hook.dll
                                        with cl.exe (VS2022 BuildTools) if missing.
              --launch-exe <path>       game exe for --native-capture (or reuse --launch)
              --bp-rva <0x..>           RVA of instruction after the metadata-loader call (--native-capture)
              --injector <path>         inject.exe path override
              --hook-dll <path>         capture_hook.dll path override
              --capture-timeout <sec>   native capture timeout (default 240)
              --game <path>             point at the game of choice: exe, game folder, GameAssembly.dll,
                                        or global-metadata.dat. Resolves exe/module/metadata/steam id.
                                        With no --pid/--process it launches (scan mode) or captures.
              --analyze-game            resolve --game and auto-discover loader return sites; no launch
              --steam-appid <id>        steam app id (auto-detected from appmanifest when omitted)
              -h, --help

            NOTES
              * Can need elevation: if OpenProcess fails with Access Denied, run as Administrator.
              * Leave the game at the main menu (fully loaded) before dumping for best results.
              * Outputs: global-metadata.dat (decrypted), GameAssembly.dll, metadata-info.json,
                and dump/ (upstream Il2CppDumper output: dump.cs, script.json, ida scripts...).
            """);
    }
}
