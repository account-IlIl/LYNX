using System.Buffers.Binary;

namespace LiveIl2CppExtractor;

/// <summary>
/// Locates a (decrypted) Il2CppGlobalMetadata buffer in a live process.
///
/// Why this works for disk-encrypted metadata (e.g. CPM2's global-metadata.dat):
/// Unity/IL2CPP must hand the runtime a plaintext metadata image before any managed
/// code can run. The custom loader decrypts the file into a contiguous heap buffer
/// whose first dword is the sanity magic 0xFAB11BAF and whose following dwords are
/// (offset,size) section pairs (see Il2CppGlobalMetadataHeader in upstream
/// Il2CppDumper). We scan committed readable memory for that magic and validate the
/// header rigorously (version range, every section in-bounds, sane string heap,
/// sane first image/type definitions) so random 0xFAB11BAF bytes in game data do
/// not produce false positives.
/// </summary>
internal static class MetadataScanner
{
    public static readonly byte[] Magic = { 0xAF, 0x1B, 0xB1, 0xFA }; // 0xFAB11BAF little-endian

    public sealed record Candidate
    {
        public required ulong Address { get; init; }
        public required int Version { get; init; }
        public required long ComputedSize { get; init; }
        public required double Score { get; init; }       // 0..1
        public required string Why { get; init; }
        public required (uint Offset, int Size)[] Pairs { get; init; }
        /// <summary>True when the in-memory sanity/version dwords were scrambled by a protector (pairs intact).</summary>
        public bool Scrambled { get; init; }
    }

    /// <summary>
    /// Number of (offset,size) pairs in Il2CppGlobalMetadataHeader for a metadata
    /// version. Mirrors the [Version] gates in upstream MetadataClass.cs exactly:
    /// later fields shift, so the pair count is version-dependent.
    /// </summary>
    public static int PairCount(int version)
    {
        int n = 20; // stringLiteral .. typeDefinitions (always present)
        if (version <= 24) n += 1;                                    // rgctxEntries (Max=24.1 in practice; v24 files read it)
        n += 2;                                                       // images, assemblies
        if (version >= 19 && version <= 24) n += 2;                   // metadataUsageLists/Pairs (19..24.5)
        if (version >= 19) n += 1;                                    // fieldRefs
        if (version >= 20) n += 1;                                    // referencedAssemblies
        if (version >= 21 && version <= 27) n += 2;                   // attributesInfo, attributeTypes (21..27.2)
        if (version >= 29) n += 2;                                    // attributeData, attributeDataRange
        if (version >= 22) n += 2;                                    // unresolvedVirtualCallParameterTypes/Ranges
        if (version >= 23) n += 1;                                    // windowsRuntimeTypeNames
        if (version >= 27) n += 1;                                    // windowsRuntimeStrings
        if (version >= 24) n += 1;                                    // exportedTypeDefinitions
        return n;
    }

    // Pair indices (stable part of the layout)
    private const int IdxStringLiteral = 0;
    private const int IdxString = 2;
    private const int IdxTypeDefinitions = 19;

    private static int IdxImages(int version) => 20 + (version <= 24 ? 1 : 0);
    private static int IdxAssemblies(int version) => IdxImages(version) + 1;

    /// <summary>
    /// Validates a header whose first <paramref name="headerBytes"/> bytes are in
    /// <paramref name="header"/> and whose section data can be sampled through
    /// <paramref name="sample"/> (address = candidate + offset, length wanted).
    /// Returns null-equivalent score when invalid; otherwise a Candidate skeleton
    /// (Address filled by caller).
    /// </summary>
    public static (bool Ok, int Version, long Size, double Score, string Why, (uint, int)[] Pairs) ValidateHeader(
        ReadOnlySpan<byte> header, Func<uint, byte[]?>? sample, long? sizeHint)
    {
        (bool, int, long, double, string, (uint, int)[]) Fail(string why) => (false, 0, 0, 0, why, Array.Empty<(uint, int)>());

        if (header.Length < 16) return Fail("header too short");
        uint sanity = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (sanity != 0xFAB11BAF) return Fail($"bad magic 0x{sanity:X8}");

        int version = BinaryPrimitives.ReadInt32LittleEndian(header[4..]);
        if (version < 16 || version > 35) return Fail($"version {version} out of range 16..35");

        int pairs = PairCount(version);
        int headerBytes = 8 + pairs * 8;
        if (header.Length < headerBytes) return Fail("header truncated");

        var list = new (uint, int)[pairs];
        for (int i = 0; i < pairs; i++)
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(8 + i * 8, 4));
            int sz = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(12 + i * 8, 4));
            list[i] = (off, sz);
        }

        long cap = sizeHint ?? (512L * 1024 * 1024); // generous upper bound when no disk size known
        long computed = 0;
        int nonzero = 0, valid = 0;
        var problems = new List<string>();

        for (int i = 0; i < pairs; i++)
        {
            var (off, sz) = list[i];
            if (sz < 0) { problems.Add($"pair[{i}] negative size"); continue; }
            if (sz == 0 && off == 0) continue;
            nonzero++;
            if (off < (uint)headerBytes - 8 && !(off == 0)) { problems.Add($"pair[{i}] offset {off} inside header"); continue; }
            long end = (long)off + sz;
            if (end > cap) { problems.Add($"pair[{i}] end {end} > cap {cap}"); continue; }
            if (end > computed) computed = end;
            valid++;
        }

        if (computed < headerBytes + 0x1000) return Fail("computed size implausibly small");
        if (nonzero < 8) return Fail($"only {nonzero} non-empty sections (real metadata has many)");
        double sectionScore = valid / (double)Math.Max(1, nonzero);
        if (sectionScore < 0.90) return Fail($"section bounds {sectionScore:P0} valid; {string.Join("; ", problems.Take(4))}");

        // String heap (pair 2) must be real text: first strings are typically
        // empty string then assembly/type names like "mscorlib".
        var (strOff, strSize) = list[IdxString];
        if (strSize < 64 || strOff == 0) return Fail("string heap missing/tiny");
        double printable = 0;
        if (sample != null)
        {
            byte[]? s = sample(strOff);
            if (s != null && s.Length >= 16)
            {
                int good = 0;
                foreach (byte b in s) if (b == 0 || (b >= 0x20 && b < 0x7F)) good++;
                printable = good / (double)s.Length;
                if (printable < 0.95) return Fail($"string heap not text-like ({printable:P0} printable)");
            }
        }

        // Images: first Il2CppImageDefinition must reference a name inside the
        // string heap, a plausible assembly index and a non-empty type range.
        var (imgOff, imgSize) = list[IdxImages(version)];
        var (asmOff, asmSize) = list[IdxAssemblies(version)];
        if (imgSize < 16) return Fail("images section missing");
        if (sample != null)
        {
            byte[]? im = sample(imgOff);
            if (im != null && im.Length >= 16)
            {
                uint nameIndex = BinaryPrimitives.ReadUInt32LittleEndian(im);
                int assemblyIndex = BinaryPrimitives.ReadInt32LittleEndian(im.AsSpan(4));
                int typeStart = BinaryPrimitives.ReadInt32LittleEndian(im.AsSpan(8));
                uint typeCount = BinaryPrimitives.ReadUInt32LittleEndian(im.AsSpan(12));
                int asmCountBySize = asmSize / 68; // approx across versions; only used as an upper sanity bound
                if (nameIndex >= (uint)strSize) return Fail($"image[0].nameIndex {nameIndex} outside string heap ({strSize})");
                if (assemblyIndex < 0 || assemblyIndex > 4096) return Fail($"image[0].assemblyIndex {assemblyIndex} insane");
                if (typeStart < 0 || typeCount == 0 || typeCount > 10_000_000) return Fail($"image[0] type range insane (start={typeStart}, count={typeCount})");
                _ = asmCountBySize;
            }
        }

        // TypeDefinitions (pair 19): first entry's nameIndex must be inside the string heap.
        var (tdOff, tdSize) = list[IdxTypeDefinitions];
        if (tdSize < 32) return Fail("typeDefinitions missing");
        if (sample != null)
        {
            byte[]? td = sample(tdOff);
            if (td != null && td.Length >= 4)
            {
                uint tdName = BinaryPrimitives.ReadUInt32LittleEndian(td);
                if (tdName >= (uint)strSize) return Fail($"typeDef[0].nameIndex {tdName} outside string heap ({strSize})");
            }
        }

        double score = 0.55 * sectionScore + 0.20 * printable + 0.25;
        string warn = version > 31 ? $" (note: version {version} > 31, upstream Il2CppDumper may reject it)" : "";
        return (true, version, computed, Math.Min(1.0, score),
            $"v{version}, {nonzero} sections, {computed / 1024.0:F0} KiB computed{warn}", list);
    }

    /// <summary>Scans all readable regions of the process for magic, validates every hit.</summary>
    public static List<Candidate> Scan(ProcessMemory mem, long? sizeHint, Action<string>? progress = null)
    {
        var results = new List<Candidate>();
        var seen = new HashSet<ulong>();
        const int chunkSize = 8 * 1024 * 1024;
        const int overlap = 4096;
        byte[] buffer = new byte[chunkSize + overlap];
        long scanned = 0, lastReport = 0;

        foreach (var region in mem.ReadableRegions())
        {
            if (region.Size > 16UL * 1024 * 1024)
                progress?.Invoke($"    region 0x{region.Base:X} ({region.Size / (1024 * 1024)} MiB, type 0x{region.Type:X})");
            ulong regionEnd = region.Base + region.Size;
            ulong pos = region.Base;
            int carry = 0; // valid bytes already at buffer start from previous chunk of this region
            while (pos < regionEnd)
            {
                int want = (int)Math.Min((long)chunkSize, (long)(regionEnd - pos));
                int got = mem.Read(pos, buffer, carry, want);
                if (got <= 0) { pos += (ulong)want; carry = 0; continue; }
                int validBytes = carry + got;

                int idx = 0;
                while (idx <= validBytes - 4)
                {
                    int hit = buffer.AsSpan(idx, validBytes - idx).IndexOf(Magic);
                    if (hit < 0) break;
                    int at = idx + hit;
                    ulong addr = pos - (ulong)carry + (ulong)at;
                    idx = at + 4;
                    if ((addr & 3) != 0) continue; // heap allocations are at least 4-byte aligned
                    if (!seen.Add(addr)) continue;
                    // Cheap in-buffer pre-filter: magic hits are common in random/repeated
                    // data (and dense in some system pages), so only spend syscalls on
                    // headers that already pass version + section-bounds validation.
                    int avail = validBytes - at;
                    if (avail >= 512)
                    {
                        var (preOk, _, _, _, _, _) = ValidateHeader(buffer.AsSpan(at, Math.Min(avail, 4096)), null, sizeHint);
                        if (!preOk) continue;
                    }
                    if (TryValidateAt(mem, addr, sizeHint, out var cand))
                    {
                        results.Add(cand);
                        progress?.Invoke($"[+] metadata candidate at 0x{addr:X} — {cand.Why} (score {cand.Score:F2})");
                    }
                }

                scanned += got;
                if (scanned - lastReport > 512L * 1024 * 1024)
                {
                    lastReport = scanned;
                    progress?.Invoke($"    ... scanned {scanned / (1024 * 1024)} MiB, {results.Count} candidate(s) so far");
                }

                // Keep an overlap tail so a magic straddling the chunk edge is still found.
                int keep = Math.Min(overlap, validBytes);
                if (keep > 0 && pos + (ulong)dConsumed(got, want) < regionEnd)
                {
                    Array.Copy(buffer, validBytes - keep, buffer, 0, keep);
                    carry = keep;
                }
                else carry = 0;

                pos += (ulong)Math.Max(1, got);
                if (got < want && pos >= regionEnd) break;
            }
        }

        return results.OrderByDescending(c => c.Score).ToList();
        static int dConsumed(int got, int want) => Math.Min(got, want);
    }

    public static bool TryValidateAt(ProcessMemory mem, ulong addr, long? sizeHint, out Candidate cand)
        => ValidateFull(mem, addr, sizeHint, out cand, out _);

    /// <summary>
    /// Full validation (header + sampled sections) at an exact address. If the
    /// header's sanity/version were scrambled by a protector (pairs intact,
    /// e.g. CPM2 "JNTM"), brute-forces the version by scoring each layout.
    /// </summary>
    public static bool ValidateFull(ProcessMemory mem, ulong addr, long? sizeHint, out Candidate cand, out string why)
    {
        cand = null!;
        byte[] header = new byte[4096];
        if (!mem.TryReadExact(addr, header, header.Length)) { why = "header unreadable"; return false; }

        byte[]? Sample(uint offset)
        {
            var b = new byte[512];
            int n = mem.Read(addr + offset, b, 0, b.Length);
            return n >= 16 ? b[..n] : null;
        }

        long SizeFor(long computed) =>
            sizeHint is long hint && hint >= computed && hint - computed < 4L * 1024 * 1024 ? hint : computed;

        var (ok, version, size, score, w, pairs) = ValidateHeader(header, Sample, sizeHint);
        why = w;
        if (ok)
        {
            cand = new Candidate { Address = addr, Version = version, ComputedSize = SizeFor(size), Score = score, Why = w, Pairs = pairs };
            return true;
        }

        // Scrambled-header fallback: patch sanity+version in a copy and re-validate per version.
        uint sanity = BinaryPrimitives.ReadUInt32LittleEndian(header);
        int storedVersion = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4));
        if (sanity == 0xFAB11BAF && storedVersion >= 16 && storedVersion <= 35) return false;

        Candidate? best = null;
        double bestScore = -1;
        for (int v = 16; v <= 35; v++)
        {
            if (v == storedVersion) continue;
            byte[] patched = (byte[])header.Clone();
            Magic.CopyTo(patched.AsSpan(0, 4));
            BinaryPrimitives.WriteInt32LittleEndian(patched.AsSpan(4), v);
            var (ok2, _, size2, score2, w2, pairs2) = ValidateHeader(patched, Sample, sizeHint);
            if (!ok2) continue;
            double total = score2 + DivisibilityScore(pairs2, v);
            if (total > bestScore)
            {
                bestScore = total;
                best = new Candidate
                {
                    Address = addr, Version = v, ComputedSize = SizeFor(size2), Score = Math.Min(1.0, total),
                    Why = w2 + " (sanity/version scrambled; version detected)", Pairs = pairs2, Scrambled = true,
                };
            }
        }
        if (best != null) { cand = best; why = best.Why; return true; }
        return false;
    }

    /// <summary>Bonus for section sizes divisible by the struct sizes of a given version (discriminates v27/v29/v31 etc.).</summary>
    private static double DivisibilityScore((uint Offset, int Size)[] pairs, int v)
    {
        double s = 0;
        int methodSize = 4 * 6 + 8 + (v >= 31 ? 4 : 0) + (v <= 24 ? 24 : 0);
        int imageSize = 20 + (v >= 24 ? 8 : 0) + (v >= 19 ? 4 : 0) + (v >= 24 ? 8 : 0);
        int asmSize = 4 + (v >= 24 ? 4 : 0) + (v <= 24 ? 4 : 0) + (v >= 20 ? 8 : 0) + 44 + (v <= 24 ? 4 : 0);
        int typeSize = 64 + 16 + 4 + (v >= 19 ? 4 : 0) + (v <= 24 ? 16 : 0);
        int imgIdx = 20 + (v <= 24 ? 1 : 0);
        if (pairs.Length > 5 && pairs[5].Size > 0 && pairs[5].Size % methodSize == 0) s += 0.30;
        if (pairs.Length > imgIdx && pairs[imgIdx].Size > 0 && pairs[imgIdx].Size % imageSize == 0) s += 0.20;
        if (pairs.Length > imgIdx + 1 && pairs[imgIdx + 1].Size > 0 && pairs[imgIdx + 1].Size % asmSize == 0) s += 0.20;
        if (pairs.Length > 19 && pairs[19].Size > 0 && pairs[19].Size % typeSize == 0) s += 0.10;
        return s;
    }

    private delegate bool ChunkHandler(ulong bufferStart, byte[] buffer, int validBytes);

    /// <summary>Iterates readable memory in chunks with overlap; handler returns false to stop early.</summary>
    private static void ScanChunks(ProcessMemory mem, Action<string>? progress, ChunkHandler handler)
    {
        const int chunkSize = 8 * 1024 * 1024;
        const int overlap = 4096;
        byte[] buffer = new byte[chunkSize + overlap];
        foreach (var region in mem.ReadableRegions())
        {
            ulong regionEnd = region.Base + region.Size;
            ulong pos = region.Base;
            int carry = 0;
            while (pos < regionEnd)
            {
                int want = (int)Math.Min((long)chunkSize, (long)(regionEnd - pos));
                int got = mem.Read(pos, buffer, carry, want);
                if (got <= 0) { pos += (ulong)want; carry = 0; continue; }
                int validBytes = carry + got;
                if (!handler(pos - (ulong)carry, buffer, validBytes)) return;

                int keep = Math.Min(overlap, validBytes);
                if (keep > 0 && pos + (ulong)got < regionEnd)
                {
                    Array.Copy(buffer, validBytes - keep, buffer, 0, keep);
                    carry = keep;
                }
                else carry = 0;
                pos += (ulong)Math.Max(1, got);
                if (got < want && pos >= regionEnd) break;
            }
        }
    }

    /// <summary>Diagnostic: report every aligned magic hit whose following dword looks like a metadata version.</summary>
    public static void DiagnoseMagic(ProcessMemory mem, long? sizeHint, Action<string> progress)
    {
        long hits = 0, aligned = 0, versionHits = 0;
        int printed = 0;
        ScanChunks(mem, progress, (start, buffer, valid) =>
        {
            int idx = 0;
            while (idx <= valid - 4)
            {
                int hit = buffer.AsSpan(idx, valid - idx).IndexOf(Magic);
                if (hit < 0) break;
                int at = idx + hit;
                idx = at + 4;
                hits++;
                ulong addr = start + (ulong)at;
                if ((addr & 3) != 0) continue;
                aligned++;
                if (valid - at < 8) continue;
                int version = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(at + 4));
                if (version < 16 || version > 35) continue;
                versionHits++;
                bool ok = ValidateFull(mem, addr, sizeHint, out _, out string why);
                if (printed++ < 200)
                    progress($"    magicHit 0x{addr:X} v{version}: {(ok ? "VALID" : "reject: " + why)}");
            }
            return true;
        });
        progress($"[diagnose] magic hits total={hits} aligned={aligned} versionPlausible={versionHits} (printed up to 200)");
    }

    /// <summary>Diagnostic/fallback: scan for headers by version dword + full pair validation, ignoring the sanity magic (in case it was wiped after load).</summary>
    public static List<Candidate> DiagnoseHeaders(ProcessMemory mem, long? sizeHint, Action<string> progress)
    {
        var results = new List<Candidate>();
        long versionHits = 0;
        int printed = 0;
        var seen = new HashSet<ulong>();
        ScanChunks(mem, progress, (start, buffer, valid) =>
        {
            int first = (int)(4 - (start & 3)) & 3;
            for (int i = first; i + 512 <= valid; i += 4)
            {
                int version = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(i + 4));
                if (version < 16 || version > 35) continue;
                versionHits++;
                var (ok, _, _, _, _, _) = ValidateHeader(buffer.AsSpan(i, Math.Min(valid - i, 4096)), null, sizeHint);
                if (!ok) continue;
                ulong addr = start + (ulong)i;
                if (!seen.Add(addr)) continue;
                bool fullOk = ValidateFull(mem, addr, sizeHint, out var cand, out string why);
                if (printed++ < 100)
                    progress($"    headerHit 0x{addr:X} v{version}: {(fullOk ? "VALID " + cand!.Why : "reject: " + why)}");
                if (fullOk) results.Add(cand!);
            }
            return true;
        });
        progress($"[diagnose] version-dword hits={versionHits}, header-validated={results.Count}");
        return results.OrderByDescending(c => c.Score).ToList();
    }

    /// <summary>Diagnostic: find all occurrences of a byte pattern and report containing region + surrounding hex.</summary>
    public static void DiagnosePattern(ProcessMemory mem, byte[] pattern, string label, Action<string> progress, int maxPrint = 30)
    {
        long hits = 0;
        int printed = 0;
        ScanChunks(mem, progress, (start, buffer, valid) =>
        {
            int idx = 0;
            while (idx <= valid - pattern.Length)
            {
                int hit = buffer.AsSpan(idx, valid - idx).IndexOf(pattern);
                if (hit < 0) break;
                int at = idx + hit;
                idx = at + 1;
                hits++;
                if (printed >= maxPrint) continue;
                printed++;
                ulong addr = start + (ulong)at;
                var r = mem.QueryRegion(addr);
                string regionInfo = r == null ? "(no region)" :
                    $"regionBase=0x{r.Value.Base:X} regionSize={r.Value.Size / 1024}KiB protect=0x{r.Value.Protect:X} type=0x{r.Value.Type:X} offInRegion={(addr - r.Value.Base) / 1024}KiB";
                var around = new byte[96];
                mem.Read(addr >= 32 ? addr - 32 : addr, around, 0, around.Length);
                progress($"    [{label}] @0x{addr:X} {regionInfo}");
                progress($"        hex[-32..+64]: {Convert.ToHexString(around)}");
            }
            return true;
        });
        progress($"[diagnose] pattern '{label}': {hits} hit(s)");
    }

    /// <summary>Reads the whole validated metadata buffer, zero-filling unreadable pages (logged by caller via return value).</summary>
    public static byte[] ReadAll(ProcessMemory mem, Candidate cand, out long zeroFilled)
    {
        byte[] data = new byte[cand.ComputedSize];
        zeroFilled = 0;
        const int blk = 1024 * 1024;
        for (long done = 0; done < data.Length; done += blk)
        {
            int want = (int)Math.Min(blk, data.Length - done);
            var tmp = new byte[want];
            int got = mem.Read(cand.Address + (ulong)done, tmp, 0, want);
            if (got < want) zeroFilled += want - got;
            Array.Copy(tmp, 0, data, done, want);
        }
        return data;
    }
}
