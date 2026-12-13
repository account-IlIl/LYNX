using System.Buffers.Binary;
using System.Text;

namespace LiveIl2CppExtractor;

/// <summary>
/// Static analysis of a GameAssembly.dll image (no execution):
///  - PE sections / exports (il2cpp_init RVA)
///  - strings referencing the metadata file ("global-metadata.dat")
///  - RIP-relative xrefs to those strings in executable sections
///  - for each xref, the first E8 call after it: its return address is where a
///    hardware breakpoint captures RAX = decrypted-metadata header pointer.
/// This replaces the hand-found CPM2 RVA (0x78A70C) with per-binary discovery.
/// </summary>
internal static class GameAssemblyAnalyzer
{
    public sealed record Analysis(
        string GameAssemblyPath,
        ulong Il2CppInitRva,
        IReadOnlyList<ulong> LoaderReturnSites,
        IReadOnlyList<string> Notes);

    private sealed record Section(string Name, uint Va, uint VSize, uint RawPtr, uint RawSize, uint Chars)
    {
        public bool Executable => (Chars & 0x2000_0000) != 0;
        public uint Span => Math.Max(VSize, RawSize);
    }

    public static Analysis Analyze(string gameAssemblyPath)
    {
        byte[] data = File.ReadAllBytes(gameAssemblyPath);
        var notes = new List<string>();
        if (data.Length < 0x100 || BinaryPrimitives.ReadUInt16LittleEndian(data) != 0x5A4D)
            throw new InvalidDataException("not a PE file (no MZ): " + gameAssemblyPath);

        int peOff = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(0x3C));
        if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(peOff)) != 0x0000_4550)
            throw new InvalidDataException("PE signature not found");

        int nSec = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 6));
        int optSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(peOff + 20));
        int opt = peOff + 24;
        bool pe64 = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(opt)) == 0x20B;
        int ddBase = opt + (pe64 ? 112 : 96);
        int secOff = opt + optSize;

        var sections = new List<Section>();
        for (int i = 0; i < nSec; i++)
        {
            int o = secOff + i * 40;
            string name = Encoding.ASCII.GetString(data, o, 8).TrimEnd('\0');
            sections.Add(new Section(
                name,
                BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 12)),
                BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 8)),
                BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 20)),
                BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 16)),
                BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 36))));
        }

        ulong? OffToVa(long fileOff)
        {
            foreach (var s in sections)
                if (fileOff >= s.RawPtr && fileOff < (long)s.RawPtr + s.RawSize)
                    return (ulong)(s.Va + (fileOff - s.RawPtr));
            return null;
        }
        long? VaToOff(ulong va)
        {
            foreach (var s in sections)
                if (va >= s.Va && va < (ulong)s.Va + s.Span)
                    return (long)(s.RawPtr + (va - s.Va));
            return null;
        }

        // il2cpp_init export RVA
        ulong initRva = 0;
        uint expRva = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(ddBase));
        if (expRva != 0 && VaToOff(expRva) is long eo)
        {
            uint nNames = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)eo + 24));
            long aNames = VaToOff(BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)eo + 32))) ?? -1;
            long aOrds = VaToOff(BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)eo + 36))) ?? -1;
            long aFuncs = VaToOff(BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)eo + 28))) ?? -1;
            for (uint i = 0; i < nNames && aNames >= 0; i++)
            {
                long no = VaToOff(BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)aNames + (int)i * 4))) ?? -1;
                if (no < 0) continue;
                int end = Array.IndexOf(data, (byte)0, (int)no);
                if (end < 0) continue;
                string name = Encoding.ASCII.GetString(data, (int)no, end - (int)no);
                if (name == "il2cpp_init")
                {
                    ushort ord = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan((int)aOrds + (int)i * 2));
                    initRva = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)aFuncs + ord * 4));
                    break;
                }
            }
        }
        notes.Add($"il2cpp_init RVA = 0x{initRva:X}");

        // string occurrences
        var stringVAs = new List<ulong>();
        foreach (string needle in new[] { "global-metadata.dat", "global-metadata" })
        {
            byte[] pat = Encoding.ASCII.GetBytes(needle);
            int idx = 0;
            while (idx <= data.Length - pat.Length)
            {
                int hit = data.AsSpan(idx).IndexOf(pat);
                if (hit < 0) break;
                long fileOff = idx + hit;
                if (OffToVa(fileOff) is ulong va) stringVAs.Add(va);
                idx = (int)fileOff + 1;
            }
            if (stringVAs.Count > 0) break;
        }
        notes.Add($"metadata filename strings: {stringVAs.Count} occurrence(s)");

        // RIP-relative lea/mov xrefs in executable sections
        var sites = new List<ulong>();
        var seenSites = new HashSet<ulong>();
        foreach (var sec in sections.Where(s => s.Executable))
        {
            int start = (int)sec.RawPtr;
            int len = (int)Math.Min(sec.RawSize, data.Length - start);
            ReadOnlySpan<byte> code = data.AsSpan(start, len);
            for (int i = 0; i + 7 <= len; i++)
            {
                byte b0 = code[i];
                if (b0 is not (0x48 or 0x49 or 0x4C or 0x4D)) continue;
                byte op = code[i + 1];
                if (op is not (0x8D or 0x8B or 0x63)) continue;
                if ((code[i + 2] & 0xC7) != 0x05) continue;
                int disp = BinaryPrimitives.ReadInt32LittleEndian(code.Slice(i + 3, 4));
                ulong insnVa = (ulong)sec.Va + (uint)i;
                ulong target = insnVa + 7 + (ulong)(long)disp;
                if (!stringVAs.Contains(target)) continue;

                // Walk instructions from the xref to the first E8 call (≤12 insns / 0x80 bytes).
                ulong? site = FindFirstCallReturnSite(data, sec, insnVa, VaToOff, notes);
                if (site != null && seenSites.Add(site.Value))
                {
                    sites.Add(site.Value);
                    notes.Add($"xref @0x{insnVa:X} ({sec.Name}) -> loader call return site 0x{site.Value:X}");
                }
            }
        }

        return new Analysis(gameAssemblyPath, initRva, sites, notes);
    }

    /// <summary>Decodes forward from the xref instruction; returns (call insn VA + 5) for the first E8 rel32, or null.</summary>
    private static ulong? FindFirstCallReturnSite(
        byte[] data, Section sec, ulong xrefVa,
        Func<ulong, long?> vaToOff, List<string> notes)
    {
        long offL = vaToOff(xrefVa) ?? -1;
        if (offL < 0) return null;
        int pos = (int)offL;
        int limit = pos + 0x80;
        ReadOnlySpan<byte> buf = data;
        for (int steps = 0; steps < 16 && pos < limit; steps++)
        {
            int len = InstructionLength(buf.Slice(pos));
            if (len <= 0) return null;
            byte op = buf[pos];
            // skip REX/legacy prefixes already consumed by decoder: opcode position = pos + prefixLen
            int opPos = pos;
            while (opPos < pos + len && buf[opPos] is 0x40 or 0x41 or 0x42 or 0x43 or 0x44 or 0x45 or 0x46 or 0x47
                   or 0x48 or 0x49 or 0x4A or 0x4B or 0x4C or 0x4D or 0x4E or 0x4F
                   or 0xF0 or 0xF2 or 0xF3 or 0x2E or 0x36 or 0x3E or 0x64 or 0x65 or 0x66 or 0x67)
                opPos++;
            if (buf[opPos] == 0xE8)
            {
                ulong insnVa = xrefVa + (ulong)(pos - (int)(vaToOff(xrefVa) ?? pos));
                return insnVa + 5;
            }
            pos += len;
        }
        return null;
    }

    /// <summary>
    /// Minimal x86-64 instruction-length decoder (subset covering typical
    /// prologue/argument-setup code). Returns -1 when undecodable.
    /// </summary>
    private static int InstructionLength(ReadOnlySpan<byte> s)
    {
        int i = 0;
        while (i < s.Length && s[i] is 0x40 or 0x41 or 0x42 or 0x43 or 0x44 or 0x45 or 0x46 or 0x47
               or 0x48 or 0x49 or 0x4A or 0x4B or 0x4C or 0x4D or 0x4E or 0x4F
               or 0xF0 or 0xF2 or 0xF3 or 0x2E or 0x36 or 0x3E or 0x64 or 0x65 or 0x66 or 0x67)
        {
            i++;
            if (i > 4) break;
        }
        if (i >= s.Length) return -1;
        byte op = s[i++];

        int ModRmLen(ReadOnlySpan<byte> t, int at)
        {
            if (at >= t.Length) return -1;
            byte m = t[at];
            int mod = m >> 6, rm = m & 7;
            int len = 1;
            bool sib = mod != 3 && rm == 4;
            int? sibBase = null;
            if (sib)
            {
                if (at + 1 >= t.Length) return -1;
                sibBase = t[at + 1] & 7;
                len++;
            }
            if (mod == 0)
            {
                if (rm == 5) len += 4;
                else if (sib && sibBase == 5) len += 4;
            }
            else if (mod == 1) len += 1;
            else if (mod == 2) len += 4;
            return len;
        }

        if (op == 0x0F)
        {
            if (i >= s.Length) return -1;
            byte op2 = s[i++];
            if (op2 is >= 0x80 and <= 0x8F) return i + 4;              // jcc rel32
            if (op2 is 0x05 or 0x0B or 0x1F)                          // syscall/ud2/nop: 0x1F has ModRM
            {
                if (op2 == 0x1F) { int l = ModRmLen(s, i); return l < 0 ? -1 : i + l; }
                return i;
            }
            int l2 = ModRmLen(s, i);
            return l2 < 0 ? -1 : i + l2;
        }

        // one-byte opcodes without ModRM
        if (op is >= 0x50 and <= 0x5F) return i;                       // push/pop reg
        if (op is >= 0x70 and <= 0x7F) return i + 1;                   // jcc rel8
        if (op == 0xEB) return i + 1;
        if (op == 0xE8 || op == 0xE9) return i + 4;                    // call/jmp rel32
        if (op == 0x68) return i + 4;
        if (op == 0x6A) return i + 1;
        if (op is 0xC3 or 0xC9 or 0x90 or 0xCC or 0xF4) return i;
        if (op is >= 0xB8 and <= 0xBF) return i + 8;                   // mov reg, imm64 (REX.W assumed common case)
        if ((op is >= 0x04 and <= 0x05) || (op is >= 0x0C and <= 0x0D) || (op is >= 0x14 and <= 0x15)
            || (op is >= 0x1C and <= 0x1D) || (op is >= 0x24 and <= 0x25) || (op is >= 0x2C and <= 0x2D)
            || (op is >= 0x34 and <= 0x35) || op == 0x3C || op == 0x3D) return i + (op % 2 == 1 ? 4 : 1); // accumulator imm (approx)

        // ModRM opcodes
        bool hasModRm = op is
            0x63 or 0x69 or 0x6B or
            0x80 or 0x81 or 0x83 or
            0x84 or 0x85 or 0x86 or 0x87 or 0x88 or 0x89 or 0x8A or 0x8B or 0x8D or 0x8F or
            0xC0 or 0xC1 or 0xC6 or 0xC7 or
            0xD0 or 0xD1 or 0xD2 or 0xD3 or
            0xF6 or 0xF7 or 0xFE or 0xFF or
            0x00 or 0x01 or 0x02 or 0x03 or 0x08 or 0x09 or 0x0A or 0x0B or
            0x10 or 0x11 or 0x12 or 0x13 or 0x18 or 0x19 or 0x1A or 0x1B or
            0x20 or 0x21 or 0x22 or 0x23 or 0x28 or 0x29 or 0x2A or 0x2B or
            0x30 or 0x31 or 0x32 or 0x33 or 0x38 or 0x39 or 0x3A or 0x3B;
        if (!hasModRm) return -1;

        int ml = ModRmLen(s, i);
        if (ml < 0) return -1;
        int end = i + ml;
        // immediates after ModRM
        if (op == 0x69) end += 4;
        else if (op == 0x6B || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6) end += 1;
        else if (op == 0x81 || op == 0xC7) end += 4;
        else if (op is 0xF6 or 0xF7)
        {
            int reg = (s[i] >> 3) & 7;
            if (reg == 0) end += op == 0xF6 ? 1 : 4;
        }
        return end <= s.Length ? end : -1;
    }
}
