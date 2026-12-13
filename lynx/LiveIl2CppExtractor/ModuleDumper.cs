using System.Buffers.Binary;
using System.Diagnostics;

namespace LiveIl2CppExtractor;

internal sealed record ModuleInfo(string Name, string? FilePath, ulong Base, ulong Size);

internal static class ModuleDumper
{
    public static ModuleInfo? FindModule(Process proc, string wantedName)
    {
        try
        {
            foreach (ProcessModule m in proc.Modules)
            {
                if (string.Equals(m.ModuleName, wantedName, StringComparison.OrdinalIgnoreCase))
                {
                    return new ModuleInfo(m.ModuleName, m.FileName, (ulong)m.BaseAddress, (ulong)m.ModuleMemorySize);
                }
            }
        }
        catch (Exception e)
        {
            Console.WriteLine($"[!] module enumeration failed: {e.Message}");
        }
        return null;
    }

    public static void CopyModuleFromDisk(ModuleInfo mod, string dest)
    {
        if (string.IsNullOrEmpty(mod.FilePath) || !File.Exists(mod.FilePath))
            throw new FileNotFoundException("module file not found for disk copy", mod.FilePath);
        File.Copy(mod.FilePath, dest, overwrite: true);
        Console.WriteLine($"[+] GameAssembly copied from disk ({new FileInfo(dest).Length / 1024.0:F0} KiB) -> {dest}");
    }

    /// <summary>
    /// Rebuilds a loadable PE *file* from the in-memory module image: section data is
    /// relocated from VirtualAddress to PointerToRawData. Needed when the on-disk
    /// GameAssembly.dll is stripped/patched but the live image is intact. Headers are
    /// copied verbatim; section VirtualSize beyond SizeOfRawData is zero-padded.
    /// </summary>
    public static void DumpModuleFromMemory(ProcessMemory mem, ModuleInfo mod, string dest)
    {
        byte[] hdr = new byte[0x1000];
        if (!mem.TryReadExact(mod.Base, hdr, hdr.Length))
            throw new InvalidOperationException("cannot read module headers from memory");

        if (BinaryPrimitives.ReadUInt16LittleEndian(hdr) != 0x5A4D)
            throw new InvalidOperationException("no MZ header at module base");
        int peOff = BinaryPrimitives.ReadInt32LittleEndian(hdr.AsSpan(0x3C));
        if (BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(peOff)) != 0x00004550)
            throw new InvalidOperationException("no PE signature at module base");

        int sections = BinaryPrimitives.ReadUInt16LittleEndian(hdr.AsSpan(peOff + 6));
        int optSize = BinaryPrimitives.ReadUInt16LittleEndian(hdr.AsSpan(peOff + 20));
        int secOff = peOff + 24 + optSize;

        var secs = new List<(uint vAddr, uint vSize, uint rawPtr, uint rawSize)>();
        long outSize = 0x1000;
        for (int i = 0; i < sections; i++)
        {
            int o = secOff + i * 40;
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(o + 16));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(o + 20));
            uint vSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(o + 8));
            uint vAddr = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(o + 12));
            secs.Add((vAddr, vSize, rawPtr, rawSize));
            outSize = Math.Max(outSize, (long)rawPtr + rawSize);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(dest))!);
        using var fs = new FileStream(dest, FileMode.Create, FileAccess.Write);
        fs.SetLength(outSize);
        fs.Write(hdr, 0, (int)Math.Min(0x1000, outSize));

        foreach (var s in secs)
        {
            if (s.rawSize == 0 || s.rawPtr == 0) continue;
            long toCopy = Math.Min(s.rawSize, s.vSize == 0 ? s.rawSize : s.vSize);
            const int blk = 1024 * 1024;
            fs.Seek(s.rawPtr, SeekOrigin.Begin);
            for (long done = 0; done < toCopy; done += blk)
            {
                int want = (int)Math.Min(blk, toCopy - done);
                var tmp = new byte[want];
                mem.Read(mod.Base + s.vAddr + (ulong)done, tmp, 0, want);
                fs.Write(tmp, 0, want);
            }
        }
        Console.WriteLine($"[+] GameAssembly reconstructed from memory ({outSize / 1024.0:F0} KiB, {sections} sections) -> {dest}");
    }

    /// <summary>Counts qword pointers to <paramref name="target"/> inside a module range — confidence check that a candidate is the real global metadata.</summary>
    public static int CountPointersTo(ProcessMemory mem, ModuleInfo mod, ulong target)
    {
        int count = 0;
        byte[] needle = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(needle, target);
        const int chunk = 4 * 1024 * 1024;
        byte[] buf = new byte[chunk + 8];
        int carry = 0;
        ulong pos = mod.Base, end = mod.Base + mod.Size;
        while (pos < end)
        {
            int want = (int)Math.Min(chunk, (long)(end - pos));
            int got = mem.Read(pos, buf, carry, want);
            if (got <= 0) { pos += (ulong)want; carry = 0; continue; }
            int valid = carry + got;
            int idx = 0;
            while (idx <= valid - 8)
            {
                int hit = buf.AsSpan(idx, valid - idx).IndexOf(needle);
                if (hit < 0) break;
                count++;
                idx += hit + 8;
            }
            int keep = Math.Min(8, valid);
            if (pos + (ulong)got < end) { Array.Copy(buf, valid - keep, buf, 0, keep); carry = keep; } else carry = 0;
            pos += (ulong)got;
        }
        return count;
    }

    /// <summary>Auto-locates the on-disk global-metadata.dat next to GameAssembly.dll (used only as a size hint).</summary>
    public static string? FindMetadataHint(ModuleInfo? mod)
    {
        if (mod?.FilePath is null) return null;
        string dir = Path.GetDirectoryName(mod.FilePath)!;
        foreach (var dataDir in Directory.GetDirectories(dir, "*_Data"))
        {
            string p = Path.Combine(dataDir, "il2cpp_data", "Metadata", "global-metadata.dat");
            if (File.Exists(p)) return p;
        }
        string direct = Path.Combine(dir, "global-metadata.dat");
        return File.Exists(direct) ? direct : null;
    }
}
