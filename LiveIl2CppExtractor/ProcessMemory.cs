using System.Buffers;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace LiveIl2CppExtractor;

/// <summary>Minimal read-only handle over a target process (Win32).</summary>
internal sealed class ProcessMemory : IDisposable
{
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private const uint MEM_COMMIT = 0x1000;
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;

    public int Pid { get; }
    private IntPtr _handle;

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, UIntPtr len);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);

    public ProcessMemory(int pid)
    {
        Pid = pid;
        _handle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (_handle == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            throw new Win32Exception(err,
                $"OpenProcess(pid={pid}) failed: {new Win32Exception(err).Message}. " +
                "If this is Access Denied, run this tool elevated (as Administrator) and make sure the target is not a higher-integrity/admin process.");
        }
    }

    public readonly struct Region
    {
        public required ulong Base { get; init; }
        public required ulong Size { get; init; }
        public required uint Protect { get; init; }
        public required uint Type { get; init; }
    }

    /// <summary>Enumerates committed, readable, non-guard regions.</summary>
    public IEnumerable<Region> ReadableRegions()
    {
        ulong addr = 0;
        const ulong max = 0x00007FFF_FFFFFFFF;
        int mbiSize = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        while (addr < max)
        {
            UIntPtr ret = VirtualQueryEx(_handle, (IntPtr)addr, out var mbi, (UIntPtr)mbiSize);
            if (ret == UIntPtr.Zero)
                yield break;

            ulong regionBase = (ulong)mbi.BaseAddress;
            ulong regionSize = (ulong)mbi.RegionSize;
            if (regionSize == 0) yield break;

            bool readable = mbi.State == MEM_COMMIT
                            && (mbi.Protect & PAGE_NOACCESS) == 0
                            && (mbi.Protect & PAGE_GUARD) == 0
                            && IsReadableProtect(mbi.Protect);

            if (readable)
            {
                yield return new Region { Base = regionBase, Size = regionSize, Protect = mbi.Protect, Type = mbi.Type };
            }

            ulong next = regionBase + regionSize;
            if (next <= addr) yield break;
            addr = next;
        }
    }

    public readonly struct RegionInfo
    {
        public required ulong Base { get; init; }
        public required ulong Size { get; init; }
        public required uint Protect { get; init; }
        public required uint Type { get; init; }
        public required uint State { get; init; }
    }

    public RegionInfo? QueryRegion(ulong address)
    {
        int mbiSize = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        UIntPtr ret = VirtualQueryEx(_handle, (IntPtr)address, out var mbi, (UIntPtr)mbiSize);
        if (ret == UIntPtr.Zero) return null;
        return new RegionInfo
        {
            Base = (ulong)mbi.BaseAddress,
            Size = (ulong)mbi.RegionSize,
            Protect = mbi.Protect,
            Type = mbi.Type,
            State = mbi.State,
        };
    }

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern uint GetMappedFileNameA(IntPtr h, IntPtr addr, [Out] byte[] buf, uint size);

    /// <summary>Backing file name for a MEM_MAPPED region, if any.</summary>
    public string? GetMappedFileName(ulong address)
    {
        var buf = new byte[1024];
        uint n = GetMappedFileNameA(_handle, (IntPtr)address, buf, (uint)buf.Length);
        if (n == 0) return null;
        return System.Text.Encoding.ASCII.GetString(buf, 0, (int)n);
    }

    private static bool IsReadableProtect(uint protect)
    {
        uint p = protect & 0xFF;
        return p is 0x02 or 0x04 or 0x08 or 0x20 or 0x40 or 0x80;
    }

    /// <summary>
    /// Reads count bytes into buffer[offset..]. Returns bytes obtained (buffer is
    /// zero-filled past unreadable pages). NOTE: P/Invoke marshals a byte[] from
    /// index 0, so a non-zero destination offset goes through a pooled scratch array.
    /// </summary>
    public int Read(ulong address, byte[] buffer, int offset, int count)
    {
        byte[]? scratch = null;
        byte[] dest = buffer;
        if (offset != 0)
        {
            scratch = ArrayPool<byte>.Shared.Rent(count);
            dest = scratch;
        }

        try
        {
            bool ok = ReadProcessMemory(_handle, (IntPtr)address, dest, (UIntPtr)count, out UIntPtr read);
            if (ok && read == (UIntPtr)count)
            {
                if (scratch != null) Array.Copy(scratch, 0, buffer, offset, count);
                return count;
            }

            // Partial/failed bulk read: re-read page by page into the real destination.
            int done = 0;
            const int page = 0x1000;
            var tmp = new byte[page];
            while (done < count)
            {
                int want = Math.Min(page, count - done);
                if (ReadProcessMemory(_handle, (IntPtr)(address + (ulong)done), tmp, (UIntPtr)want, out UIntPtr r) && r != UIntPtr.Zero)
                {
                    Array.Copy(tmp, 0, buffer, offset + done, (int)r);
                    if ((int)r < want) Array.Clear(buffer, offset + done + (int)r, want - (int)r);
                    done += want;
                }
                else
                {
                    Array.Clear(buffer, offset + done, want);
                    done += want;
                }
            }
            return done;
        }
        finally
        {
            if (scratch != null) ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    public bool TryReadExact(ulong address, byte[] buffer, int count)
    {
        int got = Read(address, buffer, 0, count);
        return got >= count;
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero) { CloseHandle(_handle); _handle = IntPtr.Zero; }
    }
}
