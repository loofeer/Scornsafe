using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

class ScornSafe
{
    // ---- Win32 ----
    const uint PROCESS_VM_READ = 0x0010;
    const uint PROCESS_VM_WRITE = 0x0020;
    const uint PROCESS_VM_OPERATION = 0x0008;
    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint MEM_COMMIT = 0x1000;
    const uint MEM_FREE = 0x10000;
    const uint PAGE_READWRITE = 0x04;
    const uint PAGE_EXECUTE_READWRITE = 0x40;
    const uint PAGE_GUARD = 0x100;
    const uint PAGE_NOACCESS = 0x01;

    [StructLayout(LayoutKind.Sequential)]
    struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, IntPtr len);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, IntPtr size, uint allocType, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, IntPtr size, uint freeType);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualProtectEx(IntPtr h, IntPtr addr, IntPtr size, uint newProtect, out uint oldProtect);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FlushInstructionCache(IntPtr h, IntPtr addr, IntPtr size);

    static IntPtr hProc;
    static string logPath;

    static void Log(string s)
    {
        try { File.AppendAllText(logPath, DateTime.Now.ToString("HH:mm:ss.fff") + " " + s + "\r\n"); } catch { }
    }

    static bool ReadBytes(long addr, byte[] buf)
    {
        IntPtr read;
        return ReadProcessMemory(hProc, new IntPtr(addr), buf, new IntPtr(buf.Length), out read) && read.ToInt64() == buf.Length;
    }
    static bool WriteBytes(long addr, byte[] buf)
    {
        IntPtr written;
        return WriteProcessMemory(hProc, new IntPtr(addr), buf, new IntPtr(buf.Length), out written) && written.ToInt64() == buf.Length;
    }
    static long ReadI64(long addr)
    {
        byte[] b = new byte[8];
        return ReadBytes(addr, b) ? BitConverter.ToInt64(b, 0) : 0;
    }
    static int ReadI32(long addr)
    {
        byte[] b = new byte[4];
        return ReadBytes(addr, b) ? BitConverter.ToInt32(b, 0) : 0;
    }
    static float ReadF32(long addr)
    {
        byte[] b = new byte[4];
        return ReadBytes(addr, b) ? BitConverter.ToSingle(b, 0) : float.NaN;
    }
    static bool WriteI32(long addr, int v) { return WriteBytes(addr, BitConverter.GetBytes(v)); }
    static bool WriteF32(long addr, float v) { return WriteBytes(addr, BitConverter.GetBytes(v)); }
    static byte ReadU8(long addr)
    {
        byte[] b = new byte[1];
        return ReadBytes(addr, b) ? b[0] : (byte)0;
    }
    static bool WriteU8(long addr, byte v) { return WriteBytes(addr, new byte[] { v }); }

    // LP AOB pattern (from Scorn CE table): x = wildcard nibble
    static readonly byte[] LpPattern = {
        0x48,0x00,0x00,0x00,0x00,0x00,0x00,0x74,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x75,0x00,0x00,0x00,0x00,0x48,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x5F,0xC3 };
    static readonly byte[] LpMask = {
        0xFF,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00,0x00,0x00,0xFF,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF };

    static long FindPatternInModule(long modBase, long modSize)
    {
        long pos = modBase;
        long end = modBase + modSize;
        int patLen = LpPattern.Length;
        byte[] buf = new byte[8 * 1024 * 1024];
        while (pos < end)
        {
            MEMORY_BASIC_INFORMATION mbi;
            IntPtr q = VirtualQueryEx(hProc, new IntPtr(pos), out mbi, new IntPtr(Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))));
            if (q == IntPtr.Zero) break;
            long baseAddr = mbi.BaseAddress.ToInt64();
            long size = mbi.RegionSize.ToInt64();
            if (baseAddr < pos) baseAddr = pos;
            long regionEnd = Math.Min(baseAddr + size, end);
            uint prot = mbi.Protect & 0xFF;
            bool readable = mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD) == 0 && prot != PAGE_NOACCESS &&
                (prot == 0x02 || prot == 0x04 || prot == 0x08 || prot == 0x10 || prot == 0x20 || prot == 0x40 || prot == 0x80);
            if (readable)
            {
                long p = baseAddr;
                while (p < regionEnd)
                {
                    int toRead = (int)Math.Min(buf.Length, regionEnd - p);
                    IntPtr read;
                    if (ReadProcessMemory(hProc, new IntPtr(p), buf, new IntPtr(toRead), out read) && read.ToInt64() > 0)
                    {
                        int n = (int)read.ToInt64();
                        for (int i = 0; i + patLen <= n; i++)
                        {
                            bool ok = true;
                            for (int j = 0; j < patLen; j++)
                            {
                                if ((buf[i + j] & LpMask[j]) != (LpPattern[j] & LpMask[j])) { ok = false; break; }
                            }
                            if (ok) return p + i;
                        }
                        if (toRead < patLen) break;
                        p += toRead - (patLen - 1);
                    }
                    else
                    {
                        p += toRead;
                        if (toRead < patLen) break;
                    }
                }
            }
            long next = baseAddr + size;
            if (next <= pos) break;
            pos = next;
        }
        return 0;
    }

    static long AllocateNear(long target, int size)
    {
        long maxDist = 0x70000000L;
        long start = Math.Max(0x10000L, target - maxDist);
        long end = Math.Min(0x7FFFFFFFFFFFL, target + maxDist);
        long addr = start;
        while (addr < end)
        {
            MEMORY_BASIC_INFORMATION mbi;
            IntPtr q = VirtualQueryEx(hProc, new IntPtr(addr), out mbi, new IntPtr(Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))));
            if (q == IntPtr.Zero) break;
            long baseAddr = mbi.BaseAddress.ToInt64();
            long regSize = mbi.RegionSize.ToInt64();
            if (mbi.State == MEM_FREE && regSize >= size)
            {
                long cand = (baseAddr + 0xFFFF) & ~0xFFFFL;
                if (cand + size <= baseAddr + regSize)
                {
                    IntPtr p = VirtualAllocEx(hProc, new IntPtr(cand), new IntPtr(size), 0x3000, PAGE_EXECUTE_READWRITE);
                    if (p != IntPtr.Zero)
                    {
                        long d = p.ToInt64() - target;
                        if (Math.Abs(d) <= 0x7FFF0000L) return p.ToInt64();
                        VirtualFreeEx(hProc, p, IntPtr.Zero, 0x8000);
                    }
                }
            }
            long next = baseAddr + regSize;
            if (next <= addr) break;
            addr = next;
        }
        return 0;
    }

    static bool InstallLpHook(long target, out long slotAddr)
    {
        slotAddr = 0;
        byte[] orig = new byte[7];
        if (!ReadBytes(target, orig)) { Log("hook: cannot read original bytes"); return false; }
        // sanity: should be 48 8B 42 70 48 85 C0
        if (!(orig[0] == 0x48 && orig[1] == 0x8B && orig[2] == 0x42 && orig[3] == 0x70 && orig[4] == 0x48 && orig[5] == 0x85 && orig[6] == 0xC0))
        {
            Log("hook: unexpected original bytes " + BitConverter.ToString(orig));
        }
        long stub = AllocateNear(target, 0x1000);
        if (stub == 0) { Log("hook: VirtualAllocEx near target failed"); return false; }
        long slot = stub + 0x40;
        byte[] code = new byte[0x100];
        // mov [rip+disp32], rdx
        code[0] = 0x48; code[1] = 0x89; code[2] = 0x15;
        int disp = (int)(slot - (stub + 7));
        Buffer.BlockCopy(BitConverter.GetBytes(disp), 0, code, 3, 4);
        // original overwritten bytes
        Buffer.BlockCopy(orig, 0, code, 7, 7);
        // jmp back to target+7
        code[14] = 0xE9;
        int relBack = (int)((target + 7) - (stub + 19));
        Buffer.BlockCopy(BitConverter.GetBytes(relBack), 0, code, 15, 4);
        for (int i = 19; i < 0x40; i++) code[i] = 0x90;
        // slot at +0x40 remains zero
        if (!WriteBytes(stub, code)) { Log("hook: writing stub failed"); return false; }

        uint oldProt;
        if (!VirtualProtectEx(hProc, new IntPtr(target), new IntPtr(7), PAGE_EXECUTE_READWRITE, out oldProt))
        {
            Log("hook: VirtualProtectEx failed " + Marshal.GetLastWin32Error());
            return false;
        }
        byte[] patch = new byte[7];
        patch[0] = 0xE9;
        int rel = (int)(stub - (target + 5));
        Buffer.BlockCopy(BitConverter.GetBytes(rel), 0, patch, 1, 4);
        patch[5] = 0x90; patch[6] = 0x90;
        bool wr = WriteBytes(target, patch);
        uint ignored;
        VirtualProtectEx(hProc, new IntPtr(target), new IntPtr(7), oldProt, out ignored);
        FlushInstructionCache(hProc, new IntPtr(target), new IntPtr(7));
        if (!wr) { Log("hook: patch write failed"); return false; }
        Log("hook installed target=0x" + target.ToString("X") + " stub=0x" + stub.ToString("X") + " slot=0x" + slot.ToString("X"));
        slotAddr = slot;
        return true;
    }

    static int Main(string[] args)
    {
        logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ScornSafe.log");
        try { File.WriteAllText(logPath, ""); } catch { }
        Log("ScornSafe starting");

        Process proc = null;
        var swWait = Stopwatch.StartNew();
        while (swWait.Elapsed.TotalSeconds < 600)
        {
            proc = Process.GetProcessesByName("Scorn-Win64-Shipping").FirstOrDefault();
            if (proc != null) break;
            Thread.Sleep(500);
        }
        if (proc == null) { Log("game process not found"); return 1; }
        Log("game pid=" + proc.Id);

        hProc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, false, proc.Id);
        if (hProc == IntPtr.Zero) { Log("OpenProcess failed " + Marshal.GetLastWin32Error()); return 2; }

        long modBase = 0, modSize = 0;
        try
        {
            foreach (ProcessModule m in proc.Modules)
            {
                if (m.ModuleName.Equals("Scorn-Win64-Shipping.exe", StringComparison.OrdinalIgnoreCase))
                {
                    modBase = m.BaseAddress.ToInt64();
                    modSize = m.ModuleMemorySize;
                    break;
                }
            }
        }
        catch (Exception e) { Log("Module enumeration failed: " + e.Message); return 3; }
        if (modBase == 0) { Log("module not found"); return 3; }
        Log("module base=0x" + modBase.ToString("X") + " size=0x" + modSize.ToString("X"));

        long target = FindPatternInModule(modBase, modSize);
        if (target == 0) { Log("LP AOB not found"); return 4; }
        Log("LP AOB at 0x" + target.ToString("X"));

        long lpSlot;
        if (!InstallLpHook(target, out lpSlot)) { Log("LP hook failed"); return 5; }

        long lastLp = 0;
        bool loggedHealth = false, loggedAmmo = false, loggedChamber = false, warnedNoLp = false;
        DateTime lastDiag = DateTime.MinValue;
        var loopTimer = Stopwatch.StartNew();

        while (!proc.HasExited)
        {
            long lp = ReadI64(lpSlot);
            if (lp != 0)
            {
                if (lp != lastLp)
                {
                    Log("LocalPlayer=0x" + lp.ToString("X"));
                    lastLp = lp;
                }
                long pc = ReadI64(lp + 0x30);
                if (pc != 0)
                {
                    long pawn = ReadI64(pc + 0x250);
                    if (pawn != 0)
                    {
                        long hc = ReadI64(pawn + 0x500);
                        float curH = float.NaN, maxH = float.NaN;
                        if (hc != 0)
                        {
                            curH = ReadF32(hc + 0x258);
                            maxH = ReadF32(hc + 0x25C);
                        }
                        bool validHealth = !float.IsNaN(maxH) && maxH > 0.1f && maxH < 100000f;
                        if (validHealth)
                        {
                            if (!loggedHealth)
                            {
                                loggedHealth = true;
                                Log("PlayerController=0x" + pc.ToString("X") + " Pawn=0x" + pawn.ToString("X") + " HealthController=0x" + hc.ToString("X") + " health=" + curH + " max=" + maxH);
                            }
                            // Make the player very tanky (survives a single big hit), then keep topped up.
                            if (maxH < 9000f)
                            {
                                WriteF32(hc + 0x258, 9999f);
                                WriteF32(hc + 0x25C, 9999f);
                                Log("health boosted to 9999 (was " + curH + "/" + maxH + ")");
                            }
                            else if (curH < maxH)
                            {
                                WriteF32(hc + 0x258, maxH);
                            }

                            // Infinite ammo (v1.2.2.0: WeaponController is Pawn+0x618; v1.1.5.1 had 0x610)
                            long wc = ReadI64(pawn + 0x618);
                            if (wc != 0)
                            {
                                long inv = ReadI64(wc + 0xD0);
                                if (inv != 0)
                                {
                                    long invAmmo = ReadI64(inv + 0x138);
                                    int invSize = ReadI32(inv + 0x140);
                                    if (invAmmo != 0 && invSize > 0 && invSize <= 8)
                                    {
                                        int n = Math.Min(invSize, 3);
                                        for (int i = 0; i < n; i++)
                                        {
                                            long e = invAmmo + i * 0x28;
                                            int maxA = ReadI32(e + 0x14);
                                            int curA = ReadI32(e + 0x10);
                                            if (maxA > 0 && maxA < 1000000 && curA < maxA)
                                            {
                                                WriteI32(e + 0x10, maxA);
                                                if (!loggedAmmo)
                                                {
                                                    loggedAmmo = true;
                                                    Log("InventoryAmmo base=0x" + invAmmo.ToString("X") + " size=" + invSize + " first refill: entry " + i + " " + curA + "->" + maxA);
                                                }
                                            }
                                        }
                                    }
                                }

                                // Loaded chamber ammo: CurrentWeapon+0x298 packs (bullets<<8)|capacity.
                                long cw = ReadI64(wc + 0xE0);
                                if (cw != 0)
                                {
                                    int chamber = ReadI32(cw + 0x298);
                                    int cap = chamber & 0xFF;
                                    int bullets = (chamber >> 8) & 0xFF;
                                    if (cap >= 1 && cap <= 32 && bullets <= cap)
                                    {
                                        int full = (cap << 8) | cap;
                                        if (chamber < full)
                                        {
                                            WriteI32(cw + 0x298, full);
                                            if (!loggedChamber)
                                            {
                                                loggedChamber = true;
                                                Log("chamber refill: weapon=0x" + cw.ToString("X") + " " + chamber + "->" + full);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            else if (!warnedNoLp && loopTimer.Elapsed.TotalSeconds > 20)
            {
                warnedNoLp = true;
                Log("warning: LocalPlayer pointer not set yet after 20s");
            }

            if ((DateTime.UtcNow - lastDiag).TotalSeconds > 30)
            {
                lastDiag = DateTime.UtcNow;
                Log("diag: lp=0x" + lp.ToString("X") + " healthLogged=" + loggedHealth + " ammoLogged=" + loggedAmmo + " loop=" + loopTimer.Elapsed.TotalSeconds.ToString("0") + "s");
            }
            Thread.Sleep(5);
        }
        Log("game exited");
        return 0;
    }
}
