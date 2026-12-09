using System;
using System.Text;
using System.Runtime.InteropServices;

 
 
 
public static class AnalysisJob {
    [StructLayout(LayoutKind.Sequential)] struct IO { public ulong a,b,c,d,e,f; }
    [StructLayout(LayoutKind.Sequential)] struct BASIC {
        public long processTime, jobTime; public uint flags;
        public UIntPtr minWorking, maxWorking; public uint activeProcesses;
        public UIntPtr affinity; public uint priority, scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] struct LIMITS {
        public BASIC basic; public IO io;
        public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUP {
        public int size; public string reserved, desktop, title;
        public uint x,y,width,height,xChars,yChars,fill,flags; public ushort show,reserved2;
        public IntPtr reservedPointer,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS { public IntPtr process,thread; public uint pid,tid; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int kind, ref LIMITS limits, uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcess(string app, StringBuilder command, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string directory, ref STARTUP startup, out PROCESS process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr GetStdHandle(int kind);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    static void Check(bool result) { if (!result) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
    static string Quote(string value) {
        var output = new StringBuilder("\""); int slashes = 0;
        foreach (char c in value) {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { output.Append('\\', slashes * 2 + 1); output.Append(c); }
            else { output.Append('\\', slashes); output.Append(c); }
            slashes = 0;
        }
        output.Append('\\', slashes * 2); output.Append('"'); return output.ToString();
    }
    public static int Main(string[] args) {
        IntPtr job = IntPtr.Zero; PROCESS process = new PROCESS();
        try {
            int memory = int.Parse(args[0]), timeout = int.Parse(args[1]);
            if (args.Length < 3 || memory < 32 || memory > 1024 || timeout < 100 || timeout > 600000) throw new ArgumentException("invalid analysis limits");
            job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
            LIMITS limits = new LIMITS();
            limits.basic.flags = 0x2000 | 0x100 | 0x200 | 0x8;
            limits.basic.activeProcesses = 16;
            limits.processMemory = new UIntPtr((ulong)memory * 1024 * 1024);
            limits.jobMemory = limits.processMemory;
            Check(SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(LIMITS))));
            STARTUP startup = new STARTUP(); startup.size = Marshal.SizeOf(typeof(STARTUP)); startup.flags = 0x100;
            startup.input = GetStdHandle(-10); startup.output = GetStdHandle(-11); startup.error = GetStdHandle(-12);
            foreach (IntPtr handle in new[]{startup.input,startup.output,startup.error}) Check(SetHandleInformation(handle,1,1));
            var command = new StringBuilder();
            for (int i=2; i<args.Length; i++) { if (i>2) command.Append(' '); command.Append(Quote(args[i])); }
            Check(CreateProcess(args[2],command,IntPtr.Zero,IntPtr.Zero,true,0x4 | 0x8000000,IntPtr.Zero,Environment.CurrentDirectory,ref startup,out process));
            Check(AssignProcessToJobObject(job,process.process));
            Check(ResumeThread(process.thread) != 0xffffffff);
            uint wait = WaitForSingleObject(process.process,(uint)timeout);
            if (wait == 258) { Check(TerminateJobObject(job,124)); WaitForSingleObject(process.process,5000); return 124; }
            Check(wait == 0);
            uint code; Check(GetExitCodeProcess(process.process,out code)); return unchecked((int)code);
        } catch (Exception error) {
            Console.Error.WriteLine("Analysis resource guard failed: " + error.Message);
            return 125;
        } finally {
            if (process.process != IntPtr.Zero) TerminateProcess(process.process,125);
            foreach (IntPtr handle in new[]{process.thread,process.process,job}) if (handle != IntPtr.Zero) CloseHandle(handle);
        }
    }
}
