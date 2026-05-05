$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin) {
    Write-Host "`n[WARNING] This script is NOT running with Administrator privileges." -ForegroundColor Red
    Write-Host "[ACTION] Please right-click PowerShell and then select 'Run as Administrator.'" -ForegroundColor Yellow
    Write-Host ""
    Pause
    exit 1
}

# ─────────────────────────────────────────────────────────────
#  Native / P-Invoke definitions
# ─────────────────────────────────────────────────────────────
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public class Mem {
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool   ReadProcessMemory(IntPtr hProc, IntPtr addr, byte[] buf, int size, out int read);
    [DllImport("kernel32.dll")] public static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll")] public static extern IntPtr GetProcAddress(IntPtr hMod, string proc);
    [DllImport("kernel32.dll")] public static extern bool   CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualQueryEx(IntPtr hProc, IntPtr addr, ref MEMORY_BASIC_INFORMATION mbi, uint dwLength);
    [DllImport("psapi.dll",  SetLastError=true)] public static extern bool EnumProcessModulesEx(IntPtr hProcess, [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded, uint dwFilterFlag);
    [DllImport("psapi.dll",  SetLastError=true)] public static extern uint GetModuleFileNameEx(IntPtr hProcess, IntPtr hModule, System.Text.StringBuilder lpFilename, uint nSize);
    [DllImport("psapi.dll",  SetLastError=true)] public static extern bool GetModuleInformation(IntPtr hProcess, IntPtr hModule, out MODULEINFO lpmodinfo, uint cb);
    [DllImport("kernel32.dll")] public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64);
}

[StructLayout(LayoutKind.Sequential)]
public struct MEMORY_BASIC_INFORMATION {
    public IntPtr  BaseAddress;
    public IntPtr  AllocationBase;
    public uint    AllocationProtect;
    public IntPtr  RegionSize;
    public uint    State;
    public uint    Protect;
    public uint    Type;
}

[StructLayout(LayoutKind.Sequential)]
public struct MODULEINFO {
    public IntPtr lpBaseOfDll;
    public uint   SizeOfImage;
    public IntPtr EntryPoint;
}
'@

# ─────────────────────────────────────────────────────────────
#  Helper UI functions
# ─────────────────────────────────────────────────────────────
function Write-ColoredLine {
    param([string]$Text, [ConsoleColor]$Color = 'White')
    $old = $Host.UI.RawUI.ForegroundColor
    $Host.UI.RawUI.ForegroundColor = $Color
    Write-Host $Text
    $Host.UI.RawUI.ForegroundColor = $old
}

function Wait-ForEnter {
    param([string]$Message = "Press Enter to Continue")
    Start-Sleep -Seconds 1
    Write-ColoredLine $Message Yellow
    while ($true) {
        if ([System.Console]::KeyAvailable) {
            $key = [System.Console]::ReadKey($true)
            if ($key.Key -eq "Enter") { break }
        }
        Start-Sleep -Milliseconds 100
    }
}

function Show-LoadingBar {
    for ($i = 0; $i -le 10; $i++) {
        $pct = $i * 10
        $bar = "#" * $i + "-" * (10 - $i)
        Write-Host -NoNewline "`rProgress: [ $bar ] $pct% " -ForegroundColor White
        Start-Sleep -Milliseconds 200
    }
    Write-Host ""
    Write-Host ""
}

function Write-Section {
    param([string]$Title, [string[]]$Lines)
    Write-Host "--- $Title ---" -ForegroundColor White
    foreach ($line in $Lines) {
        if ($line -match "^SUCCESS") { Write-Host $line -ForegroundColor Green }
        elseif ($line -match "^FAILURE") { Write-Host $line -ForegroundColor Red }
        elseif ($line -match "^WARNING") { Write-Host $line -ForegroundColor Yellow }
        else { Write-Host $line -ForegroundColor White }
    }
}

# ─────────────────────────────────────────────────────────────
#  Step 1 helpers  (unchanged logic)
# ─────────────────────────────────────────────────────────────
function Get-PrologueBytes {
    param([int]$TargetPid)
    $funcAddr = [Mem]::GetProcAddress([Mem]::GetModuleHandle("ntdll.dll"), "NtQuerySystemInformation")
    if ($funcAddr -eq [IntPtr]::Zero) { return @{ Ok = $false; Reason = "funcaddr" } }
    $handle = [Mem]::OpenProcess(0x0010, $false, $TargetPid)
    if ($handle -eq [IntPtr]::Zero) { return @{ Ok = $false; Reason = "openprocess" } }
    $buf  = New-Object byte[] 8
    $read = 0
    $ok   = [Mem]::ReadProcessMemory($handle, $funcAddr, $buf, 8, [ref]$read)
    [Mem]::CloseHandle($handle) | Out-Null
    if (-not $ok -or $read -eq 0) { return @{ Ok = $false; Reason = "readmem" } }
    return @{ Ok = $true; Bytes = $buf }
}

function Is-Hooked {
    param([byte[]]$Bytes)
    if ($Bytes[0] -eq 0xE9)                                                   { return $true }
    if ($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0x25)                          { return $true }
    if ($Bytes[0] -eq 0xCC)                                                   { return $true }
    if ($Bytes[0] -eq 0xEB)                                                   { return $true }
    if ($Bytes[0] -eq 0x4C -and $Bytes[1] -eq 0x8B -and $Bytes[2] -eq 0xD1) { return $false }
    return $true
}

function Find-ProcessExplorer {
    $names = @("procexp64","procexp","procexp64a","procexp_x64","ProcessExplorer")
    foreach ($n in $names) {
        $p = Get-Process -Name $n -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($p) { return $p }
    }
    return (Get-Process | Where-Object {
        try { $_.MainWindowTitle -like "*Process Explorer*" } catch { $false }
    } | Select-Object -First 1)
}

# ─────────────────────────────────────────────────────────────
#  ADVANCED TAMPER CHECK FUNCTIONS  (Step 3)
# ─────────────────────────────────────────────────────────────

# The 8 critical Nt functions we verify
$script:CriticalNtFunctions = @(
    "NtQuerySystemInformation",
    "NtQueryVirtualMemory",
    "NtReadVirtualMemory",
    "NtWriteVirtualMemory",
    "NtOpenProcess",
    "NtProtectVirtualMemory",
    "NtAllocateVirtualMemory",
    "NtCreateThreadEx"
)

#------------------------------------------------------------
# 1. NTDLL Tamper / Hook Check  — 32-byte deep scan vs disk
#------------------------------------------------------------
function Invoke-NtdllHookCheck {
    $output = @()
    $output += "INFO: Scanning $($script:CriticalNtFunctions.Count) critical Nt functions (32-byte deep scan vs disk)..."

    # Locate ntdll on disk
    $ntdllDiskPath = "$env:SystemRoot\System32\ntdll.dll"
    if (-not (Test-Path $ntdllDiskPath)) {
        $output += "FAILURE: ntdll.dll not found on disk at expected path."
        return $output
    }

    # Read the in-memory ntdll module base for the current process
    $ntdllModule = [Mem]::GetModuleHandle("ntdll.dll")
    if ($ntdllModule -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not get ntdll.dll module handle."
        return $output
    }

    # Load disk bytes for comparison
    try {
        $diskBytes = [System.IO.File]::ReadAllBytes($ntdllDiskPath)
    } catch {
        $output += "FAILURE: Could not read ntdll.dll from disk: $($_.Exception.Message)"
        return $output
    }

    # Parse the PE headers to find the .text section offset
    # MZ header check
    if ($diskBytes[0] -ne 0x4D -or $diskBytes[1] -ne 0x5A) {
        $output += "FAILURE: ntdll.dll on disk has invalid MZ header."
        return $output
    }

    $peOffset    = [BitConverter]::ToInt32($diskBytes, 0x3C)
    $textRVA     = 0
    $textRawOff  = 0

    try {
        # Number of sections
        $numSections = [BitConverter]::ToInt16($diskBytes, $peOffset + 6)
        $optHdrSize  = [BitConverter]::ToInt16($diskBytes, $peOffset + 20)
        $sectionBase = $peOffset + 24 + $optHdrSize

        for ($s = 0; $s -lt $numSections; $s++) {
            $off  = $sectionBase + ($s * 40)
            $name = [System.Text.Encoding]::ASCII.GetString($diskBytes, $off, 8).TrimEnd([char]0)
            if ($name -eq ".text") {
                $textRVA    = [BitConverter]::ToInt32($diskBytes, $off + 12)
                $textRawOff = [BitConverter]::ToInt32($diskBytes, $off + 20)
                break
            }
        }
    } catch {
        $output += "WARNING: PE section parse error: $($_.Exception.Message)"
    }

    $selfPid = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle = [Mem]::OpenProcess(0x0010, $false, $selfPid)

    $cleanCount  = 0
    $hookedCount = 0

    foreach ($funcName in $script:CriticalNtFunctions) {
        $funcAddr = [Mem]::GetProcAddress($ntdllModule, $funcName)
        if ($funcAddr -eq [IntPtr]::Zero) {
            $output += "WARNING: Could not locate $funcName in ntdll."
            continue
        }

        # Read 32 bytes from memory
        $memBuf  = New-Object byte[] 32
        $read    = 0
        $readOk  = $false

        if ($selfHandle -ne [IntPtr]::Zero) {
            $readOk = [Mem]::ReadProcessMemory($selfHandle, $funcAddr, $memBuf, 32, [ref]$read)
        }

        if (-not $readOk -or $read -lt 32) {
            $output += "WARNING: Could not read memory for $funcName."
            continue
        }

        # Compute the RVA of this function relative to ntdll base
        $funcRVA    = [Int64]$funcAddr.ToInt64() - [Int64]$ntdllModule.ToInt64()
        $diskOffset = $textRawOff + ($funcRVA - $textRVA)

        $mismatch = $false
        $hookByte = ""

        # Check for hook stubs in first few bytes
        if ($memBuf[0] -eq 0xE9)                                                    { $mismatch = $true; $hookByte = "JMP rel32" }
        elseif ($memBuf[0] -eq 0xFF -and $memBuf[1] -eq 0x25)                      { $mismatch = $true; $hookByte = "JMP [mem]" }
        elseif ($memBuf[0] -eq 0xCC)                                                { $mismatch = $true; $hookByte = "INT3 breakpoint" }
        elseif ($memBuf[0] -eq 0xEB)                                                { $mismatch = $true; $hookByte = "SHORT JMP" }
        elseif ($diskOffset -ge 0 -and ($diskOffset + 32) -le $diskBytes.Length) {
            # Compare all 32 bytes against the on-disk copy
            for ($b = 0; $b -lt 32; $b++) {
                if ($memBuf[$b] -ne $diskBytes[$diskOffset + $b]) {
                    $mismatch = $true
                    $hookByte = "byte[$b] mem=0x$('{0:X2}' -f $memBuf[$b]) disk=0x$('{0:X2}' -f $diskBytes[$diskOffset + $b])"
                    break
                }
            }
        }

        if ($mismatch) {
            $output += "FAILURE: $funcName is HOOKED/PATCHED — $hookByte"
            $hookedCount++
        } else {
            $output += "SUCCESS: $funcName is clean (32-byte scan matches disk)."
            $cleanCount++
        }
    }

    if ($selfHandle -ne [IntPtr]::Zero) { [Mem]::CloseHandle($selfHandle) | Out-Null }

    $output += "INFO: Hook scan complete — $cleanCount clean, $hookedCount hooked."
    return $output
}

#------------------------------------------------------------
# 2. Direct Syscalls — SSN Resolver
#    Reads SSN directly from ntdll on disk (immune to hooks)
#------------------------------------------------------------
function Invoke-SSNResolver {
    $output = @()
    $output += "INFO: Resolving syscall numbers (SSNs) directly from disk..."

    $ntdllDiskPath = "$env:SystemRoot\System32\ntdll.dll"
    if (-not (Test-Path $ntdllDiskPath)) {
        $output += "FAILURE: ntdll.dll not found on disk."
        return $output
    }

    try {
        $diskBytes = [System.IO.File]::ReadAllBytes($ntdllDiskPath)
    } catch {
        $output += "FAILURE: Could not read ntdll.dll: $($_.Exception.Message)"
        return $output
    }

    # Parse Export Directory from PE on disk
    $peOffset      = [BitConverter]::ToInt32($diskBytes, 0x3C)
    $optHdrOffset  = $peOffset + 24

    # DataDirectory[0] = Export Table (RVA, size)
    $exportDirRVA  = [BitConverter]::ToInt32($diskBytes, $optHdrOffset + 16 + 0)

    $numSections   = [BitConverter]::ToInt16($diskBytes, $peOffset + 6)
    $optHdrSize    = [BitConverter]::ToInt16($diskBytes, $peOffset + 20)
    $sectionBase   = $peOffset + 24 + $optHdrSize

    # Helper: RVA → file offset using section headers
    function RvaToOffset($rva) {
        for ($s = 0; $s -lt $numSections; $s++) {
            $off      = $sectionBase + ($s * 40)
            $secRVA   = [BitConverter]::ToInt32($diskBytes, $off + 12)
            $secSize  = [BitConverter]::ToInt32($diskBytes, $off + 16)
            $secRaw   = [BitConverter]::ToInt32($diskBytes, $off + 20)
            if ($rva -ge $secRVA -and $rva -lt ($secRVA + $secSize)) {
                return $secRaw + ($rva - $secRVA)
            }
        }
        return -1
    }

    $exportOff        = RvaToOffset $exportDirRVA
    $numFunctions     = [BitConverter]::ToInt32($diskBytes, $exportOff + 20)
    $numNames         = [BitConverter]::ToInt32($diskBytes, $exportOff + 24)
    $addressTableRVA  = [BitConverter]::ToInt32($diskBytes, $exportOff + 28)
    $nameTableRVA     = [BitConverter]::ToInt32($diskBytes, $exportOff + 32)
    $ordinalTableRVA  = [BitConverter]::ToInt32($diskBytes, $exportOff + 36)

    $addressOff  = RvaToOffset $addressTableRVA
    $nameOff     = RvaToOffset $nameTableRVA
    $ordinalOff  = RvaToOffset $ordinalTableRVA

    $ssnMap = @{}

    for ($i = 0; $i -lt $numNames; $i++) {
        $nameRVA  = [BitConverter]::ToInt32($diskBytes, $nameOff + ($i * 4))
        $nameFileOff = RvaToOffset $nameRVA
        if ($nameFileOff -lt 0) { continue }

        # Read null-terminated name
        $nameChars = @()
        $p = $nameFileOff
        while ($p -lt $diskBytes.Length -and $diskBytes[$p] -ne 0) {
            $nameChars += [char]$diskBytes[$p]
            $p++
        }
        $exportName = -join $nameChars

        if (-not ($exportName -like "Nt*")) { continue }

        $ordinal   = [BitConverter]::ToInt16($diskBytes, $ordinalOff + ($i * 2))
        $funcRVA   = [BitConverter]::ToInt32($diskBytes, $addressOff + ($ordinal * 4))
        $funcOff   = RvaToOffset $funcRVA
        if ($funcOff -lt 0 -or ($funcOff + 5) -ge $diskBytes.Length) { continue }

        # Syscall stub pattern: 4C 8B D1 B8 <SSN lo> <SSN hi> ...
        if ($diskBytes[$funcOff]     -eq 0x4C -and
            $diskBytes[$funcOff + 1] -eq 0x8B -and
            $diskBytes[$funcOff + 2] -eq 0xD1 -and
            $diskBytes[$funcOff + 3] -eq 0xB8) {
            $ssn = [BitConverter]::ToUInt16($diskBytes, $funcOff + 4)
            $ssnMap[$exportName] = $ssn
        }
    }

    if ($ssnMap.Count -eq 0) {
        $output += "FAILURE: No syscall stubs resolved from disk."
        return $output
    }

    # Report SSNs for critical functions
    foreach ($fn in $script:CriticalNtFunctions) {
        if ($ssnMap.ContainsKey($fn)) {
            $output += "SUCCESS: $fn SSN = 0x$('{0:X2}' -f $ssnMap[$fn]) (disk-resolved, hook-immune)."
        } else {
            $output += "WARNING: $fn not found in export table."
        }
    }

    # Cross-check: compare disk SSN vs what's in memory (detect SSN stomping)
    $ntdllModule = [Mem]::GetModuleHandle("ntdll.dll")
    $selfPid     = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle  = [Mem]::OpenProcess(0x0010, $false, $selfPid)
    $stomped     = 0

    if ($ntdllModule -ne [IntPtr]::Zero -and $selfHandle -ne [IntPtr]::Zero) {
        foreach ($fn in $script:CriticalNtFunctions) {
            if (-not $ssnMap.ContainsKey($fn)) { continue }
            $funcAddr = [Mem]::GetProcAddress($ntdllModule, $fn)
            if ($funcAddr -eq [IntPtr]::Zero) { continue }

            $buf  = New-Object byte[] 8
            $read = 0
            $ok   = [Mem]::ReadProcessMemory($selfHandle, $funcAddr, $buf, 8, [ref]$read)
            if (-not $ok -or $read -lt 6) { continue }

            # Check if the B8 (MOV EAX, ssn) byte is still in place and SSN matches
            if ($buf[3] -eq 0xB8) {
                $memSSN = [BitConverter]::ToUInt16($buf, 4)
                if ($memSSN -ne $ssnMap[$fn]) {
                    $output += "FAILURE: $fn SSN STOMPED — disk=0x$('{0:X2}' -f $ssnMap[$fn]) memory=0x$('{0:X2}' -f $memSSN)"
                    $stomped++
                }
            }
        }
        [Mem]::CloseHandle($selfHandle) | Out-Null
    }

    if ($stomped -eq 0) {
        $output += "SUCCESS: No SSN stomping detected — all syscall numbers match disk."
    }

    return $output
}

#------------------------------------------------------------
# 3. Heuristic Memory Scan
#    Scans all running processes for suspicious executable
#    private memory regions (MEM_PRIVATE + PAGE_EXECUTE_*)
#------------------------------------------------------------
function Invoke-HeuristicMemoryScan {
    $output = @()
    $output += "INFO: Scanning processes for suspicious executable private memory..."

    $PAGE_EXECUTE           = 0x10
    $PAGE_EXECUTE_READ      = 0x20
    $PAGE_EXECUTE_READWRITE = 0x40
    $PAGE_EXECUTE_WRITECOPY = 0x80
    $MEM_PRIVATE            = 0x20000
    $MEM_COMMIT             = 0x1000

    $execProtections = @($PAGE_EXECUTE, $PAGE_EXECUTE_READ, $PAGE_EXECUTE_READWRITE, $PAGE_EXECUTE_WRITECOPY)

    $suspicious = @()
    $scanned    = 0

    $processes = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -gt 4 }

    foreach ($proc in $processes) {
        $handle = [Mem]::OpenProcess(0x0410, $false, $proc.Id)   # PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
        if ($handle -eq [IntPtr]::Zero) { continue }

        $scanned++
        $addr    = [IntPtr]::Zero
        $mbi     = New-Object MEMORY_BASIC_INFORMATION
        $mbiSize = [System.Runtime.InteropServices.Marshal]::SizeOf($mbi)

        while ($true) {
            $ret = [Mem]::VirtualQueryEx($handle, $addr, [ref]$mbi, [uint32]$mbiSize)
            if ($ret -eq [IntPtr]::Zero) { break }

            if ($mbi.State -eq $MEM_COMMIT -and
                $mbi.Type  -eq $MEM_PRIVATE -and
                $execProtections -contains $mbi.Protect) {

                $regionSize = $mbi.RegionSize.ToInt64()

                # Heuristic: ignore very small stubs (<= 4 KB) which may be legitimate trampolines,
                # flag anything >= 4 KB of private executable memory as suspicious
                if ($regionSize -ge 4096) {
                    $suspicious += "FAILURE: PID=$($proc.Id) ($($proc.ProcessName)) — Private executable region @ 0x$('{0:X}' -f $mbi.BaseAddress.ToInt64()) size=$('{0:X}' -f $regionSize)h protect=0x$('{0:X2}' -f $mbi.Protect)"
                }
            }

            # Advance to next region
            try {
                $next = $mbi.BaseAddress.ToInt64() + $mbi.RegionSize.ToInt64()
                $addr = [IntPtr]::new($next)
                if ($next -le 0 -or $next -ge [Int64]::MaxValue) { break }
            } catch { break }
        }

        [Mem]::CloseHandle($handle) | Out-Null
    }

    $output += "INFO: Scanned $scanned accessible processes."

    if ($suspicious.Count -eq 0) {
        $output += "SUCCESS: No suspicious executable private memory detected."
    } else {
        foreach ($s in $suspicious) { $output += $s }
        $output += "WARNING: $($suspicious.Count) suspicious region(s) found — manual review recommended."
    }

    return $output
}

#------------------------------------------------------------
# 4. NTDLL .text Section Integrity
#    Reads the entire in-memory .text section and compares
#    it byte-for-byte against the on-disk copy
#------------------------------------------------------------
function Invoke-NtdllTextIntegrity {
    $output = @()

    $ntdllDiskPath = "$env:SystemRoot\System32\ntdll.dll"
    if (-not (Test-Path $ntdllDiskPath)) {
        $output += "FAILURE: ntdll.dll not found on disk."
        return $output
    }

    try {
        $diskBytes = [System.IO.File]::ReadAllBytes($ntdllDiskPath)
    } catch {
        $output += "FAILURE: Could not read ntdll.dll from disk: $($_.Exception.Message)"
        return $output
    }

    $ntdllModule = [Mem]::GetModuleHandle("ntdll.dll")
    if ($ntdllModule -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not get ntdll module handle."
        return $output
    }

    # Parse .text section from disk PE
    $peOffset    = [BitConverter]::ToInt32($diskBytes, 0x3C)
    $numSections = [BitConverter]::ToInt16($diskBytes, $peOffset + 6)
    $optHdrSize  = [BitConverter]::ToInt16($diskBytes, $peOffset + 20)
    $sectionBase = $peOffset + 24 + $optHdrSize

    $textRVA     = 0
    $textVirtSz  = 0
    $textRawOff  = 0
    $textRawSz   = 0

    for ($s = 0; $s -lt $numSections; $s++) {
        $off  = $sectionBase + ($s * 40)
        $name = [System.Text.Encoding]::ASCII.GetString($diskBytes, $off, 8).TrimEnd([char]0)
        if ($name -eq ".text") {
            $textVirtSz = [BitConverter]::ToInt32($diskBytes, $off + 8)
            $textRVA    = [BitConverter]::ToInt32($diskBytes, $off + 12)
            $textRawSz  = [BitConverter]::ToInt32($diskBytes, $off + 16)
            $textRawOff = [BitConverter]::ToInt32($diskBytes, $off + 20)
            break
        }
    }

    if ($textRVA -eq 0) {
        $output += "FAILURE: Could not locate .text section in ntdll.dll."
        return $output
    }

    $compareSize = [Math]::Min($textRawSz, $textVirtSz)
    $output += "INFO: Verifying ntdll .text section ($compareSize bytes) against disk..."

    # Read the in-memory .text section
    $selfPid    = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle = [Mem]::OpenProcess(0x0010, $false, $selfPid)

    if ($selfHandle -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not open own process for memory read."
        return $output
    }

    $memTextAddr = [IntPtr]::new($ntdllModule.ToInt64() + $textRVA)
    $chunkSize   = 65536   # 64 KB chunks to avoid huge single allocations
    $offset      = 0
    $mismatches  = 0
    $firstMismatch = -1

    while ($offset -lt $compareSize) {
        $remaining = $compareSize - $offset
        $toRead    = [Math]::Min($chunkSize, $remaining)

        $memChunk  = New-Object byte[] $toRead
        $read      = 0
        $chunkAddr = [IntPtr]::new($memTextAddr.ToInt64() + $offset)
        $readOk    = [Mem]::ReadProcessMemory($selfHandle, $chunkAddr, $memChunk, $toRead, [ref]$read)

        if (-not $readOk -or $read -eq 0) {
            $output += "WARNING: Could not read memory chunk at offset $offset."
            $offset += $toRead
            continue
        }

        for ($b = 0; $b -lt $read; $b++) {
            $diskIdx = $textRawOff + $offset + $b
            if ($diskIdx -ge $diskBytes.Length) { break }
            if ($memChunk[$b] -ne $diskBytes[$diskIdx]) {
                $mismatches++
                if ($firstMismatch -lt 0) { $firstMismatch = $offset + $b }
            }
        }

        $offset += $toRead
    }

    [Mem]::CloseHandle($selfHandle) | Out-Null

    if ($mismatches -eq 0) {
        $output += "SUCCESS: ntdll .text section clean — $compareSize bytes verified against disk. No patches detected."
    } else {
        $output += "FAILURE: ntdll .text section MODIFIED — $mismatches byte(s) differ from disk (first mismatch at offset 0x$('{0:X}' -f $firstMismatch))."
    }

    return $output
}

# ═════════════════════════════════════════════════════════════
#  BANNER
# ═════════════════════════════════════════════════════════════
Clear-Host
Write-ColoredLine ""
Write-ColoredLine "=== SOL Recording Policy ===" Yellow
Write-ColoredLine "Complete both steps with 100% success to pass." White
Write-ColoredLine "If a prompt shows up, press OK to run the application." White
Write-ColoredLine "Follow the instructions listed on each step." White
Write-ColoredLine "This PowerShell policy currently has 3 steps." White
Write-Host ""

$cpu = Get-WmiObject Win32_Processor | Select-Object -First 1
if ($cpu.NumberOfCores -ge 4 -and $cpu.MaxClockSpeed -ge 2500) {
    Write-Host "Detected CPU: $($cpu.Name)" -ForegroundColor Green
    Write-Host "Your CPU looks good." -ForegroundColor Green
} else {
    Write-Host "Detected CPU: $($cpu.Name)" -ForegroundColor Red
    Write-Host "Your CPU may be a bit weak. This process may take longer for you." -ForegroundColor Yellow
}
Write-Host ""

$gpu       = Get-WmiObject Win32_VideoController | Select-Object -First 1
$gpuName   = $gpu.Name
$goodGPUs  = @("RTX 30","RTX 40","RX 6000","RX 7000")
$gpuIsGood = $false
foreach ($kw in $goodGPUs) { if ($gpuName -like "*$kw*") { $gpuIsGood = $true; break } }

if ($gpuIsGood) {
    Write-Host "Detected GPU: $gpuName" -ForegroundColor Green
    Write-Host "Your GPU looks good." -ForegroundColor Green
} else {
    Write-Host "Detected GPU: $gpuName" -ForegroundColor Red
    Write-Host "Your GPU may be a bit weak. Some processes may be slower." -ForegroundColor Yellow
}

Write-ColoredLine "=== Credits ===" Yellow
Write-ColoredLine "Made by SOL" White
Write-Host ""
Wait-ForEnter -Message "Press Enter to Continue"
Clear-Host

# ═════════════════════════════════════════════════════════════
#  STEP 1 — SYSTEM CHECK
# ═════════════════════════════════════════════════════════════
Write-ColoredLine "Step 1 of 3: SYSTEM Check" White
Write-ColoredLine "INSTRUCTION: Reach 100% success" Yellow
Write-Host ""
Show-LoadingBar

$exclusionsOutput      = @()
$defenderOutput        = @()
$modulesOutput         = @()
$windowsOutput         = @()
$memoryIntegrityOutput = @()
$threatsOutput         = @()
$powershellSigOutput   = @()
$shortcutHotkeyOutput  = @()

$defaultModules = @(
    "Microsoft.PowerShell.Archive","Microsoft.PowerShell.Diagnostics","Microsoft.PowerShell.Host",
    "Microsoft.PowerShell.LocalAccounts","Microsoft.PowerShell.Management","Microsoft.PowerShell.Security",
    "Microsoft.PowerShell.Utility","PackageManagement","PowerShellGet","PSReadLine","Pester","ThreadJob"
)

$protectedModule   = "Microsoft.PowerShell.Operation.Validation"
$modulesPath       = "C:\Program Files\WindowsPowerShell\Modules"
$protectedFilePath = "$modulesPath\$protectedModule\1.0.1\Diagnostics\Comprehensive\Comprehensive.Tests.ps1"
$expectedHash      = "99B7CBE4325BA089DD9440A202B9E35D9E6F134A46312F3F1E93E71F23C8DAE3"
$foundIssues       = $false

Get-ChildItem $modulesPath -ErrorAction SilentlyContinue |
Where-Object { $_.PSIsContainer } |
ForEach-Object {
    $moduleName  = $_.Name
    $modulePath  = $_.FullName
    $isDefault   = $defaultModules -contains $moduleName
    $isProtected = $moduleName -eq $protectedModule

    $files = Get-ChildItem $modulePath -Recurse -Force -ErrorAction SilentlyContinue |
             Where-Object { -not $_.PSIsContainer }

    $unauthorizedFiles = @()
    foreach ($file in $files) {
        $sig = Get-AuthenticodeSignature $file.FullName
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch "Microsoft") {
            $unauthorizedFiles += $file
        }
    }

    if (-not $isDefault -and -not $isProtected) {
        $modulesOutput += "FAILURE: Non-default module detected: $moduleName ($modulePath)"
        $foundIssues = $true
    } elseif ($isProtected) {
        if ($unauthorizedFiles.Count -eq 0) {
            $modulesOutput += "SUCCESS: Protected module '$moduleName' verified."
        } else {
            foreach ($file in $unauthorizedFiles) {
                $modulesOutput += "FAILURE: Unsigned/non-Microsoft file in protected module: '$($file.FullName)'"
                $foundIssues = $true
                if ($file.FullName -ieq $protectedFilePath) {
                    try {
                        $bytes  = [System.IO.File]::ReadAllBytes($file.FullName)
                        $sha256 = [System.Security.Cryptography.SHA256]::Create()
                        $actual = $sha256.ComputeHash($bytes)
                        $hash   = ([BitConverter]::ToString($actual)).Replace("-","")
                        if ($hash -ne $expectedHash) {
                            $modulesOutput += "FAILURE: Protected file altered (hash mismatch): '$($file.FullName)'"
                            $foundIssues = $true
                        } else {
                            $modulesOutput += "SUCCESS: Protected file hash matches expected."
                        }
                    } catch {
                        $modulesOutput += "WARNING: Could not hash protected file: '$($file.FullName)'"
                    }
                }
            }
            $modulesOutput += "SUCCESS: Protected module intact."
        }
    } else {
        foreach ($file in $unauthorizedFiles) {
            $modulesOutput += "FAILURE: Unsigned/non-Microsoft file: '$($file.FullName)'"
            $foundIssues = $true
        }
        if ($unauthorizedFiles.Count -eq 0) {
            $modulesOutput += "SUCCESS: Module '$moduleName' passed signature check."
        }
    }
}

Get-ChildItem $modulesPath -Force -ErrorAction SilentlyContinue |
Where-Object { -not $_.PSIsContainer } |
ForEach-Object {
    $sig = Get-AuthenticodeSignature $_.FullName
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch "Microsoft") {
        $modulesOutput += "FAILURE: Unsigned/non-Microsoft root file: '$($_.FullName)'"
        $foundIssues = $true
    } else {
        $modulesOutput += "SUCCESS: Root file '$($_.Name)' is signed."
    }
}

if (-not $foundIssues) { $modulesOutput += "SUCCESS: No unauthorized modules/files found." }

try {
    if ($env:OS -eq "Windows_NT" -and (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop)) {
        $windowsOutput += "SUCCESS: Running on Windows."
    } else { $windowsOutput += "FAILURE: Not running on Windows." }
} catch { $windowsOutput += "FAILURE: OS check failed." }

try {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    $enabled = Get-ItemPropertyValue -Path $regPath -Name "Enabled" -ErrorAction Stop
    $memoryIntegrityOutput += "SUCCESS: Memory Integrity supported."
    if ($enabled -eq 1) { $memoryIntegrityOutput += "SUCCESS: Memory Integrity is ON." }
    else { $memoryIntegrityOutput += "FAILURE: Memory Integrity is OFF." }
} catch { $memoryIntegrityOutput += "FAILURE: Memory Integrity not supported or inaccessible." }

try {
    $defender = Get-MpComputerStatus
    $service  = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if ($defender.AntivirusEnabled -and $service.Status -eq 'Running') {
        if (-not $defender.RealTimeProtectionEnabled) {
            try {
                Set-MpPreference -DisableRealtimeMonitoring $false
                Start-MpWDOScan
                $defenderOutput += "FAILURE: Realtime protection was OFF. Enabling..."
            } catch { $defenderOutput += "WARNING: Could not re-enable Defender." }
        } else { $defenderOutput += "SUCCESS: Realtime protection is ON." }
    } else { $defenderOutput += "FAILURE: Microsoft Defender Antivirus is not running." }
} catch { $defenderOutput += "WARNING: Could not query Defender status." }

try {
    $exclusions = Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
    if ($exclusions) { $exclusionsOutput += "FAILURE: Exclusion paths found:`n$($exclusions -join "`n")" }
    else { $exclusionsOutput += "SUCCESS: No Defender exclusions set." }
} catch { $exclusionsOutput += "WARNING: Could not check exclusions." }

try {
    $threats = Get-MpThreat | Where-Object { $_.Status -eq "Active" }
    if ($threats) { foreach ($t in $threats) { $threatsOutput += "FAILURE: $($t.ThreatName) | $($t.Resources)" } }
    else { $threatsOutput += "SUCCESS: No active threats." }
} catch { $threatsOutput += "WARNING: Threat scan failed." }

try {
    $psPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $sig    = Get-AuthenticodeSignature -FilePath $psPath
    if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -like '*Microsoft Windows*') {
        $powershellSigOutput += "SUCCESS: PowerShell is signed and valid."
    } else { $powershellSigOutput += "FAILURE: PowerShell binary signature invalid." }
} catch { $powershellSigOutput += "WARNING: Could not verify PowerShell binary." }

try {
    $shortcutPaths = @(
        "$env:USERPROFILE\Desktop",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs"
    )
    $wsh = New-Object -ComObject WScript.Shell
    $foundHotkeys = $false

    Get-ChildItem -Path $shortcutPaths -Filter *.lnk -Recurse -ErrorAction SilentlyContinue |
    ForEach-Object {
        $s = $wsh.CreateShortcut($_.FullName)
        if ($s.Hotkey) {
            $foundHotkeys = $true
            $target = $s.TargetPath
            $sigStatus = "N/A"; $isVerified = $false; $signer = $null
            if ($target -and (Test-Path $target) -and ([System.IO.Path]::GetExtension($target) -ieq ".exe")) {
                try {
                    $sig = Get-AuthenticodeSignature -FilePath $target
                    $sigStatus  = $sig.Status
                    $isVerified = ($sig.Status -eq 'Valid')
                    if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
                } catch { $sigStatus = "Error" }
            } elseif (-not $target) { $sigStatus = "NoTarget" }
            elseif (-not (Test-Path $target)) { $sigStatus = "MissingTarget" }
            else { $sigStatus = "NonExeTarget" }

            if ($isVerified) {
                $shortcutHotkeyOutput += "SUCCESS: Hotkey shortcut '$($_.Name)' | Hotkey=$($s.Hotkey) | Verified=True | Status=$sigStatus | Target=$target"
            } else {
                $shortcutHotkeyOutput += "FAILURE: Hotkey shortcut '$($_.Name)' | Hotkey=$($s.Hotkey) | Verified=False | Status=$sigStatus | Target=$target"
            }
        }
    }
    if (-not $foundHotkeys) { $shortcutHotkeyOutput += "SUCCESS: No shortcut hotkeys found in monitored paths." }
} catch { $shortcutHotkeyOutput += "WARNING: Could not audit shortcut hotkeys: $($_.Exception.Message)" }

Write-Section "Files + Modules"  $modulesOutput
Write-Section "OS Check"         $windowsOutput
Write-Section "Memory Integrity" $memoryIntegrityOutput
Write-Section "Windows Defender" $defenderOutput
Write-Section "Exclusions"       $exclusionsOutput
Write-Section "Threats"          $threatsOutput
Write-Section "Binary Sig"       $powershellSigOutput
Write-Section "Shortcut Hotkeys" $shortcutHotkeyOutput

$allResults = $modulesOutput + $windowsOutput + $memoryIntegrityOutput + $defenderOutput +
              $exclusionsOutput + $threatsOutput + $powershellSigOutput + $shortcutHotkeyOutput
$total   = ($allResults | Where-Object { $_ -match '^(SUCCESS|FAILURE|WARNING)' }).Count
$success = ($allResults | Where-Object { $_ -match '^SUCCESS' }).Count
$rate    = if ($total -gt 0) { [math]::Round(($success / $total) * 100, 0) } else { 0 }
$rateColor = if ($rate -eq 100) { "Green" } else { "Red" }

Write-Host ""
Write-Host ("Success Rate: $rate% ($success / $total)") -ForegroundColor $rateColor

Wait-ForEnter -Message "Press Enter to Continue"
Clear-Host

# ═════════════════════════════════════════════════════════════
#  STEP 2 — PROCESS EXPLORER
# ═════════════════════════════════════════════════════════════
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin) {
    $scriptPath = try { (Resolve-Path -Path $MyInvocation.MyCommand.Definition).Path }
                  catch { Write-Host "[ERROR] Could not resolve script path." -ForegroundColor Red; pause; exit 1 }
    Write-Host "[INFO] Relaunching with admin rights..." -ForegroundColor Yellow
    Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`"" -Verb RunAs
    exit
}

Clear-Host
Write-ColoredLine "Step 2 of 3: Process Explorer" White
Write-Host ""
Write-Host "==========================================================================" -ForegroundColor Red
Write-Host "  INSTRUCTION: Wait for Process Explorer to open. Scroll down and back up." -ForegroundColor Red
Write-Host "         Then return to the Powershell to continue the final step." -ForegroundColor Red
Write-Host "                   *** DO NOT CLOSE PROCESS EXPLORER ***  " -ForegroundColor Yellow
Write-Host "==========================================================================" -ForegroundColor Red
Write-Host ""
Show-LoadingBar

$processNames = @("procexp32","procexp64","procexp64a")
$runningPE    = Get-Process -ErrorAction SilentlyContinue | Where-Object { $processNames -contains $_.ProcessName.ToLower() }

if ($runningPE) {
    Write-ColoredLine "[SUCCESS] Found and terminated running Process Explorer process(es)." Green
    $runningPE | ForEach-Object {
        try {
            $_ | Stop-Process -Force -ErrorAction Stop
            Write-ColoredLine "[SUCCESS]  - Terminated process ID $($_.Id)." Green
        } catch {
            Write-ColoredLine "[FAILED]  - Failed to terminate process ID $($_.Id): $($_.Exception.Message)" Red
        }
    }
    Start-Sleep -Seconds 2
    Write-ColoredLine "[SUCCESS] All Process Explorer processes terminated." Green
} else {
    Write-ColoredLine "[SUCCESS] No running Process Explorer processes were found." Green
}

$baseFolder    = "C:\ToolsETA"
$extractFolder = Join-Path $baseFolder "ProcessExplorer"
$zipUrl        = "https://download.sysinternals.com/files/ProcessExplorer.zip"
$zipPath       = Join-Path $baseFolder "ProcessExplorer.zip"

if (Test-Path $baseFolder) {
    Write-ColoredLine "[SUCCESS] Cleaned up existing C:\ToolsETA folder." Green
    Get-ChildItem -Path $baseFolder -Force -Recurse | ForEach-Object {
        try {
            if ($_.Attributes -band [System.IO.FileAttributes]::ReadOnly) { $_.Attributes = $_.Attributes -bxor [System.IO.FileAttributes]::ReadOnly }
            if ($_.Attributes -band [System.IO.FileAttributes]::Hidden)   { $_.Attributes = $_.Attributes -bxor [System.IO.FileAttributes]::Hidden }
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
        } catch { Write-ColoredLine "[INFO] Didn't remove item $($_.FullName): $($_.Exception.Message)" White }
    }
} else {
    try { New-Item -ItemType Directory -Path $baseFolder -ErrorAction Stop | Out-Null; Write-ColoredLine '[SUCCESS] Created folder C:\ToolsETA.' Green }
    catch { Write-ColoredLine '[INFO] Folder may already exist' Green }
}

try {
    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine '[SUCCESS] Downloaded Process Explorer.' Green
} catch { Write-ColoredLine "[FAILED] Failed to download Process Explorer: $($_.Exception.Message)" Red }

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractFolder)
    Write-ColoredLine '[SUCCESS] Extracted Process Explorer zip.' Green
} catch { Write-ColoredLine '[SUCCESS] Files already exist' Green }
Remove-Item $zipPath -Force -ErrorAction SilentlyContinue

$regFileUrl  = "https://raw.githubusercontent.com/bigmanting13/SOL/refs/heads/main/conf"
$regFilePath = Join-Path $baseFolder "procexp_config.reg"

try {
    Invoke-WebRequest -Uri $regFileUrl -OutFile $regFilePath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine "[SUCCESS] Downloaded Process Explorer registry configuration." Green
} catch { Write-ColoredLine "[FAILED] Failed to download registry config: $($_.Exception.Message)" Red }

try {
    $cmdPath = "$env:SystemRoot\System32\cmd.exe"
    if (-Not (Test-Path $cmdPath)) { throw "cmd.exe not found at expected location: $cmdPath" }
    & $cmdPath /c "reg import `"$regFilePath`""
    if ($LASTEXITCODE -eq 0) { Write-ColoredLine "[SUCCESS] Imported registry configuration successfully." Green }
    else { Write-ColoredLine "[FAILED] reg import returned non-zero exit code: $LASTEXITCODE" Red }
} catch { Write-ColoredLine "[FAILED] Registry importing failed: $($_.Exception.Message)" Red }

$actualExe = Get-ChildItem -Path $extractFolder -Filter "procexp64.exe" -Recurse | Select-Object -First 1

if ($actualExe) {
    Write-ColoredLine "[SUCCESS] Launched Process Explorer." Green
    $process = Start-Process -FilePath $actualExe.FullName -PassThru
    Start-Sleep -Seconds 1

    $wshell = New-Object -ComObject wscript.shell
    Start-Sleep -Milliseconds 500
    $null = $wshell.AppActivate($process.Id)
    Start-Sleep -Milliseconds 500
    $wshell.SendKeys('% ')
    Start-Sleep -Milliseconds 200
    $wshell.SendKeys('x')
    Start-Sleep -Milliseconds 500

    Write-ColoredLine "[SUCCESS] Process Explorer window maximized." Green
    Write-ColoredLine "[SUCCESS] Process Explorer launched successfully." Green
    Write-Host ""
    Write-ColoredLine "[SUCCESS] Success Rate: 100% (1 / 1)." Green
} else {
    Write-ColoredLine "[FAILED] procexp64.exe was not found." Red
    Write-ColoredLine "[FAILED] Success Rate: 0% (0 / 1)." Red
}

Wait-ForEnter -Message "Press Enter to Continue"
Clear-Host

# ═════════════════════════════════════════════════════════════
#  STEP 3 — ADVANCED TAMPER CHECK
# ═════════════════════════════════════════════════════════════
Clear-Host
Write-ColoredLine "Step 3 of 3: Tamper Check" White
Write-ColoredLine "INSTRUCTION: Press Enter to run the check." Yellow
Write-Host ""
Wait-ForEnter -Message "Press Enter to begin check"
Write-Host ""
Show-LoadingBar

$step3Pass = $true

# ── Sub-check: Process Explorer must still be open ──────────
$pe = Find-ProcessExplorer
if (-not $pe) {
    Write-Host "--- Process Explorer ---" -ForegroundColor White
    Write-Host "FAILURE: Process Explorer is not open. Open it and re-run this step." -ForegroundColor Red
    $step3Pass = $false
} else {
    Write-Host "--- Process Explorer ---" -ForegroundColor White
    Write-Host "SUCCESS: Process Explorer is running (PID $($pe.Id))." -ForegroundColor Green
}

Write-Host ""

# ── Sub-check 1: NTDLL Hook Check (32-byte, all 8 functions) ─
$hookResults = Invoke-NtdllHookCheck
Write-Section "NTDLL Tamper / Hook Check" $hookResults
$hookFails = ($hookResults | Where-Object { $_ -match "^FAILURE" }).Count
if ($hookFails -gt 0) { $step3Pass = $false }
Write-Host ""

# ── Sub-check 2: SSN Resolver ────────────────────────────────
$ssnResults = Invoke-SSNResolver
Write-Section "Direct Syscalls (SSN Resolver)" $ssnResults
$ssnFails = ($ssnResults | Where-Object { $_ -match "^FAILURE" }).Count
if ($ssnFails -gt 0) { $step3Pass = $false }
Write-Host ""

# ── Sub-check 3: Heuristic Memory Scan ───────────────────────
$memResults = Invoke-HeuristicMemoryScan
Write-Section "Heuristic Memory Scan" $memResults
$memFails = ($memResults | Where-Object { $_ -match "^FAILURE" }).Count
if ($memFails -gt 0) { $step3Pass = $false }
Write-Host ""

# ── Sub-check 4: NTDLL .text Section Integrity ───────────────
$textResults = Invoke-NtdllTextIntegrity
Write-Section "NTDLL .text Section Integrity" $textResults
$textFails = ($textResults | Where-Object { $_ -match "^FAILURE" }).Count
if ($textFails -gt 0) { $step3Pass = $false }
Write-Host ""

# ── Final tally ───────────────────────────────────────────────
$allStep3 = $hookResults + $ssnResults + $memResults + $textResults
$s3Total   = ($allStep3 | Where-Object { $_ -match "^(SUCCESS|FAILURE)" }).Count
$s3Success = ($allStep3 | Where-Object { $_ -match "^SUCCESS" }).Count
$s3Rate    = if ($s3Total -gt 0) { [math]::Round(($s3Success / $s3Total) * 100, 1) } else { 0 }
$s3Color   = if ($step3Pass) { "Green" } else { "Red" }

Write-Host ("Success Rate: $s3Rate% ($s3Success / $s3Total)") -ForegroundColor $s3Color

Wait-ForEnter
exit
