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
#  Step 1 helpers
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
# Helper: Parse ntdll.dll from disk and return a lookup table
# of  functionName -> file offset.
# FIX: Properly bounds-check every offset before calling
#      BitConverter so we never hit ArgumentOutOfRangeException.
#------------------------------------------------------------
function Get-NtdllExportMap {
    $ntdllPath = "$env:SystemRoot\System32\ntdll.dll"
    $disk = [System.IO.File]::ReadAllBytes($ntdllPath)

    $peOff      = [BitConverter]::ToInt32($disk, 0x3C)
    $numSec     = [BitConverter]::ToInt16($disk, $peOff + 6)
    $optSz      = [BitConverter]::ToInt16($disk, $peOff + 20)
    $optOff     = $peOff + 24
    $secBase    = $optOff + $optSz

    # Check PE32+ (magic == 0x20B) vs PE32 (magic == 0x10B) so we
    # read the export directory RVA from the right offset.
    $magic      = [BitConverter]::ToUInt16($disk, $optOff)
    $ddOffset   = if ($magic -eq 0x20B) { $optOff + 112 } else { $optOff + 96 }
    $exportRVA  = [BitConverter]::ToUInt32($disk, $ddOffset)

    # Build section table for RVA->file offset conversion
    $sections = @()
    for ($s = 0; $s -lt $numSec; $s++) {
        $o = $secBase + ($s * 40)
        $sections += [PSCustomObject]@{
            VAddr = [BitConverter]::ToUInt32($disk, $o + 12)
            VSize = [BitConverter]::ToUInt32($disk, $o + 8)
            Raw   = [BitConverter]::ToUInt32($disk, $o + 20)
            RSize = [BitConverter]::ToUInt32($disk, $o + 16)
        }
    }

    function RvaToOff([uint32]$rva) {
        foreach ($sec in $sections) {
            $end = $sec.VAddr + [Math]::Max($sec.VSize, $sec.RSize)
            if ($rva -ge $sec.VAddr -and $rva -lt $end) {
                return [int]($sec.Raw + ($rva - $sec.VAddr))
            }
        }
        return -1
    }

    $expOff = RvaToOff $exportRVA
    if ($expOff -lt 0) { return @{} }

    $numNames    = [BitConverter]::ToUInt32($disk, $expOff + 24)
    $addrRVA     = [BitConverter]::ToUInt32($disk, $expOff + 28)
    $nameRVA     = [BitConverter]::ToUInt32($disk, $expOff + 32)
    $ordRVA      = [BitConverter]::ToUInt32($disk, $expOff + 36)

    $addrOff = RvaToOff $addrRVA
    $nameOff = RvaToOff $nameRVA
    $ordOff  = RvaToOff $ordRVA

    if ($addrOff -lt 0 -or $nameOff -lt 0 -or $ordOff -lt 0) { return @{} }

    $map = @{}

    for ($i = 0; $i -lt [int]$numNames; $i++) {
        # FIX: guard every array access with a bounds check before reading
        $nameEntryOff = $nameOff + ($i * 4)
        if (($nameEntryOff + 4) -gt $disk.Length) { continue }

        $fnNameRVA = [BitConverter]::ToUInt32($disk, $nameEntryOff)
        $fnNameOff = RvaToOff $fnNameRVA
        if ($fnNameOff -lt 0 -or $fnNameOff -ge $disk.Length) { continue }

        # Read null-terminated name safely
        $end = $fnNameOff
        while ($end -lt $disk.Length -and $disk[$end] -ne 0) { $end++ }
        if ($end -ge $disk.Length) { continue }
        $fnName = [System.Text.Encoding]::ASCII.GetString($disk, $fnNameOff, $end - $fnNameOff)

        $ordEntryOff = $ordOff + ($i * 2)
        if (($ordEntryOff + 2) -gt $disk.Length) { continue }
        $ord = [BitConverter]::ToUInt16($disk, $ordEntryOff)

        $addrEntryOff = $addrOff + ($ord * 4)
        if (($addrEntryOff + 4) -gt $disk.Length) { continue }
        $fnRVA = [BitConverter]::ToUInt32($disk, $addrEntryOff)
        $fnOff = RvaToOff $fnRVA
        if ($fnOff -lt 0) { continue }

        $map[$fnName] = [PSCustomObject]@{ FileOffset = $fnOff; RVA = $fnRVA }
    }

    return $map
}

#------------------------------------------------------------
# 1. NTDLL Tamper / Hook Check  — 32-byte deep scan vs disk
#------------------------------------------------------------
function Invoke-NtdllHookCheck {
    $output = @()
    $output += "INFO: Scanning $($script:CriticalNtFunctions.Count) critical Nt functions (32-byte deep scan vs disk)..."

    $ntdllPath = "$env:SystemRoot\System32\ntdll.dll"
    $ntdllBase = [Mem]::GetModuleHandle("ntdll.dll")
    if ($ntdllBase -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not get ntdll.dll module handle."
        return $output
    }

    try { $disk = [System.IO.File]::ReadAllBytes($ntdllPath) }
    catch { $output += "FAILURE: Could not read ntdll.dll from disk: $($_.Exception.Message)"; return $output }

    try { $exportMap = Get-NtdllExportMap }
    catch { $output += "FAILURE: Export map parse failed: $($_.Exception.Message)"; return $output }

    $selfPid    = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle = [Mem]::OpenProcess(0x0010, $false, $selfPid)
    $clean = 0; $hooked = 0

    foreach ($fn in $script:CriticalNtFunctions) {
        if (-not $exportMap.ContainsKey($fn)) {
            $output += "WARNING: $fn not found in export table."
            continue
        }

        $fnRVA   = $exportMap[$fn].RVA
        $fnOff   = $exportMap[$fn].FileOffset
        $memAddr = [IntPtr]::new($ntdllBase.ToInt64() + [int64]$fnRVA)

        $memBuf = New-Object byte[] 32
        $read   = 0
        $ok     = [Mem]::ReadProcessMemory($selfHandle, $memAddr, $memBuf, 32, [ref]$read)

        if (-not $ok -or $read -lt 32) {
            $output += "WARNING: Could not read memory for $fn."
            continue
        }

        # Check hook patterns first
        $hookType = ""
        if     ($memBuf[0] -eq 0xE9)                                   { $hookType = "JMP rel32" }
        elseif ($memBuf[0] -eq 0xFF -and $memBuf[1] -eq 0x25)         { $hookType = "JMP [mem]" }
        elseif ($memBuf[0] -eq 0xCC)                                   { $hookType = "INT3" }
        elseif ($memBuf[0] -eq 0xEB)                                   { $hookType = "SHORT JMP" }

        if ($hookType) {
            $output += "FAILURE: $fn is HOOKED — $hookType detected at prologue."
            $hooked++
            continue
        }

        # Byte-for-byte comparison vs disk
        $mismatch = $false; $mismatchDetail = ""
        if (($fnOff + 32) -le $disk.Length) {
            for ($b = 0; $b -lt 32; $b++) {
                if ($memBuf[$b] -ne $disk[$fnOff + $b]) {
                    $mismatch = $true
                    $mismatchDetail = "byte[$b] mem=0x$('{0:X2}' -f $memBuf[$b]) disk=0x$('{0:X2}' -f $disk[$fnOff + $b])"
                    break
                }
            }
        }

        if ($mismatch) {
            $output += "FAILURE: $fn is PATCHED — $mismatchDetail"
            $hooked++
        } else {
            $output += "SUCCESS: $fn is clean (32-byte scan matches disk)."
            $clean++
        }
    }

    if ($selfHandle -ne [IntPtr]::Zero) { [Mem]::CloseHandle($selfHandle) | Out-Null }
    $output += "INFO: Hook scan complete — $clean clean, $hooked hooked."
    return $output
}

#------------------------------------------------------------
# 2. Direct Syscalls — SSN Resolver
#    FIX: Uses shared Get-NtdllExportMap (bounds-safe)
#         instead of the inline parser that was crashing.
#------------------------------------------------------------
function Invoke-SSNResolver {
    $output = @()
    $output += "INFO: Resolving syscall numbers (SSNs) directly from disk..."

    try {
        $disk      = [System.IO.File]::ReadAllBytes("$env:SystemRoot\System32\ntdll.dll")
        $exportMap = Get-NtdllExportMap
    } catch {
        $output += "FAILURE: Could not parse ntdll.dll: $($_.Exception.Message)"
        return $output
    }

    $ssnMap = @{}
    foreach ($kv in $exportMap.GetEnumerator()) {
        $fn  = $kv.Key
        $off = $kv.Value.FileOffset
        if (-not ($fn -like "Nt*")) { continue }
        if (($off + 8) -gt $disk.Length) { continue }

        # Standard syscall stub: 4C 8B D1  mov r10,rcx
        #                         B8 xx xx  mov eax, SSN
        if ($disk[$off]     -eq 0x4C -and
            $disk[$off + 1] -eq 0x8B -and
            $disk[$off + 2] -eq 0xD1 -and
            $disk[$off + 3] -eq 0xB8) {
            $ssnMap[$fn] = [BitConverter]::ToUInt16($disk, $off + 4)
        }
    }

    if ($ssnMap.Count -eq 0) {
        $output += "FAILURE: No syscall stubs resolved from disk."
        return $output
    }

    foreach ($fn in $script:CriticalNtFunctions) {
        if ($ssnMap.ContainsKey($fn)) {
            $output += "SUCCESS: $fn SSN = 0x$('{0:X2}' -f $ssnMap[$fn]) (disk-resolved, hook-immune)."
        } else {
            $output += "WARNING: $fn not found in export table."
        }
    }

    # Cross-check: compare disk SSN vs memory SSN (detect SSN stomping)
    $ntdllBase  = [Mem]::GetModuleHandle("ntdll.dll")
    $selfPid    = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle = [Mem]::OpenProcess(0x0010, $false, $selfPid)
    $stomped    = 0

    if ($ntdllBase -ne [IntPtr]::Zero -and $selfHandle -ne [IntPtr]::Zero) {
        foreach ($fn in $script:CriticalNtFunctions) {
            if (-not $ssnMap.ContainsKey($fn) -or -not $exportMap.ContainsKey($fn)) { continue }
            $memAddr = [IntPtr]::new($ntdllBase.ToInt64() + [int64]$exportMap[$fn].RVA)
            $buf = New-Object byte[] 8; $read = 0
            $ok  = [Mem]::ReadProcessMemory($selfHandle, $memAddr, $buf, 8, [ref]$read)
            if (-not $ok -or $read -lt 6) { continue }

            if ($buf[3] -eq 0xB8) {
                $memSSN = [BitConverter]::ToUInt16($buf, 4)
                if ($memSSN -ne $ssnMap[$fn]) {
                    $output += "FAILURE: $fn SSN STOMPED — disk=0x$('{0:X2}' -f $ssnMap[$fn]) mem=0x$('{0:X2}' -f $memSSN)"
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
#    FIX: Only scans Process Explorer (the target), not every
#         process on the system. Chrome/Discord/Spotify all use
#         JIT which legitimately creates private executable
#         regions — scanning them creates hundreds of false
#         positives and makes the score meaningless.
#------------------------------------------------------------
function Invoke-HeuristicMemoryScan {
    param([System.Diagnostics.Process]$TargetProc)

    $output = @()

    if (-not $TargetProc) {
        $output += "FAILURE: No target process provided for memory scan."
        return $output
    }

    $output += "INFO: Scanning $($TargetProc.ProcessName) (PID $($TargetProc.Id)) for suspicious executable private memory..."

    $PAGE_EXECUTE           = 0x10
    $PAGE_EXECUTE_READ      = 0x20
    $PAGE_EXECUTE_READWRITE = 0x40
    $PAGE_EXECUTE_WRITECOPY = 0x80
    $MEM_PRIVATE            = 0x20000
    $MEM_COMMIT             = 0x1000
    $execProtections        = @($PAGE_EXECUTE, $PAGE_EXECUTE_READ, $PAGE_EXECUTE_READWRITE, $PAGE_EXECUTE_WRITECOPY)

    $handle = [Mem]::OpenProcess(0x0410, $false, $TargetProc.Id)
    if ($handle -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not open Process Explorer for memory scan."
        return $output
    }

    $suspicious = @()
    $addr       = [IntPtr]::Zero
    $mbi        = New-Object MEMORY_BASIC_INFORMATION
    $mbiSize    = [System.Runtime.InteropServices.Marshal]::SizeOf($mbi)

    while ($true) {
        $ret = [Mem]::VirtualQueryEx($handle, $addr, [ref]$mbi, [uint32]$mbiSize)
        if ($ret -eq [IntPtr]::Zero) { break }

        if ($mbi.State    -eq $MEM_COMMIT   -and
            $mbi.Type     -eq $MEM_PRIVATE  -and
            ($execProtections -contains $mbi.Protect)) {

            $size = $mbi.RegionSize.ToInt64()
            $suspicious += "FAILURE: Private executable region @ 0x$('{0:X}' -f $mbi.BaseAddress.ToInt64()) size=$('{0:X}' -f $size)h protect=0x$('{0:X2}' -f $mbi.Protect)"
        }

        try {
            $next = $mbi.BaseAddress.ToInt64() + $mbi.RegionSize.ToInt64()
            if ($next -le 0 -or $next -ge [Int64]::MaxValue) { break }
            $addr = [IntPtr]::new($next)
        } catch { break }
    }

    [Mem]::CloseHandle($handle) | Out-Null

    if ($suspicious.Count -eq 0) {
        $output += "SUCCESS: No suspicious executable private memory detected in Process Explorer."
    } else {
        foreach ($s in $suspicious) { $output += $s }
        $output += "WARNING: $($suspicious.Count) suspicious region(s) found in Process Explorer — possible injection."
    }

    return $output
}

#------------------------------------------------------------
# 4. NTDLL .text Section Integrity
#    Byte-for-byte compare of in-memory .text vs disk
#------------------------------------------------------------
function Invoke-NtdllTextIntegrity {
    $output = @()

    $ntdllPath = "$env:SystemRoot\System32\ntdll.dll"
    try { $disk = [System.IO.File]::ReadAllBytes($ntdllPath) }
    catch { $output += "FAILURE: Could not read ntdll.dll: $($_.Exception.Message)"; return $output }

    $ntdllBase = [Mem]::GetModuleHandle("ntdll.dll")
    if ($ntdllBase -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not get ntdll module handle."
        return $output
    }

    $peOff   = [BitConverter]::ToInt32($disk, 0x3C)
    $numSec  = [BitConverter]::ToInt16($disk, $peOff + 6)
    $optSz   = [BitConverter]::ToInt16($disk, $peOff + 20)
    $secBase = $peOff + 24 + $optSz

    $textRVA = 0; $textRawOff = 0; $textRawSz = 0; $textVirtSz = 0

    for ($s = 0; $s -lt $numSec; $s++) {
        $o    = $secBase + ($s * 40)
        $name = [System.Text.Encoding]::ASCII.GetString($disk, $o, 8).TrimEnd([char]0)
        if ($name -eq ".text") {
            $textVirtSz = [BitConverter]::ToInt32($disk, $o + 8)
            $textRVA    = [BitConverter]::ToInt32($disk, $o + 12)
            $textRawSz  = [BitConverter]::ToInt32($disk, $o + 16)
            $textRawOff = [BitConverter]::ToInt32($disk, $o + 20)
            break
        }
    }

    if ($textRVA -eq 0) {
        $output += "FAILURE: Could not locate .text section in ntdll.dll."
        return $output
    }

    $compareSize = [Math]::Min($textRawSz, $textVirtSz)
    $output += "INFO: Verifying ntdll .text section ($compareSize bytes) against disk..."

    $selfPid    = [System.Diagnostics.Process]::GetCurrentProcess().Id
    $selfHandle = [Mem]::OpenProcess(0x0010, $false, $selfPid)
    if ($selfHandle -eq [IntPtr]::Zero) {
        $output += "FAILURE: Could not open own process for memory read."
        return $output
    }

    $textBaseAddr = [IntPtr]::new($ntdllBase.ToInt64() + $textRVA)
    $chunkSize    = 65536
    $offset       = 0
    $mismatches   = 0
    $firstMiss    = -1

    while ($offset -lt $compareSize) {
        $toRead    = [Math]::Min($chunkSize, $compareSize - $offset)
        $chunk     = New-Object byte[] $toRead
        $read      = 0
        $chunkAddr = [IntPtr]::new($textBaseAddr.ToInt64() + $offset)
        $ok        = [Mem]::ReadProcessMemory($selfHandle, $chunkAddr, $chunk, $toRead, [ref]$read)
        if (-not $ok -or $read -eq 0) { $offset += $toRead; continue }

        for ($b = 0; $b -lt $read; $b++) {
            $di = $textRawOff + $offset + $b
            if ($di -ge $disk.Length) { break }
            if ($chunk[$b] -ne $disk[$di]) {
                $mismatches++
                if ($firstMiss -lt 0) { $firstMiss = $offset + $b }
            }
        }
        $offset += $toRead
    }

    [Mem]::CloseHandle($selfHandle) | Out-Null

    if ($mismatches -eq 0) {
        $output += "SUCCESS: ntdll .text section clean ($compareSize bytes verified against disk). No patches detected."
    } else {
        $output += "FAILURE: ntdll .text MODIFIED — $mismatches byte(s) differ (first at offset 0x$('{0:X}' -f $firstMiss))."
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

$gpu      = Get-WmiObject Win32_VideoController | Select-Object -First 1
$gpuName  = $gpu.Name
$goodGPUs = @("RTX 30","RTX 40","RX 6000","RX 7000")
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
            $sigStatus = "N/A"; $isVerified = $false
            if ($target -and (Test-Path $target) -and ([System.IO.Path]::GetExtension($target) -ieq ".exe")) {
                try {
                    $sig = Get-AuthenticodeSignature -FilePath $target
                    $sigStatus  = $sig.Status
                    $isVerified = ($sig.Status -eq 'Valid')
                } catch { $sigStatus = "Error" }
            } elseif (-not $target) { $sigStatus = "NoTarget" }
            elseif (-not (Test-Path $target)) { $sigStatus = "MissingTarget" }
            else { $sigStatus = "NonExeTarget" }

            if ($isVerified) {
                $shortcutHotkeyOutput += "SUCCESS: Hotkey '$($_.Name)' | Hotkey=$($s.Hotkey) | Verified=True | Target=$target"
            } else {
                $shortcutHotkeyOutput += "FAILURE: Hotkey '$($_.Name)' | Hotkey=$($s.Hotkey) | Verified=False | Status=$sigStatus | Target=$target"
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
$total      = ($allResults | Where-Object { $_ -match '^(SUCCESS|FAILURE|WARNING)' }).Count
$success    = ($allResults | Where-Object { $_ -match '^SUCCESS' }).Count
$rate       = if ($total -gt 0) { [math]::Round(($success / $total) * 100, 0) } else { 0 }
$rateColor  = if ($rate -eq 100) { "Green" } else { "Red" }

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
        try { $_ | Stop-Process -Force -ErrorAction Stop; Write-ColoredLine "[SUCCESS]  - Terminated PID $($_.Id)." Green }
        catch { Write-ColoredLine "[FAILED]  - Failed to terminate PID $($_.Id): $($_.Exception.Message)" Red }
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
        } catch { Write-ColoredLine "[INFO] Skipped: $($_.FullName)" White }
    }
} else {
    try { New-Item -ItemType Directory -Path $baseFolder -ErrorAction Stop | Out-Null; Write-ColoredLine '[SUCCESS] Created folder C:\ToolsETA.' Green }
    catch { Write-ColoredLine '[INFO] Folder may already exist.' Green }
}

try {
    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine '[SUCCESS] Downloaded Process Explorer.' Green
} catch { Write-ColoredLine "[FAILED] Failed to download Process Explorer: $($_.Exception.Message)" Red }

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractFolder)
    Write-ColoredLine '[SUCCESS] Extracted Process Explorer zip.' Green
} catch { Write-ColoredLine '[SUCCESS] Files already exist.' Green }
Remove-Item $zipPath -Force -ErrorAction SilentlyContinue

$regFileUrl  = "https://raw.githubusercontent.com/bigmanting13/SOL/refs/heads/main/conf"
$regFilePath = Join-Path $baseFolder "procexp_config.reg"

try {
    Invoke-WebRequest -Uri $regFileUrl -OutFile $regFilePath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine "[SUCCESS] Downloaded Process Explorer registry configuration." Green
} catch { Write-ColoredLine "[FAILED] Failed to download registry config: $($_.Exception.Message)" Red }

try {
    & "$env:SystemRoot\System32\cmd.exe" /c "reg import `"$regFilePath`""
    if ($LASTEXITCODE -eq 0) { Write-ColoredLine "[SUCCESS] Imported registry configuration successfully." Green }
    else { Write-ColoredLine "[FAILED] reg import returned exit code: $LASTEXITCODE" Red }
} catch { Write-ColoredLine "[FAILED] Registry importing failed: $($_.Exception.Message)" Red }

$actualExe = Get-ChildItem -Path $extractFolder -Filter "procexp64.exe" -Recurse | Select-Object -First 1

if ($actualExe) {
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
    Write-ColoredLine "[SUCCESS] Process Explorer launched and maximized." Green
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

# Process Explorer must be open
$pe = Find-ProcessExplorer
Write-Host "--- Process Explorer ---" -ForegroundColor White
if (-not $pe) {
    Write-Host "FAILURE: Process Explorer is not open. Open it and re-run." -ForegroundColor Red
    $step3Pass = $false
} else {
    Write-Host "SUCCESS: Process Explorer is running (PID $($pe.Id))." -ForegroundColor Green
}
Write-Host ""

# Check 1 — Hook scan
$hookResults = Invoke-NtdllHookCheck
Write-Section "NTDLL Tamper / Hook Check" $hookResults
if (($hookResults | Where-Object { $_ -match "^FAILURE" }).Count -gt 0) { $step3Pass = $false }
Write-Host ""

# Check 2 — SSN resolver
$ssnResults = Invoke-SSNResolver
Write-Section "Direct Syscalls (SSN Resolver)" $ssnResults
if (($ssnResults | Where-Object { $_ -match "^FAILURE" }).Count -gt 0) { $step3Pass = $false }
Write-Host ""

# Check 3 — Heuristic scan (procexp only)
$memResults = Invoke-HeuristicMemoryScan -TargetProc $pe
Write-Section "Heuristic Memory Scan" $memResults
if (($memResults | Where-Object { $_ -match "^FAILURE" }).Count -gt 0) { $step3Pass = $false }
Write-Host ""

# Check 4 — .text integrity
$textResults = Invoke-NtdllTextIntegrity
Write-Section "NTDLL .text Section Integrity" $textResults
if (($textResults | Where-Object { $_ -match "^FAILURE" }).Count -gt 0) { $step3Pass = $false }
Write-Host ""

# Final tally — only count SUCCESS/FAILURE lines, exclude INFO/WARNING from denominator
$allStep3  = $hookResults + $ssnResults + $memResults + $textResults
$s3Total   = ($allStep3 | Where-Object { $_ -match "^(SUCCESS|FAILURE)" }).Count
$s3Success = ($allStep3 | Where-Object { $_ -match "^SUCCESS" }).Count
$s3Rate    = if ($s3Total -gt 0) { [math]::Round(($s3Success / $s3Total) * 100, 1) } else { 0 }
$s3Color   = if ($step3Pass) { "Green" } else { "Red" }

Write-Host ("Success Rate: $s3Rate% ($s3Success / $s3Total)") -ForegroundColor $s3Color

Wait-ForEnter
exit
