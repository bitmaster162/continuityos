#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$ExpectedSourceSha,
    [string]$OutputRoot='',
    [ValidateSet('Lifecycle','EntryProbe','PreCrtProbe')][string]$Mode='Lifecycle'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$BuildTimeoutSeconds=120
$NativeTimeoutSeconds=60
$NativeByteBudget=1048576
$ReportByteBudget=336
$EntryProbe=$Mode -eq 'EntryProbe'
$PreCrtProbe=$Mode -eq 'PreCrtProbe'
$ProbeMode=$EntryProbe -or $PreCrtProbe
if($PreCrtProbe){$cases=@('precrt')}elseif($EntryProbe){$cases=@('entry')}else{$cases=@('normal','cancelled','killed')}
$reportNames=@('A-ready.bin','B-ready.bin','A-initial.bin','B-initial.bin','B-peer_after.bin','A-ack.bin','B-ack.bin')
$sourcePaths=@(
    'native/windows/h3_task_lifecycle.c',
    'continuityos/h3/task_lifecycle_lab.py',
    'tests/test_h3_task_lifecycle_lab.py',
    'scripts/windows/Run-H3TaskLifecycleLab.ps1',
    '.github/workflows/h3-task-lifecycle-lab.yml',
    'docs/H3_TASK_LIFECYCLE_C12_20261129.md',
    'scripts/windows/Collect-H3ApplicationEvents.ps1',
    'continuityos/h3/application_event_evidence.py',
    'tests/test_h3_application_event_evidence.py',
    'docs/H3_APPLICATION_EVENT_OBSERVABILITY_C13_20261129.md'
)
if($EntryProbe){
    $sourcePaths+=@('continuityos/h3/entry_probe.py','tests/test_h3_entry_probe.py','docs/C14_ENTRY_PROBE_20261129.md')
}
if($PreCrtProbe){
    $sourcePaths+=@('continuityos/h3/precrt_probe.py','tests/test_h3_precrt_probe.py','docs/C15_PRECRT_ENTRY_PROBE_20261129.md')
}

# C12 task-only disposable lab. No production/runtime admission.
# The bounded capture implementation is copied, with class names changed, from
# C10 source b78a62f8f2cc23e1fd138f07228f8ef264d06d50; no script import.
function Initialize-TaskLifecycleRuntime {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

public sealed class H3TLCapture {
    public bool Started, TimedOut, TerminationVerified, StreamsComplete, OutputTruncated;
    public int Pid;
    public int? ExitCode;
    public long ElapsedMilliseconds, ObservedBytes;
    public string StartBeforeUtc, TerminationObservedUtc, ErrorType;
    public byte[] Stdout = new byte[0], Stderr = new byte[0];
}
public static class H3TLRuntime {
    private sealed class CaptureState {
        public readonly object Gate = new object();
        public readonly long Limit;
        public long Captured, Observed;
        public bool Overflow, StreamError;
        public CaptureState(long limit) { Limit=limit; }
    }
    private static void Stop(Process p) {
        try { if (!p.HasExited) p.Kill(true); } catch { }
    }
    private static async Task<byte[]> Pump(Stream input, Process p, CaptureState state) {
        using (var output=new MemoryStream()) {
            var buffer=new byte[8192];
            try {
                for (;;) {
                    int count=await input.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false);
                    if (count==0) break;
                    int retain;
                    bool overflow;
                    lock(state.Gate) {
                        state.Observed+=count;
                        retain=(int)Math.Min((long)count,Math.Max(0,state.Limit-state.Captured));
                        state.Captured+=retain;
                        if(retain<count) state.Overflow=true;
                        overflow=state.Overflow;
                    }
                    if(retain>0) output.Write(buffer,0,retain);
                    if(overflow) { Stop(p); break; }
                }
            } catch { lock(state.Gate) state.StreamError=true; Stop(p); }
            return output.ToArray();
        }
    }
    public static H3TLCapture Run(string executable,string[] arguments,string directory,int seconds,int limit) {
        var r=new H3TLCapture();
        var state=new CaptureState(limit);
        var watch=Stopwatch.StartNew();
        Task<byte[]> stdout=null,stderr=null;
        bool terminationWaitUsed=false;
        using(var p=new Process()) {
            p.StartInfo.FileName=executable;
            p.StartInfo.WorkingDirectory=directory;
            p.StartInfo.UseShellExecute=false;
            p.StartInfo.CreateNoWindow=true;
            p.StartInfo.RedirectStandardOutput=true;
            p.StartInfo.RedirectStandardError=true;
            foreach(string value in arguments) p.StartInfo.ArgumentList.Add(value);
            try {
                if(seconds<=0 || limit<=0) throw new ArgumentOutOfRangeException();
                r.StartBeforeUtc=DateTimeOffset.UtcNow.ToString("o");
                if(!p.Start()) throw new InvalidOperationException("Start returned false.");
                r.Started=true; r.Pid=p.Id;
                stdout=Pump(p.StandardOutput.BaseStream,p,state);
                stderr=Pump(p.StandardError.BaseStream,p,state);
                r.TimedOut=!p.WaitForExit(checked(seconds*1000));
                if(r.TimedOut) Stop(p);
                if(!p.HasExited) { terminationWaitUsed=true; p.WaitForExit(5000); }
                if(!p.HasExited) throw new InvalidOperationException("Termination unconfirmed.");
                r.TerminationVerified=true;
                r.TerminationObservedUtc=DateTimeOffset.UtcNow.ToString("o");
                r.ExitCode=p.ExitCode;
                bool drained=Task.WaitAll(new Task[]{stdout,stderr},5000);
                r.StreamsComplete=drained && !state.StreamError;
                if(!drained) r.ErrorType="OutputDrainIncomplete";
            } catch(Exception e) { r.ErrorType=e.GetType().FullName; }
            finally {
                if(r.Started) {
                    Stop(p);
                    try {
                        if(!p.HasExited && !terminationWaitUsed) { terminationWaitUsed=true; p.WaitForExit(5000); }
                        r.TerminationVerified=p.HasExited;
                        if(r.TerminationVerified) {
                            r.ExitCode=p.ExitCode;
                            if(r.TerminationObservedUtc==null) r.TerminationObservedUtc=DateTimeOffset.UtcNow.ToString("o");
                        }
                    } catch { r.TerminationVerified=false; }
                } else r.TerminationVerified=true;
                if(stdout!=null && stdout.Status==TaskStatus.RanToCompletion) r.Stdout=stdout.Result;
                if(stderr!=null && stderr.Status==TaskStatus.RanToCompletion) r.Stderr=stderr.Result;
                r.ObservedBytes=state.Observed;
                r.OutputTruncated=state.Overflow;
                watch.Stop(); r.ElapsedMilliseconds=watch.ElapsedMilliseconds;
            }
        }
        return r;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfo {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file,out FileInfo info);
    public static string FileIdentity(string path) {
        using(var file=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
            if(file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            FileInfo info;
            if(!GetFileInformationByHandle(file,out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if((info.Attributes&0x400)!=0 || info.NumberOfLinks!=1) throw new InvalidOperationException("Not a single-link ordinary owned object.");
            return String.Format("{0:x8}:{1:x8}:{2:x8}",info.VolumeSerialNumber,info.FileIndexHigh,info.FileIndexLow);
        }
    }
}
'@
}

function Assert-Lab([bool]$Condition,[string]$Message) {
    if(-not $Condition){throw $Message}
}
function Get-ImportedDllNames([string]$Text) {
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($line in @($Text -split "`r?`n")) {
        if($line -cmatch '^    ([A-Za-z0-9_.-]+\.dll)\s*$'){[void]$names.Add($Matches[1].ToLowerInvariant())}
    }
    return @($names | Sort-Object)
}
function Write-Receipt([string]$Path,$Value) {
    $Value | ConvertTo-Json -Depth 24 | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}
function Invoke-BoundedProcess {
    param([string]$Executable,[string[]]$Arguments,[string]$WorkingDirectory,
          [int]$TimeoutSeconds,[int]$MaxOutputBytes=1048576)
    $result=[H3TLRuntime]::Run($Executable,$Arguments,$WorkingDirectory,$TimeoutSeconds,$MaxOutputBytes)
    $strictUtf8=[Text.UTF8Encoding]::new($false,$true)
    $stdout=$null; $stderr=$null; $decoding=$true
    try {$stdout=$strictUtf8.GetString($result.Stdout); $stderr=$strictUtf8.GetString($result.Stderr)}
    catch {$decoding=$false}
    return [ordered]@{
        executable=$Executable; arguments=$Arguments; working_directory=$WorkingDirectory
        started=$result.Started; pid=$result.Pid; timeout_seconds=$TimeoutSeconds
        timed_out=$result.TimedOut; exit_code=$result.ExitCode; termination_verified=$result.TerminationVerified
        start_call_before_utc=$result.StartBeforeUtc; termination_observed_at_utc=$result.TerminationObservedUtc
        elapsed_milliseconds=$result.ElapsedMilliseconds; byte_budget=$MaxOutputBytes
        observed_bytes=$result.ObservedBytes; output_truncated=$result.OutputTruncated
        streams_complete=$result.StreamsComplete; utf8_valid=$decoding; error_type=$result.ErrorType
        stdout=$stdout; stderr=$stderr
        stdout_bytes=$result.Stdout.Length; stderr_bytes=$result.Stderr.Length
        stdout_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($result.Stdout)).ToLowerInvariant()
        stderr_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($result.Stderr)).ToLowerInvariant()
        raw_stdout_base64=[Convert]::ToBase64String($result.Stdout)
        raw_stderr_base64=[Convert]::ToBase64String($result.Stderr)
    }
}
function Assert-Capture($Capture,[string]$Name) {
    foreach($field in @('started','termination_verified','streams_complete','utf8_valid')) {
        Assert-Lab ($Capture[$field] -is [bool] -and $Capture[$field]) "$Name.$field is not true."
    }
    foreach($field in @('timed_out','output_truncated')) {
        Assert-Lab ($Capture[$field] -is [bool] -and -not $Capture[$field]) "$Name.$field is not false."
    }
    Assert-Lab ($null -eq $Capture.error_type) "$Name has a capture failure."
    Assert-Lab ($Capture.stdout_bytes+$Capture.stderr_bytes -le $Capture.byte_budget) "$Name exceeded retained-byte budget."
}
function Save-Capture([string]$Directory,[string]$Prefix,$Capture) {
    [IO.File]::WriteAllBytes((Join-Path $Directory "$Prefix.stdout.log"),[Convert]::FromBase64String($Capture.raw_stdout_base64))
    [IO.File]::WriteAllBytes((Join-Path $Directory "$Prefix.stderr.log"),[Convert]::FromBase64String($Capture.raw_stderr_base64))
    $record=[ordered]@{}
    foreach($key in $Capture.Keys) {
        if($key -notin @('raw_stdout_base64','raw_stderr_base64','stdout','stderr')) {$record[$key]=$Capture[$key]}
    }
    Write-Receipt (Join-Path $Directory "$Prefix-command.json") $record
}
function Read-Git([string[]]$Arguments) {
    $capture=Invoke-BoundedProcess 'git.exe' $Arguments $repo 15
    Assert-Capture $capture 'git'
    Assert-Lab ($capture.exit_code -eq 0) 'Git baseline could not be read.'
    return $capture.stdout.Trim()
}
function Assert-CaptureFixtures {
    $pwsh=Join-Path $PSHOME 'pwsh.exe'
    $positive=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command',"[Console]::Out.Write(('A'*128)); [Console]::Error.Write(('B'*64)); exit 7") $repo 10 4096
    Save-Capture $evidenceRoot 'capture-positive' $positive
    Assert-Capture $positive 'capture positive'
    Assert-Lab ($positive.exit_code -eq 7 -and $positive.stdout -ceq ('A'*128) -and $positive.stderr -ceq ('B'*64)) 'Capture byte/exit fixture failed.'
    $overflow=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command',"[Console]::Out.Write(('C'*32768)); Start-Sleep -Seconds 20") $repo 10 4096
    Save-Capture $evidenceRoot 'capture-overflow' $overflow
    Assert-Lab ($overflow.output_truncated -and $overflow.termination_verified) 'Capture overflow fixture did not terminate.'
    Assert-Lab ($overflow.stdout_bytes+$overflow.stderr_bytes -le 4096) 'Capture failed its shared hard byte cap.'
    $timeout=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 20') $repo 1 4096
    Save-Capture $evidenceRoot 'capture-timeout' $timeout
    Assert-Lab ($timeout.timed_out -and $timeout.termination_verified) 'Capture timeout fixture did not terminate.'
    return [ordered]@{status='PASS';scope='controller capture byte/exit/overflow/timeout fixtures only';cases=3}
}
function Assert-NoReparseAncestry([string]$Path) {
    $current=[IO.Path]::GetFullPath($Path)
    while($current) {
        if(Test-Path -LiteralPath $current) {
            $item=Get-Item -LiteralPath $current -Force
            Assert-Lab (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Runner ancestry contains a reparse point.'
        }
        $current=[IO.Path]::GetDirectoryName($current)
    }
}
function Get-FileEvidence([string]$Path,[string]$Name,[long]$MaxBytes=67108864) {
    Assert-NoReparseAncestry $Path
    $item=Get-Item -LiteralPath $Path -Force
    Assert-Lab (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) "Not an ordinary evidence file: $Name"
    Assert-Lab ($item.Length -le $MaxBytes) "Evidence file exceeds its budget: $Name"
    return [ordered]@{
        name=$Name; bytes=$item.Length
        file_id=[H3TLRuntime]::FileIdentity($Path)
        sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
function Set-ProtectedDirectory([string]$Path,[Security.Principal.SecurityIdentifier]$ControllerSid) {
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($ControllerSid)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($sid in @('S-1-5-18',$ControllerSid.Value)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Read-ProtectedDirectory([string]$Path,[Security.Principal.SecurityIdentifier]$ControllerSid) {
    Assert-NoReparseAncestry $Path
    Assert-Lab ((Get-Item -LiteralPath $Path -Force).PSIsContainer) 'Protected output is not a directory.'
    $acl=Get-Acl -LiteralPath $Path
    Assert-Lab ($acl.AreAccessRulesProtected -and $acl.AreAccessRulesCanonical) 'Output DACL is not protected/canonical.'
    Assert-Lab ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $ControllerSid.Value) 'Output owner differs.'
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Lab ($rules.Count -eq 2) 'Output must grant exactly controller and SYSTEM.'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($rule in $rules) {
        $sid=$rule.IdentityReference.Value
        Assert-Lab ($seen.Add($sid) -and $sid -cin @('S-1-5-18',$ControllerSid.Value)) 'Unexpected/duplicate output SID.'
        Assert-Lab ([long]$rule.FileSystemRights -eq 2032127 -and -not $rule.IsInherited -and $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.InheritanceFlags -eq $inherit -and $rule.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None) 'Output ACE differs.'
    }
    return [ordered]@{
        path=$Path; file_id=[H3TLRuntime]::FileIdentity($Path); owner_sid=$ControllerSid.Value
        security_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($acl.GetSecurityDescriptorBinaryForm())).ToLowerInvariant()
        protected_dacl=$true; ace_count=$rules.Count
    }
}
function Build-TaskLifecycle([string]$BuildRoot) {
    $vswhere=Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    Assert-Lab (Test-Path -LiteralPath $vswhere -PathType Leaf) 'Visual C++ discovery unavailable.'
    $discovery=Invoke-BoundedProcess $vswhere @('-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath') $repo 15
    Save-Capture $evidenceRoot 'toolchain-discovery' $discovery
    Assert-Capture $discovery 'toolchain discovery'
    Assert-Lab ($discovery.exit_code -eq 0 -and [bool]$discovery.stdout.Trim()) 'Visual C++ installation unavailable.'
    $vcvars=Join-Path $discovery.stdout.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
    $source=Join-Path $repo 'native\windows\h3_task_lifecycle.c'
    $object=Join-Path $BuildRoot 'h3_task_lifecycle.obj'
    $binary=Join-Path $BuildRoot 'h3_task_lifecycle.exe'
    $precrt=Join-Path $BuildRoot 'h3_task_lifecycle_precrt.exe'
    $toolProbe=Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt=Join-Path $evidenceRoot 'toolchain.json'
    $pwsh=Join-Path $PSHOME 'pwsh.exe'
    foreach($path in @($vcvars,$source,$BuildRoot,$object,$binary,$precrt,$toolProbe,$toolReceipt,$pwsh)) {
        Assert-Lab ($path -notmatch '[%"!&|<>^\r\n]') 'Unsupported build path metacharacter.'
    }
    Assert-Lab (Test-Path -LiteralPath $vcvars -PathType Leaf) 'vcvars64 unavailable.'
    @'
param([string]$Output)
$ErrorActionPreference='Stop'
$tools=@()
$toolDirectory=Split-Path -Parent (Get-Command 'cl.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
foreach($name in @('cl.exe','link.exe','dumpbin.exe')) {
    $path=Join-Path $toolDirectory $name
    $item=Get-Item -LiteralPath $path
    $tools += [ordered]@{name=$name;path=$path;file_version=$item.VersionInfo.FileVersion;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
}
[ordered]@{schema='continuityos.h3.task-lifecycle-toolchain/v1';tools=$tools;vc_tools_version=$env:VCToolsVersion;windows_sdk_version=$env:WindowsSDKVersion;sdk_root=$env:WindowsSdkDir;target_architecture=$env:VSCMD_ARG_TGT_ARCH;compile_policy='/W4 /WX /O2 /MT /DUNICODE /D_UNICODE';link_policy='/WX /MACHINE:X64 /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll';precrt_link_driver='cl.exe';precrt_link_policy='/WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:h3_precrt_entry /OPT:NOREF /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll';links=@('Advapi32.lib','Bcrypt.lib','Userenv.lib','Ole32.lib','delayimp.lib');precrt_runtime_links=@('libcmt.lib','libvcruntime.lib','libucrt.lib','oldnames.lib','kernel32.lib')} |
    ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Output -Encoding utf8NoBOM
'@ | Set-Content -LiteralPath $toolProbe -Encoding utf8NoBOM
    $precrtLink=if($PreCrtProbe){
        "cl.exe /nologo /Fe`"$precrt`" `"$object`" /link /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:h3_precrt_entry /OPT:NOREF /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib delayimp.lib libcmt.lib libvcruntime.lib libucrt.lib oldnames.lib kernel32.lib`r`nif errorlevel 1 exit /b %errorlevel%"
    }else{''}
    $batch=Join-Path $BuildRoot 'build.cmd'
    @"
@echo off
setlocal DisableDelayedExpansion
call "$vcvars"
if errorlevel 1 exit /b %errorlevel%
"$pwsh" -NoLogo -NoProfile -NonInteractive -File "$toolProbe" -Output "$toolReceipt"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /MT /TC /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /Fo"$object" /Fe"$binary" "$source" /link /WX /MACHINE:X64 /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib delayimp.lib
if errorlevel 1 exit /b %errorlevel%
$precrtLink
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled=Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot $BuildTimeoutSeconds
    Save-Capture $evidenceRoot 'compile' $compiled
    Assert-Capture $compiled 'native compile'
    Assert-Lab ($compiled.exit_code -eq 0) 'Native task lifecycle compile failed.'
    $artifacts=@()
    $artifactPaths=@($binary,$object)
    if($PreCrtProbe){$artifactPaths+=$precrt}
    foreach($path in $artifactPaths) {
        $artifact=Get-FileEvidence $path ([IO.Path]::GetFileName($path))
        if($path -ceq $binary -or $path -ceq $precrt) {$artifact['authenticode_status']=[string](Get-AuthenticodeSignature -LiteralPath $path).Status}
        $artifacts+=$artifact
    }
    Write-Receipt (Join-Path $evidenceRoot 'native-artifacts.json') $artifacts
    $toolchain=Get-Content -LiteralPath $toolReceipt -Raw | ConvertFrom-Json
    $compiler=@($toolchain.tools | Where-Object {$_.name -ceq 'cl.exe'})
    $dumpbin=@($toolchain.tools | Where-Object {$_.name -ceq 'dumpbin.exe'})
    Assert-Lab ($compiler.Count -eq 1 -and $dumpbin.Count -eq 1) 'Import tool identity is missing or ambiguous.'
    Assert-Lab ([IO.Path]::GetDirectoryName($dumpbin[0].path) -ieq [IO.Path]::GetDirectoryName($compiler[0].path)) 'Import tool is outside the captured compiler directory.'
    $dumpbinPath=$dumpbin[0].path
    Assert-Lab ((Get-FileHash -LiteralPath $dumpbinPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $dumpbin[0].sha256) 'Import tool changed before capture.'
    $imports=Invoke-BoundedProcess $dumpbinPath @('/IMPORTS',$binary) $BuildRoot 15 262144
    Save-Capture $evidenceRoot 'native-imports' $imports
    Write-Receipt (Join-Path $evidenceRoot 'native-imports.json') ([ordered]@{
        schema='continuityos.h3.task-lifecycle-imports/v1';source_sha=$ExpectedSourceSha
        image_path=$binary;image_sha256=$artifacts[0].sha256;image_bytes=$artifacts[0].bytes
        tool=$dumpbin[0];exit_code=$imports.exit_code;command_receipt='native-imports-command.json'
        stdout=[ordered]@{name='native-imports.stdout.log';bytes=$imports.stdout_bytes;sha256=$imports.stdout_sha256}
        stderr=[ordered]@{name='native-imports.stderr.log';bytes=$imports.stderr_bytes;sha256=$imports.stderr_sha256}
        timeout_seconds=15;shared_byte_budget=262144;import_table_interpretation='NOT_EVALUATED'
        faulting_module='UNKNOWN';runtime_admission='HOLD';production_can_execute=$false
    })
    Assert-Capture $imports 'native imports'
    Assert-Lab ($imports.exit_code -eq 0) 'Native import capture failed.'
    $imageAfterImports=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
    Assert-Lab ($imageAfterImports.sha256 -ceq $artifacts[0].sha256 -and $imageAfterImports.file_id -ceq $artifacts[0].file_id) 'Native image changed during import capture.'
    Assert-Lab ((Get-FileHash -LiteralPath $dumpbinPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $dumpbin[0].sha256) 'Import tool changed during capture.'
    if($PreCrtProbe){
        $precrtArtifact=@($artifacts | Where-Object {$_.name -ceq 'h3_task_lifecycle_precrt.exe'})
        $objectArtifact=@($artifacts | Where-Object {$_.name -ceq 'h3_task_lifecycle.obj'})
        Assert-Lab ($precrtArtifact.Count -eq 1 -and $objectArtifact.Count -eq 1) 'Pre-CRT artifacts are missing or ambiguous.'
        $precrtImports=Invoke-BoundedProcess $dumpbinPath @('/IMPORTS',$precrt) $BuildRoot 15 262144
        Save-Capture $evidenceRoot 'precrt-imports' $precrtImports
        Assert-Capture $precrtImports 'pre-CRT imports'
        Assert-Lab ($precrtImports.exit_code -eq 0) 'Pre-CRT import capture failed.'
        $precrtHeaders=Invoke-BoundedProcess $dumpbinPath @('/HEADERS',$precrt) $BuildRoot 15 262144
        Save-Capture $evidenceRoot 'precrt-headers' $precrtHeaders
        Assert-Capture $precrtHeaders 'pre-CRT headers'
        Assert-Lab ($precrtHeaders.exit_code -eq 0 -and $precrtHeaders.stdout -cmatch '(?im)^\s*[0-9A-F]+ entry point') 'Pre-CRT header capture lacks an entry point.'
        $precrtSymbols=Invoke-BoundedProcess $dumpbinPath @('/SYMBOLS',$object) $BuildRoot 15 1048576
        Save-Capture $evidenceRoot 'precrt-symbols' $precrtSymbols
        Assert-Capture $precrtSymbols 'pre-CRT object symbols'
        Assert-Lab ($precrtSymbols.exit_code -eq 0 -and $precrtSymbols.stdout -cmatch '(?m)\bh3_precrt_entry\b') 'Pre-CRT object entry symbol is absent.'
        $controllerDlls=@(Get-ImportedDllNames $imports.stdout)
        $precrtDlls=@(Get-ImportedDllNames $precrtImports.stdout)
        Assert-Lab ($controllerDlls.Count -ge 3 -and $precrtDlls.Count -eq $controllerDlls.Count -and -not (Compare-Object $controllerDlls $precrtDlls)) 'Controller and pre-CRT imported DLL sets differ.'
        Write-Receipt (Join-Path $evidenceRoot 'precrt-image.json') ([ordered]@{
            schema='continuityos.h3.precrt-image/v1';source_sha=$ExpectedSourceSha
            controller_image=$artifacts[0];precrt_image=$precrtArtifact[0];shared_object=$objectArtifact[0]
            custom_entrypoint='h3_precrt_entry';crt_startup_bypassed=$true;marker_exit_code=49474;link_driver='cl.exe';runtime_links=@('libcmt.lib','libvcruntime.lib','libucrt.lib','oldnames.lib','kernel32.lib')
            link_policy='/WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:h3_precrt_entry /OPT:NOREF /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll'
            controller_import_dlls=$controllerDlls;precrt_import_dlls=$precrtDlls;import_dll_sets_match=$true
            imports_capture='precrt-imports-command.json';headers_capture='precrt-headers-command.json';symbols_capture='precrt-symbols-command.json';symbols_byte_budget=1048576
            root_cause='UNKNOWN';runtime_admission='HOLD';production_can_execute=$false
        })
        $precrtAfter=Get-FileEvidence $precrt 'h3_task_lifecycle_precrt.exe'
        Assert-Lab ($precrtAfter.sha256 -ceq $precrtArtifact[0].sha256 -and $precrtAfter.file_id -ceq $precrtArtifact[0].file_id) 'Pre-CRT image changed during inspection.'
        $script:precrtBinary=$precrt
    }
    return $binary
}
function Measure-BinaryReports([string]$Directory,[string]$Case) {
    $files=@(); $problems=@()
    foreach($name in $reportNames) {
        $path=Join-Path $Directory $name
        $required=-not ($Case -ceq 'killed' -and $name -ceq 'A-ack.bin')
        $entry=[ordered]@{name=$name;required=$required;present=$false;bytes=$null;file_id=$null;sha256=$null;error=$null}
        if(Test-Path -LiteralPath $path) {
            $entry.present=$true
            try {
                $measured=Get-FileEvidence $path $name $ReportByteBudget
                foreach($key in @('bytes','file_id','sha256')) {$entry[$key]=$measured[$key]}
                Assert-Lab ($entry.bytes -eq 336) 'Binary report must contain exactly 336 bytes.'
                Assert-Lab $required 'Unexpected cooperative acknowledgment in killed case.'
            } catch {$entry.error=$_.Exception.Message; $problems+=$entry.error}
        } elseif($required) {$entry.error='Required binary report absent.'; $problems+="$name absent"}
        $files+=$entry
    }
    return [ordered]@{
        schema='continuityos.h3.task-lifecycle-binary-reports/v1';case=$Case;per_report_byte_budget=$ReportByteBudget
        files=$files;problems=$problems;probe_hashes_match=$false;frame_bindings_verified=$false
        artifact_authenticity='UNVERIFIED';runtime_admission='HOLD';production_can_execute=$false
    }
}
function Assert-BinaryReportBindings([string]$Directory,[string]$Case,$Raw,$ReportManifest) {
    # Parse only after the independent strict validator has accepted these exact bytes.
    Assert-Lab ([BitConverter]::IsLittleEndian) 'Binary report decoder requires little endian.'
    $events=@($Raw -split "`n" | Where-Object {$_ -ne ''} | ForEach-Object {ConvertFrom-Json -InputObject $_ -AsHashtable})
    $start=@($events | Where-Object {$_.event -ceq 'start'})
    Assert-Lab ($start.Count -eq 1) 'Binary frames need exactly one bound start.'
    foreach($item in @(Get-ChildItem -LiteralPath $Directory -Force)) {
        if($item.Extension -ieq '.bin') {Assert-Lab ($item.Name -cin $reportNames) 'Unexpected binary report name.'}
    }
    foreach($file in $ReportManifest.files) {
        if(-not $file.required) {Assert-Lab (-not $file.present) 'Killed A unexpectedly acknowledged.'; continue}
        Assert-Lab ($file.present -and $null -eq $file.error) 'Required raw report is unavailable.'
        $bytes=[IO.File]::ReadAllBytes((Join-Path $Directory $file.name))
        Assert-Lab ($bytes.Length -eq 336 -and [Text.Encoding]::ASCII.GetString($bytes,0,4) -ceq 'C12R') 'Invalid binary report magic/length.'
        Assert-Lab ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -ceq $file.sha256) 'Raw report changed during verification.'
        Assert-Lab ([BitConverter]::ToUInt32($bytes,4) -eq 1 -and [BitConverter]::ToUInt32($bytes,8) -eq 336) 'Invalid binary version/framing.'
        $task=$file.name.Substring(0,1)
        $taskNumber=if($task -ceq 'A'){0}else{1}
        $phase=$file.name.Substring(2,$file.name.Length-6)
        $phaseNumber=0; $count=0; $command=0
        switch -CaseSensitive ($phase) {
            'ready' {$phaseNumber=0}
            'initial' {$phaseNumber=1; $count=4}
            'peer_after' {$phaseNumber=2; $count=2}
            'ack' {$phaseNumber=3; if($task -ceq 'A' -and $Case -ceq 'cancelled'){$command=1223}}
            default {throw 'Unexpected binary report phase.'}
        }
        $process=@($events | Where-Object {$_.event -ceq 'process' -and $_.task -ceq $task -and $_.phase -ceq 'initial'})
        Assert-Lab ($process.Count -eq 1) 'Binary report lacks its bound initial process.'
        Assert-Lab ([BitConverter]::ToUInt32($bytes,12) -eq $taskNumber -and [BitConverter]::ToUInt32($bytes,16) -eq $process[0].pid) 'Binary task/PID binding differs.'
        Assert-Lab ([BitConverter]::ToUInt32($bytes,20) -eq $phaseNumber -and [BitConverter]::ToUInt32($bytes,24) -eq $count -and [BitConverter]::ToUInt32($bytes,28) -eq $command) 'Binary phase/count/command binding differs.'
        Assert-Lab ([Convert]::ToHexString([byte[]]$bytes[32..47]).ToLowerInvariant() -ceq $start[0].nonce) 'Binary nonce binding differs.'
        $probes=@()
        if($count -gt 0) {
            $probes=@($events | Where-Object {$_.event -ceq 'probe' -and $_.actor -ceq $task -and $_.phase -ceq $phase})
            Assert-Lab ($probes.Count -eq $count) 'Binary report has a different probe count.'
        }
        for($row=0;$row -lt 4;$row++) {
            $offset=48+72*$row
            if($row -ge $count) {
                for($index=$offset;$index -lt $offset+72;$index++) {Assert-Lab ($bytes[$index] -eq 0) 'Unused binary row is not zero.'}
                continue
            }
            $probe=$probes[$row]
            $target=if($probe.target -ceq 'A'){0}else{1}
            $operation=if($probe.operation -ceq 'read'){1}else{2}
            $expected=@($target,$operation,[int]$probe.opened,[int]$probe.io_ok,$probe.win32_error,$probe.bytes)
            for($field=0;$field -lt 6;$field++) {
                Assert-Lab ([BitConverter]::ToUInt32($bytes,$offset+4*$field) -eq $expected[$field]) 'Binary probe scalar differs from event.'
            }
            $volume=[BitConverter]::ToUInt32($bytes,$offset+24)
            $indexHigh=[BitConverter]::ToUInt32($bytes,$offset+28)
            $indexLow=[BitConverter]::ToUInt32($bytes,$offset+32)
            if($probe.opened) {
                $fileId=$volume.ToString('x8')+$indexHigh.ToString('x8')+$indexLow.ToString('x8')
                Assert-Lab ($fileId -ceq $probe.file_id) 'Binary probe file identity differs.'
            } else {
                Assert-Lab ($volume -eq 0 -and $indexHigh -eq 0 -and $indexLow -eq 0 -and $probe.file_id -ceq '') 'Denied probe carries an opened file identity.'
            }
            Assert-Lab ([BitConverter]::ToUInt32($bytes,$offset+36) -eq [int]$probe.content_match) 'Binary content result differs.'
            $pathHash=[Convert]::ToHexString([byte[]]$bytes[($offset+40)..($offset+71)]).ToLowerInvariant()
            Assert-Lab ($pathHash -ceq $probe.target_path_sha256 -and $probe.report_sha256 -ceq $file.sha256) 'Binary path/report hash binding differs.'
        }
        $file['frame_validated']=$true
    }
    $ReportManifest.probe_hashes_match=$true
    $ReportManifest.frame_bindings_verified=$true
}

function Invoke-EntryProbeCase($CaseRecord,[string]$CaseDirectory,[string]$Fixture) {
    $caseFailures=[Collections.Generic.List[string]]::new()
    $native=$null
    $CaseRecord.status='INVALID_OR_INCOMPLETE'
    $CaseRecord.started_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    try {
        Assert-NoReparseAncestry $Fixture
        Assert-Lab (-not (Test-Path -LiteralPath $Fixture)) 'Entry fixture must be fresh.'
        $imageNow=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
        Assert-Lab ($imageNow.sha256 -ceq $binaryBefore.sha256 -and $imageNow.file_id -ceq $binaryBefore.file_id) 'Entry image changed before invocation.'
        $CaseRecord.native_attempted=$true
        $native=Invoke-BoundedProcess $binary @('--entry-lab',$Fixture,$CaseDirectory,'entry',$ExpectedSourceSha) $buildRoot $NativeTimeoutSeconds $NativeByteBudget
        $CaseRecord.native_exit_code=$native.exit_code
        $CaseRecord.controller_termination_verified=$native.termination_verified
        Save-Capture $CaseDirectory 'native' $native
        try {
            Assert-Capture $native 'entry native'
            Assert-Lab ($native.exit_code -eq 0 -and $native.stderr_bytes -eq 0) 'Entry native observation failed or emitted diagnostics.'
        } catch {$caseFailures.Add($_.Exception.Message)}
        # Never launch a parser while termination of the native controller is unknown.
        if($native.termination_verified){
            $validation=Invoke-BoundedProcess $python @('-B','-m','continuityos.h3.entry_probe','--log',(Join-Path $CaseDirectory 'native.stdout.log'),'--source',$ExpectedSourceSha,'--image',$binaryBefore.sha256) $repo 15 131072
            Save-Capture $CaseDirectory 'validation' $validation
            Assert-Capture $validation 'entry trace validator'
            $parsed=ConvertFrom-Json -InputObject $validation.stdout -AsHashtable
            Write-Receipt (Join-Path $CaseDirectory 'validation.json') $parsed
            $CaseRecord.trace_status=$parsed.status
            $CaseRecord.marker_count=$parsed.marker_count
            $CaseRecord.observations=$parsed.observations
            Assert-Lab ($validation.exit_code -eq 0 -and $parsed.status -ceq 'OBSERVATION_COMPLETE') 'Entry observation is invalid or incomplete.'
            Assert-Lab ($parsed.case -ceq 'entry' -and $parsed.source_sha -ceq $ExpectedSourceSha -and $parsed.image_sha256 -ceq $binaryBefore.sha256 -and $parsed.raw_sha256 -ceq $native.stdout_sha256) 'Entry validator context/raw binding differs.'
            Assert-Lab ($parsed.actor_count -eq 2 -and $parsed.cleanup_complete -is [bool] -and $parsed.cleanup_complete) 'Entry actor count or cleanup differs.'
            Assert-Lab ($parsed.runtime_admission -ceq 'HOLD' -and $parsed.production_can_execute -is [bool] -and -not $parsed.production_can_execute -and $parsed.root_cause -ceq 'UNKNOWN') 'Entry validator exceeded its authority.'
            Assert-Lab ($parsed.nonce -cmatch '^[0-9a-f]{32}$' -and $caseNonces.Add($parsed.nonce)) 'Entry nonce missing or repeated.'
            $CaseRecord.nonce=$parsed.nonce
        } else {$caseFailures.Add('Native controller termination unconfirmed; validation not started.')}
    } catch {$caseFailures.Add($_.Exception.Message)}
    finally {
        # This mode never runs the worker I/O or cooperative acknowledgment protocol.
        try {
            foreach($name in $reportNames){
                Assert-Lab (-not(Test-Path -LiteralPath (Join-Path $CaseDirectory $name))) 'Unexpected C12 worker report in entry-only mode.'
            }
            Assert-NoReparseAncestry $Fixture
            $CaseRecord.fixture_absent_after=-not(Test-Path -LiteralPath $Fixture)
            Assert-Lab $CaseRecord.fixture_absent_after 'Entry native fixture remains.'
        } catch {$caseFailures.Add($_.Exception.Message)}
        $CaseRecord.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
        $CaseRecord.failures=@($caseFailures.ToArray())
        if($caseFailures.Count -eq 0){$CaseRecord.status='C14_ENTRY_CASE_COMPLETE'}
        Write-Receipt (Join-Path $CaseDirectory 'case.json') $CaseRecord
    }
}

function Invoke-PreCrtProbeCase($CaseRecord,[string]$CaseDirectory,[string]$Fixture) {
    $caseFailures=[Collections.Generic.List[string]]::new()
    $native=$null
    $CaseRecord.status='INVALID_OR_INCOMPLETE'
    $CaseRecord.started_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    try {
        Assert-NoReparseAncestry $Fixture
        Assert-Lab (-not (Test-Path -LiteralPath $Fixture)) 'Pre-CRT fixture must be fresh.'
        $controllerNow=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
        $precrtNow=Get-FileEvidence $precrtBinary 'h3_task_lifecycle_precrt.exe'
        Assert-Lab ($controllerNow.sha256 -ceq $binaryBefore.sha256 -and $controllerNow.file_id -ceq $binaryBefore.file_id) 'Controller image changed before pre-CRT invocation.'
        Assert-Lab ($precrtNow.sha256 -ceq $precrtBefore.sha256 -and $precrtNow.file_id -ceq $precrtBefore.file_id) 'Pre-CRT image changed before invocation.'
        $CaseRecord.native_attempted=$true
        $native=Invoke-BoundedProcess $binary @('--precrt-lab',$Fixture,$CaseDirectory,$precrtBinary,'precrt',$ExpectedSourceSha) $buildRoot $NativeTimeoutSeconds $NativeByteBudget
        $CaseRecord.native_exit_code=$native.exit_code
        $CaseRecord.controller_termination_verified=$native.termination_verified
        Save-Capture $CaseDirectory 'native' $native
        try {
            Assert-Capture $native 'pre-CRT native'
            Assert-Lab ($native.exit_code -eq 0 -and $native.stderr_bytes -eq 0) 'Pre-CRT native observation failed or emitted diagnostics.'
        } catch {$caseFailures.Add($_.Exception.Message)}
        if($native.termination_verified){
            $validation=Invoke-BoundedProcess $python @('-B','-m','continuityos.h3.precrt_probe','--log',(Join-Path $CaseDirectory 'native.stdout.log'),'--source',$ExpectedSourceSha,'--controller',$binaryBefore.sha256,'--image',$precrtBefore.sha256) $repo 15 131072
            Save-Capture $CaseDirectory 'validation' $validation
            Assert-Capture $validation 'pre-CRT trace validator'
            $parsed=ConvertFrom-Json -InputObject $validation.stdout -AsHashtable
            Write-Receipt (Join-Path $CaseDirectory 'validation.json') $parsed
            $CaseRecord.trace_status=$parsed.status
            $CaseRecord.marker_count=$parsed.marker_count
            $CaseRecord.observations=$parsed.observations
            Assert-Lab ($validation.exit_code -eq 0 -and $parsed.status -ceq 'OBSERVATION_COMPLETE') 'Pre-CRT observation is invalid or incomplete.'
            Assert-Lab ($parsed.case -ceq 'precrt' -and $parsed.source_sha -ceq $ExpectedSourceSha -and $parsed.controller_image_sha256 -ceq $binaryBefore.sha256 -and $parsed.image_sha256 -ceq $precrtBefore.sha256 -and $parsed.raw_sha256 -ceq $native.stdout_sha256) 'Pre-CRT validator context/raw binding differs.'
            Assert-Lab ($parsed.actor_count -eq 2 -and $parsed.cleanup_complete -is [bool] -and $parsed.cleanup_complete) 'Pre-CRT actor count or cleanup differs.'
            Assert-Lab ($parsed.runtime_admission -ceq 'HOLD' -and $parsed.production_can_execute -is [bool] -and -not $parsed.production_can_execute -and $parsed.root_cause -ceq 'UNKNOWN') 'Pre-CRT validator exceeded its authority.'
            Assert-Lab ($parsed.nonce -cmatch '^[0-9a-f]{32}$' -and $caseNonces.Add($parsed.nonce)) 'Pre-CRT nonce missing or repeated.'
            $CaseRecord.nonce=$parsed.nonce
        } else {$caseFailures.Add('Native controller termination unconfirmed; validation not started.')}
    } catch {$caseFailures.Add($_.Exception.Message)}
    finally {
        try {
            foreach($name in $reportNames){
                Assert-Lab (-not(Test-Path -LiteralPath (Join-Path $CaseDirectory $name))) 'Unexpected C12 worker report in pre-CRT-only mode.'
            }
            Assert-NoReparseAncestry $Fixture
            $CaseRecord.fixture_absent_after=-not(Test-Path -LiteralPath $Fixture)
            Assert-Lab $CaseRecord.fixture_absent_after 'Pre-CRT native fixture remains.'
        } catch {$caseFailures.Add($_.Exception.Message)}
        $CaseRecord.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
        $CaseRecord.failures=@($caseFailures.ToArray())
        if($caseFailures.Count -eq 0){$CaseRecord.status='C15_PRECRT_CASE_COMPLETE'}
        Write-Receipt (Join-Path $CaseDirectory 'case.json') $CaseRecord
    }
}

function Invoke-ApplicationEventDiagnostics {
    $diagnosticFailures=[Collections.Generic.List[string]]::new()
    $diagnostics.image_sha256=$record.image_sha256
    try {
        $attempted=@($caseRecords | Where-Object {$_.native_attempted})
        if(@($attempted | Where-Object {$_.controller_termination_verified -isnot [bool] -or -not $_.controller_termination_verified}).Count -gt 0){
            $diagnostics.reason='NATIVE_CONTROLLER_TERMINATION_UNCONFIRMED'
            return
        }
        if(-not $record.git_clean_before -or $sourceInputs.Count -ne $sourcePaths.Count -or $null -eq $python -or $null -eq $binaryBefore){
            $diagnostics.reason='PRIMARY_PREFLIGHT_INCOMPLETE'
            return
        }
        if($attempted.Count -eq 0){$diagnostics.reason='NO_NATIVE_INVOCATION';return}
        Assert-Lab (Test-Path -LiteralPath (Join-Path $evidenceRoot 'source-files.json') -PathType Leaf) 'C13 source inventory absent.'
        # Retain the exact mutable run state consumed by prepare before final checks update run.json.
        $record.failures=@($failures.ToArray())
        Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
        [IO.File]::Copy((Join-Path $evidenceRoot 'run.json'),(Join-Path $evidenceRoot 'event-run.json'),$false)
        $arguments=@('-B','-m','continuityos.h3.application_event_evidence','prepare',
            '--evidence-root',$evidenceRoot,'--source',$ExpectedSourceSha,'--image',$binaryBefore.sha256,'--run-id',$env:GITHUB_RUN_ID)
        $prepared=Invoke-BoundedProcess $python $arguments $repo 15 65536
        Save-Capture $evidenceRoot 'event-prepare' $prepared
        $diagnostics.capture_bindings+=Get-FileEvidence (Join-Path $evidenceRoot 'event-prepare-command.json') 'event-prepare-command.json' 65536
        [IO.File]::Copy((Join-Path $evidenceRoot 'event-prepare.stdout.log'),(Join-Path $evidenceRoot 'actors.json'),$false)
        if($prepared.exit_code -eq 2){$diagnostics.status='INVALID';$diagnostics.reason='ACTOR_PREPARATION_INVALID'}
        Assert-Capture $prepared 'event actor preparation'
        $actors=ConvertFrom-Json -InputObject $prepared.stdout -AsHashtable
        $diagnostics.prepare_status=$actors.status
        $diagnostics.actor_count=@($actors.actors).Count
        Assert-Lab ($actors.schema -ceq 'continuityos.h3.application-event-actors/v1') 'C13 actor schema differs.'
        Assert-Lab ($actors.source_sha -ceq $ExpectedSourceSha -and $actors.image_sha256 -ceq $binaryBefore.sha256 -and $actors.run_id -ceq $env:GITHUB_RUN_ID) 'C13 actor context differs.'
        Assert-Lab ($actors.may_collect -is [bool]) 'C13 collection admission is not a boolean.'
        if($prepared.exit_code -eq 1 -and $actors.status -ceq 'INELIGIBLE' -and -not $actors.may_collect){
            $diagnostics.reason='NO_ELIGIBLE_ACTORS';return
        }
        if($prepared.exit_code -ne 0){$diagnostics.status='INVALID';$diagnostics.reason='ACTOR_PREPARATION_INVALID'}
        Assert-Lab ($prepared.exit_code -eq 0 -and $actors.status -cin @('READY','PARTIAL') -and $actors.may_collect) 'C13 actor preparation failed.'
        Assert-Lab ($diagnostics.actor_count -ge 1 -and $diagnostics.actor_count -le 6) 'C13 actor count differs.'
        Assert-Lab ($actors.status -cne 'READY' -or $diagnostics.actor_count -eq 6) 'C13 READY requires all six actors.'
        $eventsDirectory=Join-Path $evidenceRoot 'application-events'
        Assert-NoReparseAncestry $eventsDirectory
        Assert-Lab (-not (Test-Path -LiteralPath $eventsDirectory)) 'Application event directory must be fresh.'
        New-Item -ItemType Directory -Path $eventsDirectory | Out-Null
        $pwsh=Join-Path $PSHOME 'pwsh.exe'
        $collectorArguments=@('-NoLogo','-NoProfile','-NonInteractive','-File',
            (Join-Path $repo 'scripts/windows/Collect-H3ApplicationEvents.ps1'),
            '-InputPath',(Join-Path $evidenceRoot 'actors.json'),'-OutputDirectory',$eventsDirectory,
            '-ExpectedSourceSha',$ExpectedSourceSha,'-ExpectedImageSha256',$binaryBefore.sha256,'-ExpectedRunId',$env:GITHUB_RUN_ID)
        $collected=Invoke-BoundedProcess $pwsh $collectorArguments $repo 30 65536
        Save-Capture $evidenceRoot 'event-collector' $collected
        $diagnostics.capture_bindings+=Get-FileEvidence (Join-Path $evidenceRoot 'event-collector-command.json') 'event-collector-command.json' 65536
        if(-not $collected.termination_verified){
            $diagnostics.status='INCOMPLETE';$diagnostics.reason='COLLECTOR_TERMINATION_UNCONFIRMED'
            $diagnosticFailures.Add('Application event collector termination was not confirmed.')
            return
        }
        try {Assert-Capture $collected 'application event collector'}
        catch {$diagnosticFailures.Add($_.Exception.Message)}
        # The offline correlator sees failed/partial collector evidence as well.
        $arguments=@('-B','-m','continuityos.h3.application_event_evidence','correlate',
            '--evidence-root',$evidenceRoot,'--source',$ExpectedSourceSha,'--image',$binaryBefore.sha256,'--run-id',$env:GITHUB_RUN_ID,
            '--input',(Join-Path $evidenceRoot 'actors.json'),'--events-directory',$eventsDirectory,
            '--collector-capture',(Join-Path $evidenceRoot 'event-collector-command.json'))
        $correlated=Invoke-BoundedProcess $python $arguments $repo 15 65536
        Save-Capture $evidenceRoot 'event-correlation' $correlated
        $diagnostics.capture_bindings+=Get-FileEvidence (Join-Path $evidenceRoot 'event-correlation-command.json') 'event-correlation-command.json' 65536
        [IO.File]::Copy((Join-Path $evidenceRoot 'event-correlation.stdout.log'),(Join-Path $evidenceRoot 'correlation.json'),$false)
        Assert-Capture $correlated 'application event correlation'
        $correlation=ConvertFrom-Json -InputObject $correlated.stdout -AsHashtable
        $diagnostics.correlation_status=$correlation.status
        $diagnostics.collection_status=$correlation.collection_status
        $diagnostics.observation=$correlation.observation
        $diagnostics.matched_actor_count=$correlation.matched_actor_count
        Assert-Lab ($correlation.schema -ceq 'continuityos.h3.application-event-correlation/v1') 'C13 correlation schema differs.'
        Assert-Lab ($correlation.source_sha -ceq $ExpectedSourceSha -and $correlation.image_sha256 -ceq $binaryBefore.sha256 -and $correlation.run_id -ceq $env:GITHUB_RUN_ID) 'C13 correlation context differs.'
        Assert-Lab ($correlation.root_cause -ceq 'UNKNOWN' -and $correlation.runtime_admission -ceq 'HOLD' -and $correlation.production_can_execute -is [bool] -and -not $correlation.production_can_execute) 'C13 authority ceiling differs.'
        if($correlated.exit_code -eq 0 -and $correlation.status -ceq 'COMPLETE' -and $collected.exit_code -eq 0 -and
            $correlation.collection_status -ceq 'COMPLETE' -and $actors.status -ceq 'READY' -and $diagnostics.actor_count -eq 6 -and $diagnosticFailures.Count -eq 0){
            $diagnostics.status='COMPLETE';$diagnostics.reason=$null
        } elseif($correlated.exit_code -eq 2 -or $correlation.status -ceq 'INVALID'){
            $diagnostics.status='INVALID';$diagnostics.reason='CORRELATION_INVALID'
        } else {
            $diagnostics.status='INCOMPLETE';$diagnostics.reason=if($actors.status -ceq 'PARTIAL'){'ACTOR_INVENTORY_PARTIAL'}else{'CORRELATION_INCOMPLETE'}
        }
    } catch {
        $diagnosticFailures.Add($_.Exception.Message)
        if($diagnostics.status -cne 'INVALID'){$diagnostics.status='INCOMPLETE';$diagnostics.reason='DIAGNOSTIC_PIPELINE_FAILED'}
    } finally {
        $diagnostics.failures=@($diagnosticFailures.ToArray())
        Write-Receipt (Join-Path $evidenceRoot 'application-event-diagnostics.json') $diagnostics
    }
}

# Refuse owner-machine execution before creating any output or fixture.
Assert-Lab ($IsWindows -and [IntPtr]::Size -eq 8 -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64') 'Windows x64 CI is required.'
Assert-Lab ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:GITHUB_RUN_ID -cmatch '^[0-9]+$' -and $env:GITHUB_RUN_ATTEMPT -ceq '1') 'Only the first attempt of a disposable GitHub-hosted run is allowed.'
Assert-Lab ($env:ImageOS -ceq 'win22') 'This lab is limited to the Windows2022 runner image.'
Assert-Lab ([bool]$env:RUNNER_TEMP -and [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) 'RUNNER_TEMP must be an absolute path.'
$ExpectedSourceSha=$ExpectedSourceSha.ToLowerInvariant()
$runnerTemp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
if(-not $OutputRoot){$OutputRoot=Join-Path $runnerTemp 'h3-task-lifecycle'}
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Assert-Lab ($OutputRoot.StartsWith($runnerTemp+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'Output must be strictly beneath RUNNER_TEMP.'
Assert-Lab (-not $OutputRoot.StartsWith($repo+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($OutputRoot,$repo,[StringComparison]::OrdinalIgnoreCase)) 'Output must be outside the source repository.'
Assert-NoReparseAncestry $OutputRoot
Assert-Lab (-not (Test-Path -LiteralPath $OutputRoot)) 'Diagnostic output root must be fresh.'
Assert-Lab (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($OutputRoot)) -PathType Container) 'Output parent must already exist.'
Initialize-TaskLifecycleRuntime
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $controllerSid=[Security.Principal.SecurityIdentifier]::new($identity.User.Value)
    Assert-Lab ($controllerSid.Value -cne 'S-1-5-18') 'A per-user runner identity is required.'
} finally {$identity.Dispose()}
New-Item -ItemType Directory -Path $OutputRoot | Out-Null
Set-ProtectedDirectory $OutputRoot $controllerSid
$protectedBefore=Read-ProtectedDirectory $OutputRoot $controllerSid
$evidenceRoot=Join-Path $OutputRoot 'evidence'
$buildRoot=Join-Path $OutputRoot 'build'
New-Item -ItemType Directory -Path $evidenceRoot,$buildRoot | Out-Null
$wrapperNonce=[Guid]::NewGuid().ToString('N')
$caseRecords=@()
foreach($case in $cases) {
    $caseDirectory=Join-Path $evidenceRoot "cases/$case"
    New-Item -ItemType Directory -Path $caseDirectory -Force | Out-Null
    $caseRecords += [ordered]@{
        schema='continuityos.h3.task-lifecycle-case/v1';case=$case;status='NOT_RUN';failures=@()
        started_at_utc=$null;finished_at_utc=$null;native_attempted=$false
        native_exit_code=$null;controller_termination_verified=$null;trace_status=$null
        nonce=$null;retained_report_hashes_match=$false;retained_report_frames_match=$false;fixture_absent_after=$null
        scope='TASK_ONLY';runtime_admission='HOLD';production_can_execute=$false
    }
}
if($EntryProbe){
    $caseRecords[0].schema='continuityos.h3.entry-probe-case/v1'
    $caseRecords[0]['marker_count']=0
    $caseRecords[0]['observations']=@()
    $caseRecords[0]['lifecycle_status']='NOT_EVALUATED'
}
if($PreCrtProbe){
    $caseRecords[0].schema='continuityos.h3.precrt-probe-case/v1'
    $caseRecords[0]['marker_count']=0
    $caseRecords[0]['observations']=@()
    $caseRecords[0]['c14_entry_result']='ENTRY_NOT_OBSERVED_BOTH'
    $caseRecords[0]['lifecycle_status']='NOT_EVALUATED'
}
$record=[ordered]@{
    schema='continuityos.h3.task-lifecycle-run/v1';started_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    expected_source_sha=$ExpectedSourceSha;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT
    wrapper_nonce=$wrapperNonce
    workflow_ref=$env:GITHUB_WORKFLOW_REF;workflow_sha=$env:GITHUB_WORKFLOW_SHA
    runner_environment=$env:RUNNER_ENVIRONMENT;runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH
    image_os=$env:ImageOS;image_version=$env:ImageVersion;powershell_version=$PSVersionTable.PSVersion.ToString()
    status='INVALID_OR_INCOMPLETE';git_head=$null;git_tree=$null;git_clean_before=$false;source_stable=$false
    capture_fixtures=$null;image_sha256=$null;cases=$caseRecords;failures=@()
    scope='TASK_ONLY';runtime_admission='HOLD';production_can_execute=$false
    full_c11_lifecycle='NOT_EVALUATED';persistent_profile_acceptance='NOT_ESTABLISHED';c10_cleanup=$false;scm_connect5='UNRESOLVED'
    production_c0='HOLD';full_r7b1='HOLD';t11='HOLD';t12='HOLD';t40='HOLD';l37='PARKED'
    lab_execution_authority='AUTHORIZED_DISPOSABLE_CI';production_execution_authority='NONE'
}
if($EntryProbe){
    $record.schema='continuityos.h3.entry-probe-run/v1'
    $record['mode']='EntryProbe'
    $record['marker_exit_code']=49473
    $record['wait_budget_ms']=6000
    $record['lifecycle_status']='NOT_EVALUATED'
    $record['root_cause']='UNKNOWN'
}
if($PreCrtProbe){
    $record.schema='continuityos.h3.precrt-probe-run/v1'
    $record['mode']='PreCrtProbe'
    $record['marker_exit_code']=49474
    $record['wait_budget_ms']=6000
    $record['custom_entrypoint']='h3_precrt_entry'
    $record['crt_startup_bypassed']=$true
    $record['c14_entry_result']='ENTRY_NOT_OBSERVED_BOTH'
    $record['controller_image_sha256']=$null
    $record['precrt_image_sha256']=$null
    $record['import_dll_sets_match']=$false
    $record['lifecycle_status']='NOT_EVALUATED'
    $record['root_cause']='UNKNOWN'
}
$failures=[Collections.Generic.List[string]]::new()
$sourceInputs=@(); $binary=$null; $binaryBefore=$null; $precrtBinary=$null; $precrtBefore=$null; $python=$null; $mayStartNext=$true
$caseNonces=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$diagnostics=[ordered]@{
    schema='continuityos.h3.application-event-diagnostics/v1';status='NOT_RUN';reason='NOT_ATTEMPTED'
    source_sha=$ExpectedSourceSha;image_sha256=$null;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT
    prepare_status=$null;collection_status=$null;correlation_status=$null;observation='UNDETERMINED'
    actor_count=0;matched_actor_count=0;capture_bindings=@();failures=@()
    root_cause='UNKNOWN';runtime_admission='HOLD';production_can_execute=$false
}
Write-Receipt (Join-Path $evidenceRoot 'protected-output.json') $protectedBefore
Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
Write-Receipt (Join-Path $evidenceRoot 'application-event-diagnostics.json') $diagnostics
try {
    $record.git_head=Read-Git @('rev-parse','HEAD')
    $record.git_tree=Read-Git @('rev-parse','HEAD^{tree}')
    Assert-Lab ($record.git_head -ceq $ExpectedSourceSha -and -not (Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Exact clean committed source is required.'
    $record.git_clean_before=$true
    foreach($relative in $sourcePaths) {
        [void](Read-Git @('ls-files','--error-unmatch','--',$relative))
        $sourceInputs+=Get-FileEvidence (Join-Path $repo $relative) $relative
    }
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $sourceInputs
    $python=(Get-Command 'python.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    Write-Receipt (Join-Path $evidenceRoot 'validator-runtime.json') (Get-FileEvidence $python 'python.exe')
    if(-not $ProbeMode){
        # C13's actor binding deliberately accepts only reviewed native byte profiles.
        # Reject an unsupported image before compiling or creating any worker pair.
        $nativeSource=@($sourceInputs | Where-Object {$_.name -ceq 'native/windows/h3_task_lifecycle.c'})
        Assert-Lab ($nativeSource.Count -eq 1) 'Native source identity is ambiguous.'
        $profileCheck=Invoke-BoundedProcess $python @('-B','-c','import sys; from continuityos.h3.application_event_evidence import NATIVE_PROFILES; sys.exit(0 if (int(sys.argv[1]), sys.argv[2]) in NATIVE_PROFILES else 1)',[string]$nativeSource[0].bytes,$nativeSource[0].sha256) $repo 15 4096
        Save-Capture $evidenceRoot 'lifecycle-source-profile' $profileCheck
        Assert-Capture $profileCheck 'lifecycle source profile'
        Assert-Lab ($profileCheck.exit_code -eq 0) 'Lifecycle/C13 diagnostics are not qualified for these native bytes; use the reviewed EntryProbe mode.'
    }
    $record.capture_fixtures=Assert-CaptureFixtures
    $binary=Build-TaskLifecycle $buildRoot
    $binaryBefore=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
    $record.image_sha256=$binaryBefore.sha256
    if($PreCrtProbe){
        Assert-Lab ([bool]$precrtBinary) 'Pre-CRT image path was not returned by the build.'
        $precrtBefore=Get-FileEvidence $precrtBinary 'h3_task_lifecycle_precrt.exe'
        $record.controller_image_sha256=$binaryBefore.sha256
        $record.precrt_image_sha256=$precrtBefore.sha256
        $precrtReceipt=Get-Content -LiteralPath (Join-Path $evidenceRoot 'precrt-image.json') -Raw | ConvertFrom-Json
        Assert-Lab ($precrtReceipt.import_dll_sets_match -is [bool] -and $precrtReceipt.import_dll_sets_match) 'Pre-CRT import DLL relation was not verified.'
        $record.import_dll_sets_match=$true
    }
    foreach($caseRecord in $caseRecords) {
        $case=$caseRecord.case
        $caseDirectory=Join-Path $evidenceRoot "cases/$case"
        $fixture=Join-Path $runnerTemp "cos-h3-c12-fixture-$wrapperNonce-$case"
        if($PreCrtProbe){
            Invoke-PreCrtProbeCase $caseRecord $caseDirectory $fixture
            continue
        }
        if($EntryProbe){
            Invoke-EntryProbeCase $caseRecord $caseDirectory $fixture
            continue
        }
        if(-not $mayStartNext) {$caseRecord.failures=@('Previous controller termination unconfirmed.'); continue}
        $caseRecord.status='INVALID_OR_INCOMPLETE'
        $caseRecord.started_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
        $caseFailures=[Collections.Generic.List[string]]::new()
        $native=$null; $validation=$null; $reportManifest=$null
        try {
            Assert-NoReparseAncestry $fixture
            Assert-Lab (-not (Test-Path -LiteralPath $fixture)) 'Native fixture must be fresh.'
            $imageNow=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
            Assert-Lab ($imageNow.sha256 -ceq $binaryBefore.sha256 -and $imageNow.file_id -ceq $binaryBefore.file_id) 'Compiled image changed before native invocation.'
            $caseRecord.native_attempted=$true
            $mayStartNext=$false
            $native=Invoke-BoundedProcess $binary @('--lab',$fixture,$caseDirectory,$case,$ExpectedSourceSha) $buildRoot $NativeTimeoutSeconds $NativeByteBudget
            $caseRecord.native_exit_code=$native.exit_code
            $caseRecord.controller_termination_verified=$native.termination_verified
            $mayStartNext=$native.termination_verified
            Save-Capture $caseDirectory 'native' $native
            try {Assert-Capture $native 'native'; Assert-Lab ($native.exit_code -eq 0) 'Native returned failure.'}
            catch {$caseFailures.Add($_.Exception.Message)}
            # A failing/partial native stream still receives an independent parser receipt.
            $validation=Invoke-BoundedProcess $python @('-B','-m','continuityos.h3.task_lifecycle_lab','--log',(Join-Path $caseDirectory 'native.stdout.log'),'--case',$case,'--source',$ExpectedSourceSha,'--image',$binaryBefore.sha256) $repo 15 131072
            Save-Capture $caseDirectory 'validation' $validation
            try {
                Assert-Capture $validation 'trace validator'
                $parsed=ConvertFrom-Json -InputObject $validation.stdout -AsHashtable
                Write-Receipt (Join-Path $caseDirectory 'validation.json') $parsed
                $caseRecord.trace_status=$parsed.status
                Assert-Lab ($validation.exit_code -eq 0 -and $parsed.status -ceq 'TRACE_COMPLETE') 'Raw trace did not validate as TRACE_COMPLETE.'
                Assert-Lab ($parsed.case -ceq $case -and $parsed.source_sha -ceq $ExpectedSourceSha -and $parsed.image_sha256 -ceq $binaryBefore.sha256 -and $parsed.raw_sha256 -ceq $native.stdout_sha256) 'Validator context/raw binding differs.'
                Assert-Lab ($parsed.runtime_admission -ceq 'HOLD' -and $parsed.production_can_execute -is [bool] -and -not $parsed.production_can_execute) 'Validator authority ceiling differs.'
                Assert-Lab ($parsed.nonce -cmatch '^[0-9a-f]{32}$' -and $caseNonces.Add($parsed.nonce)) 'Suite nonce missing or repeated.'
                $caseRecord.nonce=$parsed.nonce
            } catch {$caseFailures.Add($_.Exception.Message)}
        } catch {$caseFailures.Add($_.Exception.Message)}
        finally {
            try {
                $reportManifest=Measure-BinaryReports $caseDirectory $case
                foreach($problem in $reportManifest.problems) {$caseFailures.Add([string]$problem)}
                if($null -ne $native -and $caseRecord.trace_status -ceq 'TRACE_COMPLETE') {
                    try {Assert-BinaryReportBindings $caseDirectory $case $native.stdout $reportManifest}
                    catch {$caseFailures.Add($_.Exception.Message)}
                }
                $caseRecord.retained_report_hashes_match=$reportManifest.probe_hashes_match
                $caseRecord.retained_report_frames_match=$reportManifest.frame_bindings_verified
                Write-Receipt (Join-Path $caseDirectory 'binary-reports.json') $reportManifest
                Assert-Lab $reportManifest.probe_hashes_match 'Retained binary probe hashes were not verified.'
            } catch {$caseFailures.Add($_.Exception.Message)}
            # No guessed cleanup or wrapper recovery: preserve any failed fixture.
            try {
                Assert-NoReparseAncestry $fixture
                $caseRecord.fixture_absent_after=-not (Test-Path -LiteralPath $fixture)
                Assert-Lab $caseRecord.fixture_absent_after 'Native fixture remains after the case.'
            } catch {$caseFailures.Add($_.Exception.Message)}
            $caseRecord.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
            $caseRecord.failures=@($caseFailures.ToArray())
            if($caseFailures.Count -eq 0){$caseRecord.status='C12_TASK_CASE_PASS'}
            Write-Receipt (Join-Path $caseDirectory 'case.json') $caseRecord
        }
    }
} catch {$failures.Add($_.Exception.Message)}
finally {
    try {
        if($ProbeMode){
            $diagnostics.status='NOT_RUN';$diagnostics.reason=if($PreCrtProbe){'C15_PRECRT_ONLY_SCOPE'}else{'C14_ENTRY_ONLY_SCOPE'}
            Write-Receipt (Join-Path $evidenceRoot 'application-event-diagnostics.json') $diagnostics
        }else{Invoke-ApplicationEventDiagnostics}
    }
    catch {
        $diagnostics.status='INCOMPLETE';$diagnostics.reason='PIPELINE_FINALIZATION_FAILED'
        $diagnostics.failures+=@('Diagnostic receipt finalization failed.')
        Write-Output 'C13 diagnostics: PIPELINE_FINALIZATION_FAILED; primary final checks continue.'
    }
    try {
        Assert-Lab ($record.git_clean_before -and (Read-Git @('rev-parse','HEAD')) -ceq $ExpectedSourceSha -and -not (Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Source checkout changed during the lab.'
        foreach($source in $sourceInputs) {
            $after=Get-FileEvidence (Join-Path $repo $source.name) $source.name
            Assert-Lab ($source.sha256 -ceq $after.sha256 -and $source.file_id -ceq $after.file_id) 'Source file changed during the lab.'
        }
        Assert-Lab ($sourceInputs.Count -eq $sourcePaths.Count) 'Source inventory incomplete.'
        if($null -ne $binaryBefore) {
            $afterImage=Get-FileEvidence $binary 'h3_task_lifecycle.exe'
            Assert-Lab ($binaryBefore.sha256 -ceq $afterImage.sha256 -and $binaryBefore.file_id -ceq $afterImage.file_id) 'Compiled image changed during the lab.'
        }
        if($null -ne $precrtBefore) {
            $afterPreCrt=Get-FileEvidence $precrtBinary 'h3_task_lifecycle_precrt.exe'
            Assert-Lab ($precrtBefore.sha256 -ceq $afterPreCrt.sha256 -and $precrtBefore.file_id -ceq $afterPreCrt.file_id) 'Pre-CRT image changed during the lab.'
        }
        $protectedAfter=Read-ProtectedDirectory $OutputRoot $controllerSid
        Assert-Lab ($protectedBefore.file_id -ceq $protectedAfter.file_id -and $protectedBefore.security_sha256 -ceq $protectedAfter.security_sha256) 'Protected output changed identity or policy.'
        $record.source_stable=$true
    } catch {$failures.Add($_.Exception.Message)}
    $expectedCaseStatus=if($PreCrtProbe){'C15_PRECRT_CASE_COMPLETE'}elseif($EntryProbe){'C14_ENTRY_CASE_COMPLETE'}else{'C12_TASK_CASE_PASS'}
    foreach($caseRecord in $caseRecords) {
        if($caseRecord.status -cne $expectedCaseStatus) {$failures.Add("Case $($caseRecord.case): $($caseRecord.status)")}
        Write-Receipt (Join-Path $evidenceRoot "cases/$($caseRecord.case)/case.json") $caseRecord
    }
    $record.failures=@($failures.ToArray())
    $record['finished_at_utc']=[DateTimeOffset]::UtcNow.ToString('o')
    if($failures.Count -eq 0 -and $record.source_stable -and $caseNonces.Count -eq $cases.Count -and $record.capture_fixtures.status -ceq 'PASS') {
        $record.status=if($PreCrtProbe){'C15_PRECRT_LAB_COMPLETE'}elseif($EntryProbe){'C14_ENTRY_LAB_COMPLETE'}else{'C12_TASK_LAB_PASS'}
    }
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
}
Write-Output "$Mode result: $($record.status); runtime_admission=HOLD; production_can_execute=false"
foreach($caseRecord in $caseRecords) {Write-Output "$($caseRecord.case): $($caseRecord.status)"}
Write-Output "C13 Application event diagnostics: $($diagnostics.status); observation=$($diagnostics.observation); root_cause=UNKNOWN; runtime_admission=HOLD; production_can_execute=false"
if($PreCrtProbe){
    Write-Output "C15 pre-CRT marker count: $($caseRecords[0].marker_count)/2; C14 entry absent; lifecycle NOT_EVALUATED; root_cause UNKNOWN"
    if($record.status -cne 'C15_PRECRT_LAB_COMPLETE'){exit 1}
    exit 0
}
if($EntryProbe){
    Write-Output "C14 marker count: $($caseRecords[0].marker_count)/2; lifecycle NOT_EVALUATED; root_cause UNKNOWN"
    if($record.status -cne 'C14_ENTRY_LAB_COMPLETE'){exit 1}
    exit 0
}
if($record.status -cne 'C12_TASK_LAB_PASS'){exit 1}
if($diagnostics.status -cne 'COMPLETE'){exit 1}
exit 0
