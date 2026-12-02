#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSourceSha,
    [string]$OutputRoot=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
# C16 positive controls only. No AppContainer pair, no production admission.
# Bounded capture and protected-directory helpers copied from C15 552526b.
# Original-handle identity fields are added only for positive-control capture.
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
    public bool OriginalHandle;
    public string CreationBefore, CreationAfter;
    public uint? WaitResult;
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
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process,out long creation,out long exit,out long kernel,out long user);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process,out uint code);
    public static H3TLCapture Run(string executable,string[] arguments,string directory,int seconds,int limit,bool bindOriginalHandle) {
        var r=new H3TLCapture();
        var state=new CaptureState(limit);
        var watch=Stopwatch.StartNew();
        Task<byte[]> stdout=null,stderr=null;
        bool terminationWaitUsed=false;
        SafeProcessHandle original=null;
        long creationBefore=0;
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
                if(bindOriginalHandle) {
                    original=p.SafeHandle;
                    long exitTime,kernel,user;
                    if(original.IsInvalid || !GetProcessTimes(original,out creationBefore,out exitTime,out kernel,out user) || creationBefore==0)
                        throw new InvalidOperationException("Original process creation time unavailable.");
                    r.CreationBefore=creationBefore.ToString("x16");
                }
                stdout=Pump(p.StandardOutput.BaseStream,p,state);
                stderr=Pump(p.StandardError.BaseStream,p,state);
                r.TimedOut=!p.WaitForExit(checked(seconds*1000));
                if(r.TimedOut) Stop(p);
                if(!p.HasExited) { terminationWaitUsed=true; p.WaitForExit(5000); }
                if(!p.HasExited) throw new InvalidOperationException("Termination unconfirmed.");
                r.TerminationVerified=true;
                r.TerminationObservedUtc=DateTimeOffset.UtcNow.ToString("o");
                r.ExitCode=p.ExitCode;
                if(bindOriginalHandle) {
                    long creationAfter,exitTime,kernel,user;
                    uint nativeExit;
                    r.WaitResult=WaitForSingleObject(original,0);
                    if(r.WaitResult!=0 || !GetProcessTimes(original,out creationAfter,out exitTime,out kernel,out user)
                        || creationAfter!=creationBefore || !GetExitCodeProcess(original,out nativeExit) || nativeExit!=(uint)r.ExitCode.Value)
                        throw new InvalidOperationException("Original process identity/exit binding failed.");
                    r.CreationAfter=creationAfter.ToString("x16");
                    r.OriginalHandle=true;
                }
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
          [int]$TimeoutSeconds,[int]$MaxOutputBytes=1048576,[switch]$BindOriginalHandle)
    $result=[H3TLRuntime]::Run($Executable,$Arguments,$WorkingDirectory,$TimeoutSeconds,$MaxOutputBytes,[bool]$BindOriginalHandle)
    $strictUtf8=[Text.UTF8Encoding]::new($false,$true)
    $stdout=$null; $stderr=$null; $decoding=$true
    try {$stdout=$strictUtf8.GetString($result.Stdout); $stderr=$strictUtf8.GetString($result.Stderr)}
    catch {$decoding=$false}
    return [ordered]@{
        executable=$Executable; arguments=$Arguments; working_directory=$WorkingDirectory
        started=$result.Started; pid=$result.Pid; timeout_seconds=$TimeoutSeconds
        original_handle=$result.OriginalHandle; creation_before=$result.CreationBefore; creation_after=$result.CreationAfter; wait_result=$result.WaitResult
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
    $identity=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command','exit 49473') $repo 10 4096 -BindOriginalHandle
    Save-Capture $evidenceRoot 'capture-identity' $identity
    Assert-Capture $identity 'original handle fixture'
    Assert-Lab ($identity.original_handle -and $identity.creation_before -ceq $identity.creation_after -and $identity.wait_result -eq 0 -and $identity.exit_code -eq 49473 -and $identity.stdout_bytes -eq 0 -and $identity.stderr_bytes -eq 0) 'Original handle fixture failed.'
    return [ordered]@{status='PASS';scope='shell capture byte/exit/overflow/timeout/original-handle fixtures only';cases=4}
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

function Build-C16([string]$BuildRoot) {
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
    $map=Join-Path $BuildRoot 'h3_task_lifecycle.map'
    $batch=Join-Path $BuildRoot 'build.cmd'
    $toolProbe=Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt=Join-Path $evidenceRoot 'toolchain.json'
    $pwsh=Join-Path $PSHOME 'pwsh.exe'
    foreach($path in @($vcvars,$source,$object,$binary,$map,$batch,$toolProbe,$toolReceipt,$pwsh)) {
        Assert-Lab ($path -notmatch '[%"!&|<>^\r\n]') 'Unsupported build path metacharacter.'
    }
    Assert-Lab (Test-Path -LiteralPath $vcvars -PathType Leaf) 'vcvars64 unavailable.'
    @'
param([string]$Output)
$ErrorActionPreference='Stop'
$directory=Split-Path -Parent (Get-Command cl.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$tools=@(foreach($name in @('cl.exe','link.exe','dumpbin.exe')){
    $path=Join-Path $directory $name
    $item=Get-Item -LiteralPath $path
    [ordered]@{name=$name;path=$path;file_version=$item.VersionInfo.FileVersion;sha256=(Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()}
})
[ordered]@{schema='continuityos.h3.c16-toolchain/v1';tools=$tools;target_architecture=$env:VSCMD_ARG_TGT_ARCH;vc_tools_version=$env:VCToolsVersion;windows_sdk_version=$env:WindowsSDKVersion} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Output -Encoding utf8NoBOM
'@ | Set-Content -LiteralPath $toolProbe -Encoding utf8NoBOM
    @"
@echo off
setlocal DisableDelayedExpansion
call "$vcvars"
if errorlevel 1 exit /b %errorlevel%
"$pwsh" -NoLogo -NoProfile -NonInteractive -File "$toolProbe" -Output "$toolReceipt"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /MT /TC /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /Fo"$object" /Fe"$binary" "$source" /link /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /INCLUDE:h3_precrt_entry /OPT:NOICF /MAP:"$map" /DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib delayimp.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled=Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot 120
    Save-Capture $evidenceRoot 'compile' $compiled
    Assert-Capture $compiled 'C16 compile'
    Assert-Lab ($compiled.exit_code -eq 0) 'C16 single link failed.'
    $toolchain=Get-Content -LiteralPath $toolReceipt -Raw|ConvertFrom-Json
    Assert-Lab ($toolchain.target_architecture -ceq 'x64') 'Compiler target must be x64.'
    $normal=Get-FileEvidence $binary 'h3_task_lifecycle.exe' 16777216
    $mapInfo=Get-FileEvidence $map 'h3_task_lifecycle.map' 2097152
    $objectInfo=Get-FileEvidence $object 'h3_task_lifecycle.obj'
    Assert-Lab ((Get-AuthenticodeSignature -LiteralPath $binary).Status -eq 'NotSigned') 'Only unsigned lab images are allowed.'
    Copy-Item -LiteralPath $map -Destination (Join-Path $evidenceRoot 'linker.map')
    Copy-Item -LiteralPath $batch -Destination (Join-Path $evidenceRoot 'build.cmd')
    Assert-Lab ((Get-FileHash -LiteralPath (Join-Path $evidenceRoot 'linker.map')).Hash.ToLowerInvariant() -ceq $mapInfo.sha256) 'Retained map differs.'
    $dumpbin=@($toolchain.tools|Where-Object {$_.name -ceq 'dumpbin.exe'})
    Assert-Lab ($dumpbin.Count -eq 1) 'Dumpbin identity missing.'
    foreach($tool in $toolchain.tools){
        Assert-Lab ((Get-FileHash -LiteralPath $tool.path).Hash.ToLowerInvariant() -ceq $tool.sha256) 'Captured tool changed.'
    }
    $headers=Invoke-BoundedProcess $dumpbin[0].path @('/HEADERS',$binary) $BuildRoot 15 262144
    Save-Capture $evidenceRoot 'normal-headers' $headers
    Assert-Capture $headers 'normal headers'
    Assert-Lab ($headers.exit_code -eq 0) 'Header inspection failed.'
    $symbols=Invoke-BoundedProcess $dumpbin[0].path @('/SYMBOLS',$object) $BuildRoot 15 1048576
    Save-Capture $evidenceRoot 'object-symbols' $symbols
    Assert-Capture $symbols 'object symbols'
    Assert-Lab ($symbols.exit_code -eq 0 -and $symbols.stdout -cmatch '(?m)\bh3_precrt_entry\b') 'Object symbol absent.'
    $disassembly=Invoke-BoundedProcess $dumpbin[0].path @('/DISASM',$binary) $BuildRoot 30 16777216
    Save-Capture $evidenceRoot 'linked-disassembly' $disassembly
    Assert-Capture $disassembly 'linked disassembly capture'
    Assert-Lab ($disassembly.exit_code -eq 0 -and $disassembly.stdout_bytes -gt 0) 'Disassembly capture failed.'
    foreach($tool in $toolchain.tools){
        Assert-Lab ((Get-FileHash -LiteralPath $tool.path).Hash.ToLowerInvariant() -ceq $tool.sha256) 'Captured tool changed during inspection.'
    }
    $pairCapture=Invoke-BoundedProcess $python @('-B','-m','continuityos.h3.c16_build_pair','prepare','--build-root',$BuildRoot,'--source',$ExpectedSourceSha,'--image-hash',$normal.sha256,'--map-hash',$mapInfo.sha256) $repo 15 32768
    Save-Capture $evidenceRoot 'pair' $pairCapture
    Assert-Capture $pairCapture 'pair preparation'
    Assert-Lab ($pairCapture.exit_code -eq 0 -and $pairCapture.stderr_bytes -eq 0) 'Pair preparation failed.'
    $pair=$pairCapture.stdout|ConvertFrom-Json
    $customPath=Join-Path $BuildRoot 'h3_task_lifecycle_precrt.exe'
    $custom=Get-FileEvidence $customPath 'h3_task_lifecycle_precrt.exe' 16777216
    Assert-Lab ($pair.status -ceq 'PAIR_PREPARED' -and $pair.source_sha -ceq $ExpectedSourceSha -and $pair.binding.map_sha256 -ceq $mapInfo.sha256 -and $pair.pair.normal_sha256 -ceq $normal.sha256 -and $pair.pair.custom_sha256 -ceq $custom.sha256 -and $normal.bytes -eq $custom.bytes -and $pair.pair.status -ceq 'ENTRY_FIELD_ONLY') 'Pair receipt binding differs.'
    Assert-Lab ((Get-AuthenticodeSignature -LiteralPath $customPath).Status -eq 'NotSigned') 'Companion must be unsigned.'
    $afterNormal=Get-FileEvidence $binary $normal.name 16777216
    $afterMap=Get-FileEvidence $map $mapInfo.name 2097152
    Assert-Lab ($afterNormal.sha256 -ceq $normal.sha256 -and $afterNormal.file_id -ceq $normal.file_id -and $afterMap.sha256 -ceq $mapInfo.sha256 -and $afterMap.file_id -ceq $mapInfo.file_id) 'Build input changed.'
    Write-Receipt (Join-Path $evidenceRoot 'pair.json') $pair
    Write-Receipt (Join-Path $evidenceRoot 'native-artifacts.json') @($normal,$custom,$objectInfo,$mapInfo)
    return [ordered]@{normal_path=$binary;custom_path=$customPath;normal=$normal;custom=$custom;map=$mapInfo;object=$objectInfo}
}

function Invoke-C16Control([string]$Role,[string]$Image,$Before,[int]$Marker) {
    $now=Get-FileEvidence $Image $Before.name 16777216
    Assert-Lab ($now.sha256 -ceq $Before.sha256 -and $now.file_id -ceq $Before.file_id) 'Control image changed before invocation.'
    $capture=Invoke-BoundedProcess $Image @('--entry-marker','c16','control','fixed') $buildRoot 10 4096 -BindOriginalHandle
    Save-Capture $evidenceRoot "control-$Role" $capture
    Assert-Capture $capture "control $Role"
    Assert-Lab ($capture.original_handle -is [bool] -and $capture.original_handle -and $capture.exit_code -eq $Marker -and $capture.wait_result -eq 0 -and $capture.stdout_bytes -eq 0 -and $capture.stderr_bytes -eq 0) "Control $Role did not reach its expected marker."
    $after=Get-FileEvidence $Image $Before.name 16777216
    Assert-Lab ($after.sha256 -ceq $Before.sha256 -and $after.file_id -ceq $Before.file_id) 'Control image changed during invocation.'
    return [ordered]@{role=$Role;image_sha256=$Before.sha256;source_sha=$ExpectedSourceSha;run_id=$env:GITHUB_RUN_ID;attempt=1;pid=$capture.pid;creation_before=$capture.creation_before;creation_after=$capture.creation_after;original_handle=$capture.original_handle;exit_code=$capture.exit_code;wait_result=$capture.wait_result;termination_verified=$capture.termination_verified;timed_out=$capture.timed_out;truncated=$capture.output_truncated;streams_complete=$capture.streams_complete;stdout_bytes=$capture.stdout_bytes;stderr_bytes=$capture.stderr_bytes}
}

# Refuse owner-machine execution before creating output or starting any process.
Assert-Lab ($IsWindows -and [IntPtr]::Size -eq 8 -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64') 'Windows x64 CI is required.'
Assert-Lab ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:GITHUB_RUN_ID -cmatch '^[1-9][0-9]{0,19}$' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:ImageOS -ceq 'win22') 'First attempt on a hosted Windows2022 runner is required.'
Assert-Lab ([bool]$env:RUNNER_TEMP -and [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) 'RUNNER_TEMP must be absolute.'
$runnerTemp=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
if(-not $OutputRoot){$OutputRoot=Join-Path $runnerTemp 'h3-matched-control-c16'}
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)
Assert-Lab ($OutputRoot.StartsWith($runnerTemp+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'Output must be beneath RUNNER_TEMP.'
Assert-Lab (-not $OutputRoot.StartsWith($repo+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($OutputRoot,$repo,[StringComparison]::OrdinalIgnoreCase)) 'Output must be outside source.'
Assert-NoReparseAncestry $OutputRoot
Assert-Lab (-not (Test-Path -LiteralPath $OutputRoot)) 'Output must be fresh.'
Assert-Lab (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($OutputRoot)) -PathType Container) 'Output parent missing.'
Initialize-TaskLifecycleRuntime
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $controllerSid=[Security.Principal.SecurityIdentifier]::new($identity.User.Value)
    Assert-Lab ($controllerSid.Value -cne 'S-1-5-18') 'Per-user runner required.'
} finally {$identity.Dispose()}
New-Item -ItemType Directory -Path $OutputRoot|Out-Null
Set-ProtectedDirectory $OutputRoot $controllerSid
$protectedBefore=Read-ProtectedDirectory $OutputRoot $controllerSid
$evidenceRoot=Join-Path $OutputRoot 'evidence'
$buildRoot=Join-Path $OutputRoot 'build'
New-Item -ItemType Directory -Path $evidenceRoot,$buildRoot|Out-Null
Write-Receipt (Join-Path $evidenceRoot 'protected-output.json') $protectedBefore
$record=[ordered]@{schema='continuityos.h3.c16-control-run/v1';status='INVALID_OR_INCOMPLETE';source_sha=$ExpectedSourceSha;git_tree=$null;run_id=$env:GITHUB_RUN_ID;attempt=1;started_at_utc=[DateTimeOffset]::UtcNow.ToString('o');source_stable=$false;capture_fixtures=$null;pair=$null;controls=@();control_validation='NOT_RUN';appcontainer='NOT_RUN';disassembly='NOT_EVALUATED';linked_disassembly_capture='NOT_RUN';root_cause='UNKNOWN';runtime_admission='HOLD';production_can_execute=$false;failures=@()}
Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
$sourcePaths=@('native/windows/h3_task_lifecycle.c','scripts/windows/Run-H3MatchedControlC16.ps1','.github/workflows/h3-matched-control-c16.yml','continuityos/h3/matched_pe_entry.py','continuityos/h3/c16_provenance.py','continuityos/h3/c16_build_pair.py','tests/test_h3_matched_pe_entry.py','tests/test_h3_c16_provenance.py','tests/test_h3_c16_build_pair.py','docs/C16_MATCHED_PE_ENTRY_20261202.md')
try {
    Assert-Lab ((Read-Git @('rev-parse','HEAD')) -ceq $ExpectedSourceSha -and -not (Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Exact clean committed source required.'
    $record.git_tree=Read-Git @('rev-parse','HEAD^{tree}')
    $sourceInputs=@(foreach($relative in $sourcePaths){
        [void](Read-Git @('ls-files','--error-unmatch','--',$relative))
        Get-FileEvidence (Join-Path $repo $relative) $relative
    })
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $sourceInputs
    $python=(Get-Command python.exe -CommandType Application -ErrorAction Stop|Select-Object -First 1).Source
    Write-Receipt (Join-Path $evidenceRoot 'validator-runtime.json') (Get-FileEvidence $python 'python.exe')
    $record.capture_fixtures=Assert-CaptureFixtures
    $pair=Build-C16 $buildRoot
    $record.linked_disassembly_capture='CAPTURED'
    $record.pair=[ordered]@{normal_sha256=$pair.normal.sha256;custom_sha256=$pair.custom.sha256;map_sha256=$pair.map.sha256}
    $record.controls+=Invoke-C16Control 'normal' $pair.normal_path $pair.normal 49473
    Write-Receipt (Join-Path $evidenceRoot 'controls.json') @($record.controls)
    $record.controls+=Invoke-C16Control 'custom' $pair.custom_path $pair.custom 49474
    Write-Receipt (Join-Path $evidenceRoot 'controls.json') @($record.controls)
    $validated=Invoke-BoundedProcess $python @('-B','-m','continuityos.h3.c16_build_pair','controls','--receipt',(Join-Path $evidenceRoot 'controls.json'),'--source',$ExpectedSourceSha,'--run-id',$env:GITHUB_RUN_ID,'--normal-hash',$pair.normal.sha256,'--custom-hash',$pair.custom.sha256) $repo 15 32768
    Save-Capture $evidenceRoot 'control-validation' $validated
    Assert-Capture $validated 'control validation'
    Assert-Lab ($validated.exit_code -eq 0 -and $validated.stderr_bytes -eq 0) 'Control validation failed.'
    $result=$validated.stdout|ConvertFrom-Json
    Assert-Lab ($result.status -ceq 'DECLARED_CONTROL_RECEIPTS_MATCH' -and $result.control_count -eq 2 -and $result.source_sha -ceq $ExpectedSourceSha -and $result.run_id -ceq $env:GITHUB_RUN_ID) 'Control validator context differs.'
    Write-Receipt (Join-Path $evidenceRoot 'control-validation.json') $result
    $record.control_validation=$result.status
    foreach($before in $sourceInputs){
        $after=Get-FileEvidence (Join-Path $repo $before.name) $before.name
        Assert-Lab ($after.sha256 -ceq $before.sha256 -and $after.file_id -ceq $before.file_id) 'Source changed.'
    }
    foreach($before in @($pair.normal,$pair.custom,$pair.map,$pair.object)){
        $after=Get-FileEvidence (Join-Path $buildRoot $before.name) $before.name
        Assert-Lab ($after.sha256 -ceq $before.sha256 -and $after.file_id -ceq $before.file_id) 'Build artifact changed.'
    }
    Assert-Lab ((Read-Git @('rev-parse','HEAD')) -ceq $ExpectedSourceSha -and -not (Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Source checkout changed.'
    $protectedAfter=Read-ProtectedDirectory $OutputRoot $controllerSid
    Assert-Lab ($protectedAfter.file_id -ceq $protectedBefore.file_id -and $protectedAfter.security_sha256 -ceq $protectedBefore.security_sha256) 'Protected output changed.'
    $record.source_stable=$true
    $record.status='C16_CONTROLS_COMPLETE'
} catch {
    $record.failures+=@($_.Exception.Message)
} finally {
    $record['finished_at_utc']=[DateTimeOffset]::UtcNow.ToString('o')
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
}
Write-Output "C16 control result: $($record.status); AppContainer NOT_RUN; runtime_admission=HOLD; production_can_execute=false"
if($record.status -cne 'C16_CONTROLS_COMPLETE'){exit 1}
exit 0
