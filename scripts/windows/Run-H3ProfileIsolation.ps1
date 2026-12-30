#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$ExpectedSourceSha,
    [string]$OutputRoot=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$harnessTimeoutSeconds=150
$recoveryTimeoutSeconds=30
$BuildTimeoutSeconds=120

# Separate disposable profile-lifecycle characterization. No R7B1 admission.
# Basic validation functions below retain their C09 source lineage; process
# capture is new and enforces a shared byte cap while draining both streams.
function Initialize-IsolationRuntime {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

public sealed class H3PICapture {
    public bool Started, TimedOut, TerminationVerified, StreamsComplete, OutputTruncated;
    public int Pid;
    public int? ExitCode;
    public long ElapsedMilliseconds, ObservedBytes;
    public string StartBeforeUtc, TerminationObservedUtc, ErrorType;
    public byte[] Stdout = new byte[0], Stderr = new byte[0];
}
public static class H3PIRuntime {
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
    public static H3PICapture Run(string executable,string[] arguments,string directory,int seconds,int limit) {
        var r=new H3PICapture();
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

function Invoke-BoundedProcess {
    param([string]$Executable,[string[]]$Arguments,[string]$WorkingDirectory,
          [int]$TimeoutSeconds,[int]$MaxOutputBytes=1048576,[hashtable]$Lifecycle=$null)
    $result=[H3PIRuntime]::Run($Executable,$Arguments,$WorkingDirectory,$TimeoutSeconds,$MaxOutputBytes)
    if($null -ne $Lifecycle) {
        $Lifecycle.started=$result.Started; $Lifecycle.pid=$result.Pid
        $Lifecycle.termination_verified=$result.TerminationVerified
    }
    $strictUtf8=[Text.UTF8Encoding]::new($false,$true)
    $stdout=$null; $stderr=$null; $decoding=$true
    try { $stdout=$strictUtf8.GetString($result.Stdout); $stderr=$strictUtf8.GetString($result.Stderr) }
    catch { $decoding=$false }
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
    foreach($field in @('started','termination_verified','streams_complete','utf8_valid')) { Assert-True $Capture[$field] "$Name.$field" }
    Assert-False $Capture.timed_out "$Name.timed_out"
    Assert-False $Capture.output_truncated "$Name.output_truncated"
    Assert-Lab ($null -eq $Capture.error_type) "$Name has a capture failure."
    Assert-Lab ($Capture.stdout_bytes+$Capture.stderr_bytes -le $Capture.byte_budget) "$Name exceeded retained-byte budget."
}
function Save-Capture([string]$Prefix,$Capture) {
    [IO.File]::WriteAllBytes((Join-Path $evidenceRoot "$Prefix.stdout.log"),[Convert]::FromBase64String($Capture.raw_stdout_base64))
    [IO.File]::WriteAllBytes((Join-Path $evidenceRoot "$Prefix.stderr.log"),[Convert]::FromBase64String($Capture.raw_stderr_base64))
    $record=[ordered]@{}
    foreach($key in $Capture.Keys) { if($key -notin @('raw_stdout_base64','raw_stderr_base64','stdout','stderr')) { $record[$key]=$Capture[$key] } }
    Write-Receipt (Join-Path $evidenceRoot "$Prefix-command.json") $record
}
function Read-Git([string[]]$Arguments) {
    $result=Invoke-BoundedProcess 'git.exe' $Arguments $repo 15
    Assert-Capture $result 'git'
    Assert-Lab ($result.exit_code -eq 0) 'Git baseline could not be read.'
    return $result.stdout.Trim()
}
function Assert-CaptureFixtures {
    $pwsh=Join-Path $PSHOME 'pwsh.exe'
    $positive=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command',"[Console]::Out.Write(('A'*128)); [Console]::Error.Write(('B'*64)); exit 7") $repo 10 4096
    Save-Capture 'capture-positive' $positive
    Assert-Capture $positive 'capture positive'
    Assert-Lab ($positive.exit_code -eq 7 -and $positive.stdout -ceq ('A'*128) -and $positive.stderr -ceq ('B'*64)) 'Capture byte/exit fixture failed.'
    $overflow=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command',"[Console]::Out.Write(('C'*32768)); Start-Sleep -Seconds 20") $repo 10 4096
    Save-Capture 'capture-overflow' $overflow
    Assert-True $overflow.output_truncated 'overflow observed'
    Assert-True $overflow.termination_verified 'overflow termination'
    Assert-Lab ($overflow.stdout_bytes+$overflow.stderr_bytes -le 4096) 'Capture failed its hard byte cap.'
    $timeout=Invoke-BoundedProcess $pwsh @('-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 20') $repo 1 4096
    Save-Capture 'capture-timeout' $timeout
    Assert-True $timeout.timed_out 'timeout observed'
    Assert-True $timeout.termination_verified 'timeout termination'
    return [ordered]@{status='PASS';scope='controller capture byte/exit/overflow/timeout fixtures only';cases=3}
}


function Assert-Lab([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}


function Write-Receipt([string]$Path, $Value) {
    $Value | ConvertTo-Json -Depth 24 | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}


function Assert-NoReparseAncestry([string]$Path) {
    $current = $Path
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            Assert-Lab (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Runner ancestry contains a reparse point.'
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}


function Get-FileEvidence([string]$Path, [string]$Name, [long]$MaxBytes = 67108864) {
    $item = Get-Item -LiteralPath $Path -Force
    Assert-Lab (-not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) "Not an ordinary evidence file: $Name"
    Assert-Lab ($item.Length -le $MaxBytes) "Evidence file exceeds its budget: $Name"
    return [ordered]@{name=$Name; bytes=$item.Length; sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
}


function Assert-Integer($Value, [string]$Name) {
    Assert-Lab ($Value -is [int] -or $Value -is [long]) "Integer observation required: $Name"
}


function Assert-True($Value, [string]$Name) {
    Assert-Lab ($Value -is [bool] -and $Value) "True boolean observation required: $Name"
}


function Assert-False($Value, [string]$Name) {
    Assert-Lab ($Value -is [bool] -and -not $Value) "False boolean observation required: $Name"
}


function Assert-Hash($Value, [string]$Name) {
    Assert-Lab ($Value -is [string] -and $Value -cmatch '^[0-9a-f]{64}$') "SHA-256 observation required: $Name"
}


function Assert-Fields($Record, [string[]]$Fields, [string]$Name) {
    Assert-Lab ($Record -is [Collections.IDictionary] -and $Record.Keys.Count -eq $Fields.Count) "Missing/extra fields: $Name"
    foreach ($field in $Fields) { Assert-Lab (@($Record.Keys) -ccontains $field) "Missing $Name field: $field" }
}


function Assert-UInt32($Value, [string]$Name, [switch]$Nullable) {
    if ($Nullable -and $null -eq $Value) { return }
    Assert-Integer $Value $Name
    Assert-Lab ($Value -ge 0 -and $Value -le 4294967295) "Unsigned DWORD required: $Name"
}


function Read-ProtectedEventText([string]$Text, [string[]]$AllowedEvents = @()) {
    Assert-Lab ([Text.Encoding]::UTF8.GetByteCount($Text) -le 1048576) 'Protected event text exceeds its budget.'
    foreach ($line in ($Text -split '\r?\n')) {
        if (-not $line.Trim()) { continue }
        $document=[Text.Json.JsonDocument]::Parse($line)
        try {
            Assert-Lab ($document.RootElement.ValueKind -eq [Text.Json.JsonValueKind]::Object) 'Protected event is not an object.'
            $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($property in $document.RootElement.EnumerateObject()) {
                Assert-Lab ($keys.Add($property.Name)) 'Duplicate property in protected event.'
                Assert-Lab ($property.Value.ValueKind -notin @([Text.Json.JsonValueKind]::Array,[Text.Json.JsonValueKind]::Object)) 'Nested protected event is invalid.'
            }
        }
        finally { $document.Dispose() }
        $event=$line | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        Assert-Lab ($event.event -is [string] -and ($AllowedEvents.Count -eq 0 -or $AllowedEvents -ccontains $event.event)) 'Unknown protected event.'
        $event
    }
}


function Get-OneEvent([object[]]$Events, [string]$Name, [hashtable]$Fields = @{}) {
    $matches = @($Events | Where-Object {
        $event = $_
        $same = $event.event -ceq $Name
        foreach ($key in $Fields.Keys) { $same = $same -and $event[$key] -ceq $Fields[$key] }
        $same
    })
    Assert-Lab ($matches.Count -eq 1) "Missing or duplicate event: $Name $($Fields | ConvertTo-Json -Compress)"
    return $matches[0]
}

function New-IsolationAcl([Security.Principal.SecurityIdentifier]$ControllerSid,[bool]$Directory) {
    $acl=if($Directory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()}
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($ControllerSid)
    $inherit=if($Directory){[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit}else{[Security.AccessControl.InheritanceFlags]::None}
    foreach($sid in @('S-1-5-18',$ControllerSid.Value)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    }
    return $acl
}
function Get-IsolationObject([string]$Path,[Security.Principal.SecurityIdentifier]$ControllerSid,
    [bool]$Directory,[string[]]$ReadSids=@(),[switch]$AllowInitial) {
    Assert-NoReparseAncestry $Path
    $item=Get-Item -LiteralPath $Path -Force
    Assert-Lab ($item.PSIsContainer -eq $Directory) 'Owned object type differs.'
    $acl=Get-Acl -LiteralPath $Path
    Assert-Lab ($acl.AreAccessRulesProtected -and $acl.AreAccessRulesCanonical) 'Owned descriptor is not protected/canonical.'
    Assert-Lab ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $ControllerSid.Value) 'Owned object owner differs.'
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $initial=$AllowInitial -and $rules.Count -eq 2
    $expectedRead=@()
    if(-not $initial){$expectedRead=@($ReadSids)}
    Assert-Lab ($rules.Count -eq (2+$expectedRead.Count)) 'Owned descriptor has missing/extra ACEs.'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $inherit=if($Directory){[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit}else{[Security.AccessControl.InheritanceFlags]::None}
    foreach($rule in $rules) {
        $sid=$rule.IdentityReference.Value
        Assert-Lab ($seen.Add($sid)) 'Owned descriptor duplicates a SID.'
        $mask=if($sid -cin @('S-1-5-18',$ControllerSid.Value)){2032127}elseif($sid -cin $expectedRead){1179817}else{0}
        Assert-Lab ($mask -ne 0 -and [long]$rule.FileSystemRights -eq $mask) 'Owned descriptor grants an unexpected SID/right.'
        Assert-Lab (-not $rule.IsInherited -and $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.InheritanceFlags -eq $inherit -and $rule.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None) 'Owned ACE differs from the explicit policy.'
    }
    $data=if($Directory){@{bytes=0;sha256=('0'*64)}}else{Get-FileEvidence $Path ([IO.Path]::GetFileName($Path))}
    $security=$acl.GetSecurityDescriptorBinaryForm()
    return [ordered]@{
        path=$Path;directory=$Directory;file_id=[H3PIRuntime]::FileIdentity($Path);owner_sid=$ControllerSid.Value
        security_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($security)).ToLowerInvariant()
        ace_count=$rules.Count;read_sids=@($expectedRead);bytes=$data.bytes;sha256=$data.sha256
        policy_valid=$true;protected_dacl=$true
    }
}
function Assert-ContentIdentity($Before,$After) {
    foreach($field in @('path','directory','file_id','owner_sid','bytes','sha256')) {
        Assert-Lab ($Before[$field] -ceq $After[$field]) "Owned content identity changed: $field"
    }
}
function New-IsolationFixture([string]$Binary,[string]$Root,[Security.Principal.SecurityIdentifier]$ControllerSid,[hashtable]$State) {
    Assert-NoReparseAncestry $Root
    Assert-Lab (-not(Test-Path -LiteralPath $Root)) 'Fixture root must be fresh.'
    $source=Get-FileEvidence $Binary 'built-profile-isolation'
    New-Item -ItemType Directory -Path $Root | Out-Null
    $State.created=$true; $State.path=$Root; $State.directory_file_id=[H3PIRuntime]::FileIdentity($Root)
    Set-Acl -LiteralPath $Root -AclObject (New-IsolationAcl $ControllerSid $true)
    $directory=Get-IsolationObject $Root $ControllerSid $true
    $image=Join-Path $Root 'profile-isolation.exe'
    $State.image_path=$image
    $sourceStream=$null; $targetStream=$null
    try {
        $sourceStream=[IO.FileStream]::new($Binary,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $targetStream=[IO.FileStream]::new($image,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $State.image_created=$true
        $sourceStream.CopyTo($targetStream); $targetStream.Flush($true)
    } finally {
        if($null -ne $targetStream){$targetStream.Dispose()}
        if($null -ne $sourceStream){$sourceStream.Dispose()}
        if($State.image_created){$State.image_file_id=[H3PIRuntime]::FileIdentity($image)}
    }
    Set-Acl -LiteralPath $image -AclObject (New-IsolationAcl $ControllerSid $false)
    $executable=Get-IsolationObject $image $ControllerSid $false
    Assert-Lab ($executable.bytes -eq $source.bytes -and $executable.sha256 -ceq $source.sha256) 'Protected executable copy differs.'
    return [ordered]@{directory=$directory;executable=$executable;source=$source}
}
function Read-IsolationFixture($Fixture,[Security.Principal.SecurityIdentifier]$ControllerSid,[string[]]$ReadSids=@(),[switch]$AllowInitial) {
    $directory=Get-IsolationObject $Fixture.directory.path $ControllerSid $true $ReadSids -AllowInitial:$AllowInitial
    $executable=Get-IsolationObject $Fixture.executable.path $ControllerSid $false $ReadSids -AllowInitial:$AllowInitial
    Assert-ContentIdentity $Fixture.directory $directory
    Assert-ContentIdentity $Fixture.executable $executable
    $entries=@(Get-ChildItem -LiteralPath $directory.path -Force)
    Assert-Lab ($entries.Count -ge 1 -and $entries.Count -le 2) 'Unexpected fixture entry count.'
    foreach($entry in $entries) {
        Assert-Lab (-not $entry.PSIsContainer -and $entry.Name -cin @('profile-isolation.exe','ownership.bin')) 'Unexpected fixture entry.'
    }
    $ledgerPath=Join-Path $directory.path 'ownership.bin'
    $ledger=if(Test-Path -LiteralPath $ledgerPath){Get-IsolationObject $ledgerPath $ControllerSid $false}else{$null}
    return [ordered]@{directory=$directory;executable=$executable;ledger=$ledger;entry_count=$entries.Count}
}
function Save-IsolationLedger($Snapshot,[string]$Phase) {
    if($null -eq $Snapshot.ledger){return}
    Assert-Lab ($Snapshot.ledger.bytes -gt 0 -and $Snapshot.ledger.bytes -le 65536) 'Owned ledger size differs.'
    $target=Join-Path $evidenceRoot "ownership-$Phase.bin"
    Assert-Lab (-not(Test-Path -LiteralPath $target)) 'Ledger evidence destination already exists.'
    [IO.File]::Copy($Snapshot.ledger.path,$target,$false)
    $copy=Get-FileEvidence $target "ownership-$Phase.bin" 65536
    Assert-Lab ($copy.bytes -eq $Snapshot.ledger.bytes -and $copy.sha256 -ceq $Snapshot.ledger.sha256) 'Ledger evidence copy differs.'
    Write-Receipt (Join-Path $evidenceRoot "fixture-$Phase.json") $Snapshot
}
function Remove-IsolationFixture($Fixture,[Security.Principal.SecurityIdentifier]$ControllerSid,[string[]]$ReadSids) {
    $before=Read-IsolationFixture $Fixture $ControllerSid $ReadSids -AllowInitial
    if($null -ne $before.ledger){[IO.File]::Delete($before.ledger.path)}
    [IO.File]::Delete($before.executable.path)
    [IO.Directory]::Delete($before.directory.path,$false)
    Assert-Lab (-not(Test-Path -LiteralPath $before.directory.path)) 'Owned helper removal unverified.'
    return [ordered]@{verified_before_removal=$before;absence_verified=$true;scope='owned helper only; service profile cleanup is separate'}
}
function Remove-PartialIsolationFixture([hashtable]$State) {
    Assert-Lab ($State.created -and [bool]$State.directory_file_id) 'Partial helper has no recorded identity.'
    Assert-NoReparseAncestry $State.path
    Assert-Lab ([H3PIRuntime]::FileIdentity($State.path) -ceq $State.directory_file_id) 'Partial helper identity changed.'
    $entries=@(Get-ChildItem -LiteralPath $State.path -Force)
    if($State.image_created) {
        Assert-Lab ($entries.Count -eq 1 -and $entries[0].FullName -ceq $State.image_path -and -not $entries[0].PSIsContainer -and [bool]$State.image_file_id -and [H3PIRuntime]::FileIdentity($State.image_path) -ceq $State.image_file_id) 'Partial executable identity differs.'
        [IO.File]::Delete($State.image_path)
    } else { Assert-Lab ($entries.Count -eq 0) 'Unexpected partial fixture entries.' }
    [IO.Directory]::Delete($State.path,$false)
    Assert-Lab (-not(Test-Path -LiteralPath $State.path)) 'Partial helper removal unverified.'
    return [ordered]@{partial_provisioning_cleanup=$true;absence_verified=$true;native_execution_not_started=$true}
}
function Build-Isolation([string]$BuildRoot) {
    $vswhere=Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    Assert-Lab (Test-Path -LiteralPath $vswhere -PathType Leaf) 'Visual C++ discovery unavailable.'
    $discovery=Invoke-BoundedProcess $vswhere @('-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath') $repo 15
    Assert-Capture $discovery 'toolchain discovery'
    Assert-Lab ($discovery.exit_code -eq 0 -and [bool]$discovery.stdout.Trim()) 'Visual C++ installation unavailable.'
    $vcvars=Join-Path $discovery.stdout.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
    $source=Join-Path $repo 'native\windows\h3_profile_isolation.c'
    $binary=Join-Path $BuildRoot 'profile-isolation.exe'
    $toolProbe=Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt=Join-Path $evidenceRoot 'toolchain.json'
    $pwsh=Join-Path $PSHOME 'pwsh.exe'
    foreach($path in @($vcvars,$source,$BuildRoot,$binary,$toolProbe,$toolReceipt,$pwsh)) {
        Assert-Lab ($path -notmatch '[%"!&|<>^\r\n]') 'Unsupported build path metacharacter.'
    }
    Assert-Lab (Test-Path -LiteralPath $vcvars -PathType Leaf) 'vcvars64 unavailable.'
    @'
param([string]$Output)
$ErrorActionPreference='Stop'
$tools=@()
foreach($name in @('cl.exe','link.exe')) {
    $path=(Get-Command $name -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $item=Get-Item -LiteralPath $path
    $tools += [ordered]@{name=$name;path=$path;file_version=$item.VersionInfo.FileVersion;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
}
[ordered]@{schema='continuityos.h3.profile-isolation-toolchain/v1';tools=$tools;vc_tools_version=$env:VCToolsVersion;windows_sdk_version=$env:WindowsSDKVersion;sdk_root=$env:WindowsSdkDir;target_architecture=$env:VSCMD_ARG_TGT_ARCH;warning_policy='/W4 /WX'} |
    ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Output -Encoding utf8NoBOM
'@ | Set-Content -LiteralPath $toolProbe -Encoding utf8NoBOM
    $batch=Join-Path $BuildRoot 'build.cmd'
    @"
@echo off
setlocal DisableDelayedExpansion
call "$vcvars"
if errorlevel 1 exit /b %errorlevel%
"$pwsh" -NoLogo -NoProfile -NonInteractive -File "$toolProbe" -Output "$toolReceipt"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /Fo"$BuildRoot\profile-isolation.obj" /Fe"$binary" "$source" /link /WX /MACHINE:X64 Advapi32.lib Bcrypt.lib Userenv.lib Netapi32.lib Shell32.lib Secur32.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled=Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot $BuildTimeoutSeconds
    Save-Capture 'compile' $compiled
    Assert-Capture $compiled 'native compile'
    Assert-Lab ($compiled.exit_code -eq 0) 'Native isolation compile failed.'
    $artifacts=@()
    foreach($path in @($binary,(Join-Path $BuildRoot 'profile-isolation.obj'))) {
        $artifact=Get-FileEvidence $path ([IO.Path]::GetFileName($path))
        if($path -ceq $binary) {
            $artifact['authenticode_status']=[string](Get-AuthenticodeSignature -LiteralPath $path).Status
            $artifact['scope']='DISPOSABLE_DIAGNOSTIC_NOT_PRODUCTION'
        }
        $artifacts+=$artifact
    }
    Write-Receipt (Join-Path $evidenceRoot 'native-artifacts.json') $artifacts
    return $binary
}

function Get-ObservedFixtureReaders($Fixture) {
    # This identifies only the read ACEs of already owned objects. Recovery
    # separately validates their exact identities against its protected ledger.
    $observed=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($path in @($Fixture.directory.path,$Fixture.executable.path)) {
        $acl=Get-Acl -LiteralPath $path
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if([long]$rule.FileSystemRights -eq 1179817){[void]$observed.Add($rule.IdentityReference.Value)}
        }
    }
    $readers=@($observed | Sort-Object)
    Assert-Lab ($readers.Count -in @(0,2)) 'Unexpected observed reader identity count.'
    if($readers.Count -eq 2) {
        Assert-Lab (@($readers | Where-Object {$_ -cmatch '^S-1-5-80-\d+-\d+-\d+-\d+-\d+$'}).Count -eq 1) 'Missing service-shaped read SID.'
        Assert-Lab (@($readers | Where-Object {$_ -cmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'}).Count -eq 1) 'Missing local-account-shaped read SID.'
    }
    return ,$readers
}

function Assert-IsolationSchema($Event,$Schema) {
    $fields=@('event','phase')
    foreach($type in $Schema.Keys) {
        foreach($field in ($Schema[$type] -split ' ' | Where-Object {$_})) {
            $fields+=$field
            $value=$Event[$field]
            if($type.StartsWith('n') -and $null -eq $value){continue}
            switch($type.TrimStart('n')) {
                's' { Assert-Lab ($value -is [string]) "String required: $field" }
                'b' { Assert-Lab ($value -is [bool]) "Boolean required: $field" }
                'u' { Assert-UInt32 $value $field }
                'i' { Assert-Integer $value $field; Assert-Lab ($value -ge -2147483648 -and $value -le 2147483647) "Signed DWORD required: $field" }
                default { throw 'Unknown internal scalar schema.' }
            }
        }
    }
    Assert-Fields $Event $fields $Event.event
}
function Get-EventPosition([object[]]$Events,$Event) {
    for($index=0;$index -lt $Events.Count;$index++) {
        if([Object]::ReferenceEquals($Events[$index],$Event)){return $index}
    }
    throw 'Event is not from the bound raw sequence.'
}
function Read-IsolationEnvelope($Capture,[string]$Phase,[string]$Nonce,[string]$SourceSha,$Fixture,[string]$ControllerSid) {
    Assert-Lab ($Capture.stderr -ceq '') 'Unexpected native stderr invalidates the envelope.'
    $schemas=@{
        profile_isolation_error=@{s='stage';u='win32_error'}
        profile_isolation_handle_release=@{s='kind';u='win32_error'}
        profile_isolation_profile_state=@{s='role stage sid';b='hku_present profile_list_present valid';u='hku_error profile_list_error hku_close_error profile_list_close_error'}
        profile_isolation_begin=@{s='nonce source_sha image_sha256 controller_sid';u='schema_version pid image_volume image_index_high image_index_low primary_pid primary_creation_high primary_creation_low active_budget_ms cleanup_budget_ms service_budget_ms';b='original_controller_exit_confirmed'}
        profile_isolation_account=@{s='name sid';b='created comment_nonce_source_match users_membership logon_attempted profile_absent_before valid';u='requested_flags'}
        profile_isolation_service_config=@{s='stage name account service_sid dormant_sid required_privileges binary_path_sha256_utf16le security_sha256';u='service_type start_type error_control sid_type recovery_action_count service_dacl_ace_count ordinary_service_mask';b='recovery_on_noncrash valid'}
        profile_isolation_token_privilege=@{s='stage';u='pid index luid_low attributes';i='luid_high';b='change_notify_match'}
        profile_isolation_service_binding=@{s='stage user_sid image_sha256';u='pid scm_pid scm_state creation_high creation_low session_id appcontainer integrity_rid elevated elevation_type restricted_count group_count privilege_count change_notify_luid_low privilege_attributes authentication_id_low image_volume image_index_high image_index_low';i='change_notify_luid_high authentication_id_high';b='primary is_token_restricted admin_sid_present only_change_notify image_path_match image_hash_match token_closed valid'}
        profile_isolation_service_exit=@{s='method';u='pid creation_high creation_low open_error';nu='wait_status exit_code';nb='creation_match';b='confirmed'}
        profile_isolation_service_cleanup=@{u='stop_error delete_error absence_error';b='ownership_verified stopped_observed delete_attempted service_absent process_exit_confirmed handles_closed'}
        profile_isolation_profile_delete=@{u='attempts first_error last_error elapsed_ms cleanup_budget_ms';b='permitted already_absent attempted succeeded hku_absent profile_list_absent handles_closed_before'}
        profile_isolation_account_cleanup=@{s='name sid';u='delete_error';b='ownership_verified delete_attempted account_absent profile_absent'}
        profile_isolation_result=@{u='schema_version delete_attempts delete_first_error delete_error delete_elapsed_ms cleanup_elapsed_ms failure_error';s='original_luid_status';ns='failure_stage';b='setup_valid identity_bound profile_created service_exit_confirmed handles_closed service_absent service_profile_deleted service_hku_absent service_profile_list_absent account_absent dormant_profile_absent cleanup_complete delete_attempted'}
    }
    $events=@(Read-ProtectedEventText $Capture.stdout @($schemas.Keys))
    Assert-Lab ($events.Count -gt 0 -and $events.Count -le 4096) 'Native event count is invalid.'
    $handleKinds=@('image_file','ledger_read','ledger_write','controller_token','original_controller_process',
        'preexisting_service_check','service_token','service_pid_successor','owned_service','service_absence_check',
        'service_process','scm_manager','controller_watchdog_thread','controller_watchdog_thread_final',
        'service_process_final','owned_service_final','scm_manager_final')
    foreach($event in $events) {
        Assert-Lab ($event.phase -is [string] -and $event.phase -ceq $Phase) 'Native phase mismatch.'
        Assert-IsolationSchema $event $schemas[$event.event]
        if($event.event -ceq 'profile_isolation_handle_release') {
            Assert-Lab ($event.kind -cin $handleKinds) 'Unknown native resource-release kind.'
        }
    }
    $begin=Get-OneEvent $events 'profile_isolation_begin'
    $result=Get-OneEvent $events 'profile_isolation_result'
    Assert-Lab ([Object]::ReferenceEquals($events[-1],$result)) 'Result must terminate the raw sequence.'
    Assert-Lab ($begin.schema_version -eq 1 -and $result.schema_version -eq 1 -and $begin.pid -eq $Capture.pid -and $begin.pid -gt 0) 'Native schema/process binding differs.'
    Assert-Lab ($begin.nonce -ceq $Nonce -and $begin.source_sha -ceq $SourceSha -and $begin.controller_sid -ceq $ControllerSid) 'Native nonce/source/controller binding differs.'
    Assert-Hash $begin.image_sha256 'native image'
    Assert-Lab ($begin.image_sha256 -ceq $Fixture.executable.sha256) 'Native executable hash differs from protected copy.'
    $imageId='{0:x8}:{1:x8}:{2:x8}' -f [uint32]$begin.image_volume,[uint32]$begin.image_index_high,[uint32]$begin.image_index_low
    Assert-Lab ($imageId -ceq $Fixture.executable.file_id) 'Native executable file identity differs.'
    Assert-Lab ($begin.active_budget_ms -eq 120000 -and $begin.cleanup_budget_ms -eq 25000 -and $begin.service_budget_ms -eq 90000) 'Native comparison budgets changed.'
    if($Phase -ceq 'primary') {
        Assert-Lab ($begin.primary_pid -eq $Capture.pid -and -not $begin.original_controller_exit_confirmed) 'Primary identity differs.'
    } else { Assert-True $begin.original_controller_exit_confirmed 'original controller exit' }
    Assert-Lab (($begin.primary_creation_high -ne 0 -or $begin.primary_creation_low -ne 0) -and $result.original_luid_status -ceq 'UNOBSERVED') 'Creation/LUID scope differs.'
    Assert-Lab ($result.delete_elapsed_ms -le $result.cleanup_elapsed_ms) 'Native elapsed values contradict their nested interval.'
    $expectedExit=if($result.setup_valid -and $result.identity_bound -and $result.profile_created -and $result.cleanup_complete -and $null -eq $result.failure_stage){0}else{1}
    Assert-Lab ($Capture.exit_code -eq $expectedExit) 'Native exit and reported result disagree.'
    $errors=@($events | Where-Object {$_.event -ceq 'profile_isolation_error'})
    if($null -eq $result.failure_stage) {
        Assert-Lab ($result.failure_error -eq 0 -and $errors.Count -eq 0) 'Successful native result contains an error.'
    } else {
        Assert-Lab ($errors.Count -gt 0 -and $errors[0].stage -ceq $result.failure_stage) 'First native failure stage differs.'
        # A zero immediate error may be normalized by native fail() to INVALID_DATA13.
        $firstCode=if($errors[0].win32_error -eq 0){13}else{$errors[0].win32_error}
        Assert-Lab ($result.failure_error -eq $firstCode) 'First native failure code differs.'
    }
    $service=Get-OneEvent $events 'profile_isolation_service_cleanup'
    $deletion=Get-OneEvent $events 'profile_isolation_profile_delete'
    $account=Get-OneEvent $events 'profile_isolation_account_cleanup'
    Assert-Lab ($service.service_absent -eq $result.service_absent -and $service.process_exit_confirmed -eq $result.service_exit_confirmed) 'Service summary differs from raw cleanup.'
    Assert-Lab ($account.account_absent -eq $result.account_absent -and $account.profile_absent -eq $result.dormant_profile_absent) 'Dormant account summary differs.'
    foreach($pair in @(
        @('attempted','delete_attempted'),@('attempts','delete_attempts'),@('first_error','delete_first_error'),
        @('last_error','delete_error'),@('elapsed_ms','delete_elapsed_ms'),@('succeeded','service_profile_deleted'),
        @('hku_absent','service_hku_absent'),@('profile_list_absent','service_profile_list_absent'))) {
        Assert-Lab ($deletion[$pair[0]] -ceq $result[$pair[1]]) 'Profile summary differs from raw deletion.'
    }
    Assert-Lab ($deletion.cleanup_budget_ms -eq 25000 -and $deletion.attempted -eq ($deletion.attempts -gt 0)) 'Deletion attempt/budget mismatch.'
    $closeFailures=@($events | Where-Object {$_.event -ceq 'profile_isolation_handle_release' -and $_.win32_error -ne 0})
    if($closeFailures.Count -gt 0){Assert-False $result.handles_closed 'failed handles are not closed'}
    $derivedCleanup=$service.ownership_verified -and $service.stopped_observed -and $service.service_absent -and $service.process_exit_confirmed -and $service.handles_closed -and $result.handles_closed -and $deletion.permitted -and $deletion.succeeded -and $deletion.hku_absent -and $deletion.profile_list_absent -and $account.ownership_verified -and $account.account_absent -and $account.profile_absent
    Assert-Lab ($result.cleanup_complete -eq $derivedCleanup) 'Cleanup conclusion does not match constituent observations.'
    return [ordered]@{events=$events;begin=$begin;result=$result;service_cleanup=$service;profile_delete=$deletion;account_cleanup=$account;errors=$errors}
}
function Assert-RegistryState($State,[string]$Sid) {
    Assert-True $State.valid 'registry snapshot valid'
    Assert-Lab ($State.sid -ceq $Sid) 'Registry snapshot SID differs.'
    foreach($triple in @(@('hku_present','hku_error','hku_close_error'),@('profile_list_present','profile_list_error','profile_list_close_error'))) {
        $expected=if($State[$triple[0]]){0}else{2}
        Assert-Lab ($State[$triple[1]] -eq $expected -and $State[$triple[2]] -eq 0) 'Registry present/absent/error or key-close mismatch.'
    }
}
function Assert-IsolationComparison($Primary,$Recovery,$FixtureAfter,$PrimaryCapture,$RecoveryCapture) {
    # Conclusive phases have closed observation sets. No extra identity row may be ignored.
    foreach($envelope in @($Primary,$Recovery)) {
        $isPrimary=$envelope.begin.phase -ceq 'primary'
        $expectedCounts=if($isPrimary){
            @{profile_isolation_account=1;profile_isolation_service_config=2;profile_isolation_service_binding=1;profile_isolation_token_privilege=1}
        }else{
            @{profile_isolation_account=0;profile_isolation_service_config=0;profile_isolation_service_binding=0;profile_isolation_token_privilege=0}
        }
        foreach($name in $expectedCounts.Keys) {
            $rows=@($envelope.events | Where-Object {$_.event -ceq $name})
            Assert-Lab ($rows.Count -eq $expectedCounts[$name]) "Unexpected $name cardinality in $($envelope.begin.phase)."
        }
        $expectedStates=if($isPrimary){
            @('dormant|before_start','dormant|cleanup','service|before_start','service|running','service|before_delete','service|after_delete')
        }else{@('dormant|cleanup','service|before_delete','service|after_delete')}
        $actualStates=@($envelope.events | Where-Object {$_.event -ceq 'profile_isolation_profile_state'} | ForEach-Object {$_.role+'|'+$_.stage})
        Assert-Lab ($actualStates.Count -eq $expectedStates.Count) 'Profile observation count differs.'
        foreach($stateKey in $actualStates){Assert-Lab ($stateKey -cin $expectedStates) 'Unknown profile role/stage pair.'}
        Assert-Lab ((@($actualStates | Sort-Object) -join ',') -ceq (@($expectedStates | Sort-Object) -join ',')) 'Profile observation role/stage multiset differs.'
    }
    $account=Get-OneEvent $Primary.events 'profile_isolation_account'
    $configuration=Get-OneEvent $Primary.events 'profile_isolation_service_config' @{stage='before_start'}
    $binding=Get-OneEvent $Primary.events 'profile_isolation_service_binding' @{stage='running'}
    $serviceName='cos_h3b_'+$Primary.begin.nonce
    $userName='h3b_'+$Primary.begin.nonce.Substring(0,16)
    Assert-Lab ($account.name -ceq $userName -and $configuration.name -ceq $serviceName -and $configuration.account -ceq "NT SERVICE\$serviceName") 'Nonce-bound names differ.'
    Assert-Lab ($account.sid -cmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -and $configuration.service_sid -cmatch '^S-1-5-80-\d+-\d+-\d+-\d+-\d+$' -and $configuration.dormant_sid -ceq $account.sid) 'Exact owned SID bindings differ.'
    foreach($field in @('created','comment_nonce_source_match','users_membership','profile_absent_before','valid')){Assert-True $account[$field] "dormant account $field"}
    Assert-False $account.logon_attempted 'dormant account logon'
    Assert-Lab ($account.requested_flags -eq 66049) 'Dormant account creation flags differ.'
    $expectedCommand='"'+$FixtureAfter.executable.path+'" --service '+$serviceName
    $commandHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($expectedCommand))).ToLowerInvariant()
    $configs=@($Primary.events | Where-Object {$_.event -ceq 'profile_isolation_service_config'})
    Assert-Lab ($configs.Count -eq 2 -and @($configs | Where-Object {$_.stage -ceq 'cleanup'}).Count -eq 1) 'Primary configuration readback count differs.'
    foreach($config in $configs+@($Recovery.events | Where-Object {$_.event -ceq 'profile_isolation_service_config'})) {
        Assert-True $config.valid 'service configuration valid'
        Assert-Lab ($config.name -ceq $serviceName -and $config.account -ceq "NT SERVICE\$serviceName" -and $config.service_sid -ceq $configuration.service_sid -and $config.dormant_sid -ceq $account.sid) 'Service configuration identity changed.'
        Assert-Lab ($config.service_type -eq 16 -and $config.start_type -eq 3 -and $config.error_control -eq 1 -and $config.sid_type -eq 1 -and $config.required_privileges -ceq 'SeChangeNotifyPrivilege' -and $config.recovery_action_count -eq 0 -and -not $config.recovery_on_noncrash -and $config.service_dacl_ace_count -eq 3 -and $config.ordinary_service_mask -eq 131077) 'Service model/configuration changed.'
        Assert-Hash $config.security_sha256 'service descriptor'
        Assert-Lab ($config.security_sha256 -ceq $configuration.security_sha256 -and $config.binary_path_sha256_utf16le -ceq $commandHash) 'Service command/descriptor changed.'
    }
    foreach($field in @('valid','primary','only_change_notify','image_path_match','image_hash_match','token_closed')){Assert-True $binding[$field] "service binding $field"}
    foreach($field in @('is_token_restricted','admin_sid_present')){Assert-False $binding[$field] "service binding $field"}
    Assert-Lab ($binding.pid -gt 0 -and $binding.pid -eq $binding.scm_pid -and $binding.scm_state -eq 4 -and $binding.user_sid -ceq $configuration.service_sid -and $binding.session_id -eq 0 -and $binding.appcontainer -eq 0 -and $binding.integrity_rid -eq 12288 -and $binding.elevated -eq 0 -and $binding.elevation_type -eq 1 -and $binding.restricted_count -eq 0 -and $binding.privilege_count -eq 1 -and $binding.group_count -gt 0 -and $binding.image_sha256 -ceq $Primary.begin.image_sha256) 'Measured service token/image differs from C09 comparison model.'
    foreach($field in @('image_volume','image_index_high','image_index_low')){Assert-Lab ($binding[$field] -eq $Primary.begin[$field]) 'Bound service image file identity differs.'}
    $privileges=@($Primary.events | Where-Object {$_.event -ceq 'profile_isolation_token_privilege'})
    Assert-Lab ($privileges.Count -eq 1) 'Service privilege raw count differs.'
    $privilege=$privileges[0]
    Assert-True $privilege.change_notify_match 'only ChangeNotify privilege'
    Assert-Lab ($privilege.stage -ceq 'running' -and $privilege.pid -eq $binding.pid -and $privilege.index -eq 0 -and $privilege.luid_high -eq $binding.change_notify_luid_high -and $privilege.luid_low -eq $binding.change_notify_luid_low -and $privilege.attributes -eq $binding.privilege_attributes -and ($privilege.attributes -band 2) -eq 2) 'Privilege observation differs from token binding.'
    $before=Get-OneEvent $Primary.events 'profile_isolation_profile_state' @{role='service';stage='before_start'}
    $running=Get-OneEvent $Primary.events 'profile_isolation_profile_state' @{role='service';stage='running'}
    Assert-RegistryState $before $configuration.service_sid
    Assert-RegistryState $running $configuration.service_sid
    Assert-Lab (-not $before.hku_present -and -not $before.profile_list_present -and $running.hku_present -and $running.profile_list_present) 'Service profile absence-to-creation transition unproven.'
    $beforeStartAt=Get-EventPosition $Primary.events $before
    $configurationAt=Get-EventPosition $Primary.events $configuration
    $bindingAt=Get-EventPosition $Primary.events $binding
    $runningAt=Get-EventPosition $Primary.events $running
    Assert-Lab ($beforeStartAt -lt $configurationAt -and $configurationAt -lt $bindingAt -and $bindingAt -lt $runningAt) 'Profile creation/configuration/token sequence differs.'
    $tokenClose=Get-OneEvent $Primary.events 'profile_isolation_handle_release' @{kind='service_token'}
    Assert-Lab ((Get-EventPosition $Primary.events $tokenClose) -lt $bindingAt) 'Service token close must precede the validated binding.'
    $expectedReaders=@($configuration.service_sid,$account.sid | Sort-Object)
    foreach($object in @($FixtureAfter.directory,$FixtureAfter.executable)) {
        Assert-Lab ($object.ace_count -eq 4 -and (@($object.read_sids | Sort-Object) -join ',') -ceq ($expectedReaders -join ',')) 'Final owned read ACE identities differ from actual account/service.'
    }
    Assert-Lab ($null -ne $FixtureAfter.ledger -and $FixtureAfter.ledger.ace_count -eq 2) 'Protected ledger descriptor is unverified.'
    foreach($field in @('primary_pid','primary_creation_high','primary_creation_low','nonce','source_sha','controller_sid','image_sha256','image_volume','image_index_high','image_index_low')) {
        Assert-Lab ($Primary.begin[$field] -ceq $Recovery.begin[$field]) 'Recovery ownership lineage differs from primary.'
    }
    foreach($envelope in @($Primary,$Recovery)) {
        $events=$envelope.events; $result=$envelope.result
        foreach($field in @('setup_valid','identity_bound','profile_created','service_exit_confirmed','handles_closed','service_absent','account_absent','dormant_profile_absent')){Assert-True $result[$field] "conclusive lifecycle $field"}
        Assert-Lab (@($events | Where-Object {$_.event -ceq 'profile_isolation_handle_release' -and $_.win32_error -ne 0}).Count -eq 0) 'A relevant resource release failed.'
        foreach($state in @($events | Where-Object {$_.event -ceq 'profile_isolation_profile_state'})) {
            $sid=if($state.role -ceq 'service'){$configuration.service_sid}elseif($state.role -ceq 'dormant'){$account.sid}else{throw 'Unknown profile role.'}
            Assert-RegistryState $state $sid
            if($state.role -ceq 'dormant'){Assert-Lab (-not $state.hku_present -and -not $state.profile_list_present) 'Dormant account unexpectedly acquired a profile.'}
        }
        $profileBefore=Get-OneEvent $events 'profile_isolation_profile_state' @{role='service';stage='before_delete'}
        $profileAfter=Get-OneEvent $events 'profile_isolation_profile_state' @{role='service';stage='after_delete'}
        $exit=Get-OneEvent $events 'profile_isolation_service_exit'
        Assert-True $exit.confirmed 'service exit'
        Assert-Lab ($exit.pid -eq $binding.pid -and $exit.creation_high -eq $binding.creation_high -and $exit.creation_low -eq $binding.creation_low) 'Service exit identity differs.'
        switch($exit.method) {
            'handle_signaled' { Assert-Lab ($exit.open_error -eq 0 -and $exit.wait_status -eq 0 -and $exit.creation_match -eq $true -and $exit.exit_code -eq 0) 'Original handle exit evidence differs.' }
            'pid_absent' { Assert-Lab ($envelope.begin.phase -ceq 'recovery' -and $exit.open_error -eq 87 -and $null -eq $exit.wait_status -and $null -eq $exit.creation_match -and $null -eq $exit.exit_code) 'PID absence evidence differs.' }
            'pid_reused' { Assert-Lab ($envelope.begin.phase -ceq 'recovery' -and $exit.open_error -eq 0 -and $null -eq $exit.wait_status -and $exit.creation_match -eq $false -and $null -eq $exit.exit_code) 'PID reuse evidence differs.' }
            default { throw 'Conclusive original service exit is unproven.' }
        }
        if($envelope.begin.phase -ceq 'primary'){Assert-Lab ($exit.method -ceq 'handle_signaled') 'Primary requires the original signaled handle.'}
        $service=$envelope.service_cleanup; $deletion=$envelope.profile_delete; $sam=$envelope.account_cleanup
        foreach($field in @('ownership_verified','stopped_observed','service_absent','process_exit_confirmed','handles_closed')){Assert-True $service[$field] "service cleanup $field"}
        Assert-Lab ($service.absence_error -eq 1060 -and $service.stop_error -in @(0,1062,1061) -and $service.delete_error -in @(0,1072)) 'Service absence/control evidence differs.'
        Assert-Lab ($sam.name -ceq $userName -and $sam.sid -ceq $account.sid -and $sam.ownership_verified -and $sam.delete_error -eq 0 -and $sam.account_absent -and $sam.profile_absent) 'Dormant SAM cleanup differs.'
        Assert-True $deletion.permitted 'profile deletion permitted'
        Assert-True $deletion.handles_closed_before 'profile deletion handle precondition'
        Assert-Lab ($deletion.already_absent -eq (-not $profileBefore.hku_present -and -not $profileBefore.profile_list_present)) 'Pre-delete absence differs.'
        Assert-Lab ($deletion.hku_absent -eq (-not $profileAfter.hku_present) -and $deletion.profile_list_absent -eq (-not $profileAfter.profile_list_present)) 'Post-delete absence differs.'
        if($deletion.succeeded) {
            Assert-Lab ($deletion.last_error -eq 0 -and $deletion.hku_absent -and $deletion.profile_list_absent -and $result.cleanup_complete -and $null -eq $result.failure_stage) 'Successful profile cleanup lacks full absence/closure.'
            if($deletion.already_absent){Assert-Lab (-not $deletion.attempted -and $deletion.attempts -eq 0) 'Already absent profile must not be deleted again.'}
            else {Assert-Lab ($deletion.attempted -and $deletion.attempts -gt 0) 'Successful deletion was not attempted.'}
        } else {
            Assert-Lab ($deletion.attempted -and $deletion.attempts -gt 0 -and $deletion.first_error -in @(32,170) -and $deletion.last_error -eq 32 -and $profileBefore.hku_present -and $profileBefore.profile_list_present -and $profileAfter.hku_present -and $profileAfter.profile_list_present -and -not $result.cleanup_complete -and $result.failure_stage -ceq 'PROFILE_DELETE' -and $result.failure_error -eq 32) 'Expected sharing-violation phenotype was not established.'
            Assert-Lab ($envelope.errors.Count -eq 1) 'Unexpected additional native error.'
        }
        $exitAt=Get-EventPosition $events $exit
        $cleanupAt=Get-EventPosition $events $service
        $beforeAt=Get-EventPosition $events $profileBefore
        $afterAt=Get-EventPosition $events $profileAfter
        $deleteAt=Get-EventPosition $events $deletion
        Assert-Lab ($exitAt -lt $cleanupAt -and $cleanupAt -lt $beforeAt -and $beforeAt -lt $afterAt -and $afterAt -lt $deleteAt) 'Exit/close/profile observation order differs.'
        if($envelope.begin.phase -ceq 'primary') {
            Assert-Lab ($runningAt -lt $exitAt -and $service.delete_attempted) 'Primary running profile/service deletion sequence differs.'
        }
        if($service.delete_attempted) {
            $serviceClose=Get-OneEvent $events 'profile_isolation_handle_release' @{kind='owned_service'}
            Assert-Lab ((Get-EventPosition $events $serviceClose) -gt $exitAt -and (Get-EventPosition $events $serviceClose) -lt $cleanupAt) 'Owned service handle close order differs.'
        }
        $managerClose=Get-OneEvent $events 'profile_isolation_handle_release' @{kind='scm_manager'}
        Assert-Lab ((Get-EventPosition $events $managerClose) -lt $cleanupAt) 'SCM handle closed after profile boundary.'
        if($exit.method -ceq 'handle_signaled') {
            $processClose=Get-OneEvent $events 'profile_isolation_handle_release' @{kind='service_process'}
            Assert-Lab ((Get-EventPosition $events $processClose) -gt $exitAt -and (Get-EventPosition $events $processClose) -lt $cleanupAt) 'Original process handle close order differs.'
        }
    }
    $primaryClean=$Primary.result.cleanup_complete
    $recoveryClean=$Recovery.result.cleanup_complete
    $outcome=if($primaryClean -and $recoveryClean){'PROFILE_CLEANUP_SUCCEEDED'}elseif(-not $primaryClean -and $recoveryClean){'PROFILE_CLEANUP_DELAYED'}elseif(-not $primaryClean -and -not $recoveryClean){'PROFILE_CLEANUP_REPRODUCED'}else{throw 'Primary success followed by recovery regression.'}
    Assert-Lab ($PrimaryCapture.exit_code -eq $(if($primaryClean){0}else{1}) -and $RecoveryCapture.exit_code -eq $(if($recoveryClean){0}else{1})) 'Cleanup/native exit mismatch.'
    return [ordered]@{
        schema='continuityos.h3.profile-isolation-characterization/v1';outcome=$outcome;valid=$true
        primary_cleanup_complete=$primaryClean;recovery_cleanup_complete=$recoveryClean;primary_failure_preserved=(-not $primaryClean)
        primary_native_pid=$Primary.begin.pid;recovery_native_pid=$Recovery.begin.pid;service_pid=$binding.pid
        service_sid=$configuration.service_sid;dormant_account_sid=$account.sid
        service_authentication_id_high=$binding.authentication_id_high;service_authentication_id_low=$binding.authentication_id_low;later_luid_state='UNOBSERVED'
        registry_scope='EXACT_SID_HKU_AND_PROFILELIST_NOT_CIM_LOADED';holder='UNIDENTIFIED';same_internal_cause_as_c09='NOT_ESTABLISHED'
        removed_pipeline='B0 ordinary-user-logons/probes Authz RPC-EEI CIM/ProfSvc-workers'
        inference_scope='This runner/configuration/budget only; no permanent-retention or universal-Windows claim'
        decision=if($outcome -ceq 'PROFILE_CLEANUP_REPRODUCED'){'STOP_OR_REDESIGN_EPHEMERAL_ROUTE'}else{'NARROW_OMITTED_BEHAVIOR_OR_TIMING'}
        functional_r7b1_executed=$false;full_r7b1='HOLD';production_admitted=$false
    }
}

# Entry point: refuse local/owner-machine execution before creating a fixture.
Assert-Lab ($IsWindows -and [IntPtr]::Size -eq 8 -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64') 'Windows x64 CI is required.'
Assert-Lab ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:GITHUB_RUN_ID -cmatch '^[0-9]+$' -and $env:GITHUB_RUN_ATTEMPT -ceq '1') 'Only the first attempt of a disposable GitHub-hosted run is allowed.'
Assert-Lab ($env:ImageOS -ceq 'win22') 'This comparison is limited to the Windows2022 runner image.'
$ExpectedSourceSha=$ExpectedSourceSha.ToLowerInvariant()
if(-not $OutputRoot){$OutputRoot=Join-Path $env:RUNNER_TEMP 'h3-profile-isolation'}
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot)
Assert-Lab (-not $OutputRoot.StartsWith($repo+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($OutputRoot,$repo,[StringComparison]::OrdinalIgnoreCase)) 'Output must be outside the source repository.'
Assert-NoReparseAncestry $OutputRoot
Assert-Lab (-not(Test-Path -LiteralPath $OutputRoot)) 'Diagnostic output root must be fresh.'
$evidenceRoot=Join-Path $OutputRoot 'evidence'
$buildRoot=Join-Path $OutputRoot 'build'
New-Item -ItemType Directory -Path $evidenceRoot,$buildRoot | Out-Null
$nonce=[Guid]::NewGuid().ToString('N')
$sourcePaths=@('native/windows/h3_profile_isolation.c','scripts/windows/Run-H3ProfileIsolation.ps1','.github/workflows/h3-profile-isolation.yml','docs/PROFILE_LIFECYCLE_ISOLATION_20261129.md')
$record=[ordered]@{
    schema='continuityos.h3.profile-isolation-run/v1';started_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    expected_source_sha=$ExpectedSourceSha;nonce=$nonce;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT
    workflow_ref=$env:GITHUB_WORKFLOW_REF;workflow_sha=$env:GITHUB_WORKFLOW_SHA
    runner_environment=$env:RUNNER_ENVIRONMENT;runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH
    image_os=$env:ImageOS;image_version=$env:ImageVersion;powershell_version=$PSVersionTable.PSVersion.ToString()
    status='INVALID_OR_INCOMPLETE';git_head=$null;git_tree=$null;git_clean_before=$false;source_stable=$false
    capture_fixtures=$null;helper_removed=$false;diagnostic_valid=$false;cleanup_complete=$false
    functional_r7b1_executed=$false;production_c0='HOLD';full_r7b1='HOLD';t11='HOLD';t12='HOLD';t40='HOLD';l37='PARKED'
    lab_execution_authority='AUTHORIZED_DISPOSABLE_CI';production_execution_authority='NONE';production_can_execute=$false
}
$failures=[Collections.Generic.List[string]]::new()
$state=@{created=$false;path=$null;directory_file_id=$null;image_created=$false;image_path=$null;image_file_id=$null}
$primaryLifecycle=@{started=$false;pid=0;termination_verified=$true}
$recoveryLifecycle=@{started=$false;pid=0;termination_verified=$true}
$fixture=$null; $controllerSid=$null; $primary=$null; $recovery=$null; $primaryEvidence=$null; $recoveryEvidence=$null
$nativeAttempted=$false; $sourceInputs=@(); $readSids=@(); $afterRecovery=$null
$characterization=[ordered]@{schema='continuityos.h3.profile-isolation-characterization/v1';outcome='INVALID_OR_INCOMPLETE';valid=$false;functional_r7b1_executed=$false;full_r7b1='HOLD';same_internal_cause_as_c09='NOT_ESTABLISHED';holder='UNIDENTIFIED'}
try {
    Initialize-IsolationRuntime
    $record.git_head=Read-Git @('rev-parse','HEAD')
    $record.git_tree=Read-Git @('rev-parse','HEAD^{tree}')
    Assert-Lab ($record.git_head -ceq $ExpectedSourceSha -and -not(Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Exact clean committed source is required.'
    $record.git_clean_before=$true
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $controllerSid=[Security.Principal.SecurityIdentifier]::new($identity.User.Value)
        $principal=[Security.Principal.WindowsPrincipal]::new($identity)
        Assert-Lab ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $controllerSid.Value -cne 'S-1-5-18') 'Elevated non-System controller required.'
    } finally { $identity.Dispose() }
    $record['controller_sid']=$controllerSid.Value
    $osBuild=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $record['windows_build']=$osBuild.CurrentBuildNumber
    $record['windows_update_build_revision']=$osBuild.UBR
    Assert-Lab ([string]$osBuild.CurrentBuildNumber -ceq '20348') 'The Windows2022 comparison build differs.'
    foreach($relative in $sourcePaths){$sourceInputs+=Get-FileEvidence (Join-Path $repo $relative) $relative}
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $sourceInputs
    $record.capture_fixtures=Assert-CaptureFixtures
    $binary=Build-Isolation $buildRoot
    $programFiles=[string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion' -Name 'ProgramFilesDir')
    $fixtureRoot=Join-Path $programFiles "ContinuityOS_H3_ProfileIsolation_$nonce"
    $fixture=New-IsolationFixture $binary $fixtureRoot $controllerSid $state
    Write-Receipt (Join-Path $evidenceRoot 'protected-fixture.json') $fixture
    [void](Read-IsolationFixture $fixture $controllerSid)
    $nativeAttempted=$true
    $primary=Invoke-BoundedProcess $fixture.executable.path @('--run',$fixtureRoot,$nonce,$ExpectedSourceSha) $fixtureRoot $harnessTimeoutSeconds 1048576 $primaryLifecycle
    Save-Capture 'primary' $primary
    Assert-Capture $primary 'primary'
    $primaryEvidence=Read-IsolationEnvelope $primary 'primary' $nonce $ExpectedSourceSha $fixture $controllerSid.Value
}
catch { $failures.Add("PRIMARY: $($_.Exception.Message)") }
finally {
    if($nativeAttempted -and $null -ne $fixture) {
        try {
            Assert-Lab ($primaryLifecycle.termination_verified) 'Controller termination unknown; recovery blocked.'
            $readSids=Get-ObservedFixtureReaders $fixture
            $afterPrimary=Read-IsolationFixture $fixture $controllerSid $readSids -AllowInitial
            Save-IsolationLedger $afterPrimary 'primary'
            $recovery=Invoke-BoundedProcess $fixture.executable.path @('--recover',$fixture.directory.path,$nonce,$ExpectedSourceSha) $fixture.directory.path $recoveryTimeoutSeconds 1048576 $recoveryLifecycle
            Save-Capture 'recovery' $recovery
            Assert-Capture $recovery 'recovery'
            $recoveryEvidence=Read-IsolationEnvelope $recovery 'recovery' $nonce $ExpectedSourceSha $fixture $controllerSid.Value
            $readSids=Get-ObservedFixtureReaders $fixture
            $afterRecovery=Read-IsolationFixture $fixture $controllerSid $readSids -AllowInitial
            Save-IsolationLedger $afterRecovery 'recovery'
        } catch { $failures.Add("RECOVERY: $($_.Exception.Message)") }
        try {
            Assert-Lab ($primaryLifecycle.termination_verified -and $recoveryLifecycle.termination_verified -and $null -ne $recoveryEvidence) 'Termination or recovery envelope unavailable; helper removal blocked.'
            foreach($field in @('service_exit_confirmed','handles_closed','service_absent','account_absent','dormant_profile_absent')) {
                Assert-True $recoveryEvidence.result[$field] "helper removal $field"
            }
            $removal=Remove-IsolationFixture $fixture $controllerSid $readSids
            Write-Receipt (Join-Path $evidenceRoot 'helper-cleanup.json') $removal
            $record.helper_removed=$true
        } catch { $failures.Add("HELPER: $($_.Exception.Message)") }
    }
    elseif($state.created) {
        try {
            $removal=Remove-PartialIsolationFixture $state
            Write-Receipt (Join-Path $evidenceRoot 'helper-cleanup.json') $removal
            $record.helper_removed=$true
        } catch { $failures.Add("PARTIAL_HELPER: $($_.Exception.Message)") }
    }
    try {
        Assert-Lab ($sourceInputs.Count -eq 4) 'Initial source manifest incomplete.'
        foreach($before in $sourceInputs) {
            $after=Get-FileEvidence (Join-Path $repo $before.name) $before.name
            Assert-Lab ($before.bytes -eq $after.bytes -and $before.sha256 -ceq $after.sha256) 'Source changed during diagnostic.'
        }
        Assert-Lab ((Read-Git @('rev-parse','HEAD')) -ceq $ExpectedSourceSha -and -not(Read-Git @('status','--porcelain=v1','--untracked-files=all'))) 'Committed source baseline changed.'
        $record.source_stable=$true
    } catch { $failures.Add("SOURCE: $($_.Exception.Message)") }
    try {
        Assert-Lab ($null -ne $primaryEvidence -and $null -ne $recoveryEvidence -and $null -ne $afterRecovery) 'Both native envelopes and fixture readback are required.'
        Assert-Lab ($record.source_stable -and $record.helper_removed -and $failures.Count -eq 0) 'Capture, source or cleanup infrastructure is incomplete.'
        $characterization=Assert-IsolationComparison $primaryEvidence $recoveryEvidence $afterRecovery $primary $recovery
        $record.diagnostic_valid=$characterization.valid
        $record.cleanup_complete=$primaryEvidence.result.cleanup_complete -and $recoveryEvidence.result.cleanup_complete -and $record.helper_removed
        $record.status=$characterization.outcome
    } catch { $failures.Add("CHARACTERIZATION: $($_.Exception.Message)") }
    $record['failures']=@($failures)
    $record['primary_lifecycle']=$primaryLifecycle
    $record['recovery_lifecycle']=$recoveryLifecycle
    $record['completed_at_utc']=[DateTimeOffset]::UtcNow.ToString('o')
    Write-Receipt (Join-Path $evidenceRoot 'characterization.json') $characterization
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $record
}
Write-Host ("Profile isolation: "+$record.status+"; full R7B1 HOLD.")
if($record.diagnostic_valid -and $record.status -ceq 'PROFILE_CLEANUP_SUCCEEDED' -and $record.cleanup_complete){exit 0}
exit 1
