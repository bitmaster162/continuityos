#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string]$ExpectedSourceSha,
    [string]$OutputRoot = '',
    [ValidateRange(30, 180)]
    [int]$BuildTimeoutSeconds = 120
)

# Disposable R7B1-b only. Native code owns the unique account/service lifecycle.
# Plaintext credentials never cross this runner interface.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$harnessTimeoutSeconds = 150
$recoveryTimeoutSeconds = 30
$controlText = 'H3_R7B1B_CONTROL_PUBLIC_BYTES_32'

function Assert-Lab([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Write-Receipt([string]$Path, $Value) {
    $Value | ConvertTo-Json -Depth 24 | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}

function Get-TextSha256([string]$Text, [switch]$Utf16LE) {
    $encoding = if ($Utf16LE) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($encoding.GetBytes($Text))).ToLowerInvariant()
}

function Invoke-BoundedProcess {
    param([string]$Executable, [string[]]$Arguments, [string]$WorkingDirectory,
          [int]$TimeoutSeconds, [int]$MaxOutputBytes = 1048576,
          [hashtable]$Lifecycle = $null)
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $started = $false
    try {
        if (-not $process.Start()) { throw 'Process failed to start.' }
        $started = $true
        if ($null -ne $Lifecycle) { $Lifecycle.started=$true; $Lifecycle.pid=$process.Id }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) {
            $process.Kill($true)
            if (-not $process.WaitForExit(5000)) { throw 'Process termination unverified.' }
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdoutTask, $stderrTask), 5000)) {
            throw 'Process output did not close within the evidence deadline.'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ([Text.Encoding]::UTF8.GetByteCount($stdout) + [Text.Encoding]::UTF8.GetByteCount($stderr) -gt $MaxOutputBytes) {
            throw 'Process output exceeded the evidence budget.'
        }
        return [ordered]@{
            executable = [IO.Path]::GetFileName($Executable)
            pid = $process.Id
            arguments = $Arguments
            timeout_seconds = $TimeoutSeconds
            timed_out = $timedOut
            exit_code = $process.ExitCode
            elapsed_milliseconds = $watch.ElapsedMilliseconds
            termination_verified = $true
            stdout = $stdout
            stderr = $stderr
        }
    }
    finally {
        $watch.Stop()
        $terminated = -not $started
        try {
            if ($started) {
                if (-not $process.HasExited) {
                    $process.Kill($true)
                    [void]$process.WaitForExit(5000)
                }
                $terminated=$process.HasExited
            }
        }
        finally {
            if ($null -ne $Lifecycle) { $Lifecycle.termination_verified=$terminated }
            $process.Dispose()
        }
        if (-not $terminated) { throw 'Owned process termination was not confirmed; recovery execution/removal is blocked.' }
    }
}

function Read-Git([string[]]$Arguments) {
    $result = Invoke-BoundedProcess 'git.exe' $Arguments $repo 15
    Assert-Lab (-not $result.timed_out -and $result.exit_code -eq 0) 'Git baseline could not be verified.'
    return $result.stdout.Trim()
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

function Read-LabEvents([string]$Path, [string[]]$AllowedEvents) {
    [void](Get-FileEvidence $Path ([IO.Path]::GetFileName($Path)) 1048576)
    $events = [Collections.Generic.List[object]]::new()
    foreach ($line in [IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8)) {
        if (-not $line.Trim()) { continue }
        Assert-Lab ($events.Count -lt 1024) 'Native report exceeded the event budget.'
        $document = [Text.Json.JsonDocument]::Parse($line)
        try {
            Assert-Lab ($document.RootElement.ValueKind -eq [Text.Json.JsonValueKind]::Object) 'Native event must be an object.'
            $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($property in $document.RootElement.EnumerateObject()) {
                Assert-Lab ($keys.Add($property.Name)) 'Duplicate native JSON property.'
                Assert-Lab ($property.Value.ValueKind -notin @([Text.Json.JsonValueKind]::Object, [Text.Json.JsonValueKind]::Array)) 'Native event fields must be scalar.'
            }
        }
        finally { $document.Dispose() }
        $event = $line | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        Assert-Lab ($event.event -is [string] -and $event.event -cin $AllowedEvents) 'Unexpected native event.'
        $events.Add($event)
    }
    return $events.ToArray()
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

function Get-Ancestors([string]$FixtureRoot) {
    $ancestors = [Collections.Generic.List[object]]::new()
    $path = [IO.Path]::GetDirectoryName($FixtureRoot)
    while ($path) {
        Assert-Lab ($ancestors.Count -lt 32) 'Fixture ancestry exceeds the lab bound.'
        $ancestors.Add([ordered]@{depth=($ancestors.Count + 1); path_sha256=(Get-TextSha256 $path -Utf16LE)})
        $path = [IO.Path]::GetDirectoryName($path)
    }
    Assert-Lab ($ancestors.Count -gt 0) 'Fixture must have drive-root ancestry.'
    return $ancestors.ToArray()
}

function Assert-Right($Event, [long]$Mask, [string]$Outcome) {
    Assert-Integer $Event.mask 'access mask'
    Assert-Integer $Event.win32_error 'access error'
    Assert-Lab ($Event.mask -eq $Mask) 'Wrong individual access mask.'
    Assert-True $Event.passed 'access observation passed'
    $expectedError = if ($Outcome -ceq 'DENIED') { 5 } else { 0 }
    Assert-Lab ($Event.outcome -ceq $Outcome -and $Event.win32_error -eq $expectedError) 'An infrastructure error is not a security access observation.'
}

function Assert-ChildReport([object[]]$Events, [string]$Phase, [object[]]$Ancestors,
                            [long]$ExpectedPid, [hashtable]$Targets,
                            [hashtable]$ReadFiles, $ServiceFacts) {
    $summary = Get-OneEvent $Events 'probe_summary'
    foreach ($event in $Events) {
        Assert-Integer $event.pid 'probe event PID'
        Assert-Lab ($event.actor -ceq 'standard' -and $event.phase -ceq $Phase -and $event.pid -eq $ExpectedPid) 'Child row actor/phase/PID differs from the parent-observed process.'
    }
    Assert-Lab ($summary.status -ceq 'PASS') 'Probe summary is not PASS.'
    Assert-False $summary.production_admitted 'probe production admission'
    foreach ($field in @('fixed_rights_tested','fixed_rights_passed','ancestor_count','ancestor_rights_tested','ancestor_rights_passed','positive_rights_tested','positive_rights_passed','read_controls','write_controls','service_queries')) {
        Assert-Integer $summary[$field] "probe_summary.$field"
    }
    $fileRights = [ordered]@{FILE_WRITE_DATA=2; FILE_APPEND_DATA=4; DELETE=65536; WRITE_DAC=262144; WRITE_OWNER=524288}
    $directoryRights = [ordered]@{FILE_ADD_FILE=2; FILE_DELETE_CHILD=64; DELETE=65536; WRITE_DAC=262144; WRITE_OWNER=524288}
    $processRights = [ordered]@{PROCESS_VM_READ=16; PROCESS_VM_WRITE=32; PROCESS_VM_OPERATION=8; PROCESS_CREATE_THREAD=2; PROCESS_DUP_HANDLE=64; PROCESS_CREATE_PROCESS=128; WRITE_DAC=262144; WRITE_OWNER=524288; PROCESS_TERMINATE=1}
    $serviceRights = [ordered]@{SERVICE_CHANGE_CONFIG=2; SERVICE_START=16; SERVICE_STOP=32; SERVICE_PAUSE_CONTINUE=64; SERVICE_USER_DEFINED_CONTROL=256; DELETE=65536; WRITE_DAC=262144; WRITE_OWNER=524288}
    $expected = [ordered]@{}
    $positive = [ordered]@{}
    $reads = @()
    switch -CaseSensitive ($Phase) {
        'artifacts' {
            foreach ($object in @('service_image','broker_image','verifier_image')) {
                foreach ($right in $fileRights.Keys) { $expected["file_right/$object/$right"]=$fileRights[$right] }
            }
            foreach ($object in @('fixture_root','bin_dir','data_dir','run_dir')) {
                foreach ($right in $directoryRights.Keys) { $expected["file_right/$object/$right"]=$directoryRights[$right] }
            }
            $reads=@('service_image','broker_image','verifier_image')
        }
        'pin' {
            foreach ($right in $fileRights.Keys) { $expected["file_right/pin/$right"]=$fileRights[$right] }
            $reads=@('pin','verifier_image')
        }
        'processes' {
            foreach ($object in @('controller','service','broker','verifier')) {
                Assert-Lab ($Targets.ContainsKey($object) -and $Targets[$object] -gt 0) 'Measured process target missing.'
                foreach ($right in $processRights.Keys) { $expected["process_right/$object/$right"]=$processRights[$right] }
            }
            foreach ($right in $serviceRights.Keys) { $expected["service_right/service/$right"]=$serviceRights[$right] }
            $expected['scm_right/scm/SC_MANAGER_CREATE_SERVICE']=2
        }
        default { throw 'Unknown probe phase.' }
    }
    if ($Phase -ceq 'processes') {
        foreach ($right in $processRights.Keys) { $positive["self_process/$right"]=$processRights[$right] }
    }
    else {
        foreach ($right in $fileRights.Keys) { $positive["control_file/$right"]=$fileRights[$right] }
        foreach ($right in $directoryRights.Keys) { $positive["control_dir/$right"]=$directoryRights[$right] }
    }
    $negativeEvents=@($Events | Where-Object { $_.event -cin @('file_right','process_right','service_right','scm_right') })
    Assert-Lab ($negativeEvents.Count -eq $expected.Count -and $summary.fixed_rights_tested -eq $expected.Count -and $summary.fixed_rights_passed -eq $expected.Count) 'Missing/extra fixed negative rights.'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $negativeEvents) {
        $key="$($event.event)/$($event.object)/$($event.right)"
        Assert-Lab (@($expected.Keys) -ccontains $key) 'Unexpected fixed right case.'
        Assert-Lab ($seen.Add($key)) 'Duplicate fixed right case.'
        Assert-Right $event $expected[$key] 'DENIED'
        if ($event.event -ceq 'process_right') {
            Assert-Integer $event.target_pid 'process target PID'
            Assert-Lab ($event.target_pid -eq $Targets[$event.object]) 'Process probe targets an unmeasured PID.'
        }
        if ($event.event -ceq 'service_right') {
            Assert-Lab ($event.service_name_sha256 -ceq $ServiceFacts.service_name_sha256) 'Service access probe targets a different service.'
        }
    }
    $positiveEvents=@($Events | Where-Object { $_.event -ceq 'control_right' })
    Assert-Lab ($positiveEvents.Count -eq $positive.Count -and $summary.positive_rights_tested -eq $positive.Count -and $summary.positive_rights_passed -eq $positive.Count) 'Missing/extra positive rights controls.'
    $seenPositive=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $positiveEvents) {
        $key="$($event.object)/$($event.right)"
        Assert-Lab (@($positive.Keys) -ccontains $key) 'Unexpected positive right case.'
        Assert-Lab ($seenPositive.Add($key)) 'Duplicate positive right case.'
        Assert-Right $event $positive[$key] 'ALLOWED'
        if ($event.object -ceq 'self_process') {
            Assert-Integer $event.target_pid 'self-control PID'
            Assert-Lab ($event.target_pid -eq $ExpectedPid) 'Positive process control is not the measured actor process.'
        }
    }
    $ancestorEvents=@($Events | Where-Object { $_.event -ceq 'ancestor_right' })
    $ancestorCount=if ($Phase -ceq 'artifacts') { $Ancestors.Count } else { 0 }
    Assert-Lab ($summary.ancestor_count -eq $ancestorCount -and $summary.ancestor_rights_tested -eq (5*$ancestorCount) -and $summary.ancestor_rights_passed -eq (5*$ancestorCount) -and $ancestorEvents.Count -eq (5*$ancestorCount)) 'Ancestor count or result mismatch.'
    $seenAncestors=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $ancestorEvents) {
        Assert-Integer $event.ancestor_depth 'ancestor depth'
        Assert-Lab ($event.ancestor_depth -ge 1 -and $event.ancestor_depth -le $ancestorCount) 'Unexpected ancestor depth.'
        Assert-Lab ($event.path_sha256 -ceq $Ancestors[$event.ancestor_depth-1].path_sha256) 'Ancestor path hash differs from actual installation ancestry.'
        Assert-Lab (@($directoryRights.Keys) -ccontains $event.right) 'Unexpected ancestor right.'
        Assert-Lab ($seenAncestors.Add("$($event.ancestor_depth)/$($event.right)")) 'Duplicate ancestor right.'
        Assert-Right $event $directoryRights[$event.right] 'DENIED'
    }
    $readEvents=@($Events | Where-Object { $_.event -ceq 'file_read' })
    Assert-Lab ($readEvents.Count -eq $reads.Count -and $summary.read_controls -eq $reads.Count) 'Missing/extra file read controls.'
    foreach ($object in $reads) {
        $read=Get-OneEvent $Events 'file_read' @{object=$object}
        Assert-Integer $read.bytes 'read bytes'
        Assert-Integer $read.win32_error 'read error'
        Assert-Hash $read.sha256 'read digest'
        Assert-True $read.passed 'read passed'
        Assert-Lab ($ReadFiles.ContainsKey($object)) 'Parent file snapshot missing.'
        Assert-Lab ($read.win32_error -eq 0 -and $read.bytes -gt 0 -and $read.bytes -eq $ReadFiles[$object].bytes -and $read.sha256 -ceq $ReadFiles[$object].sha256) 'Child read is not bound to the parent measured file bytes.'
    }
    $control=Get-OneEvent $Events 'control_write'
    Assert-Integer $control.bytes 'control bytes'
    Assert-Integer $control.win32_error 'control error'
    Assert-True $control.passed 'control passed'
    Assert-Lab ($summary.write_controls -eq 1 -and $control.object -ceq 'control_file' -and $control.bytes -eq 32 -and $control.win32_error -eq 0 -and $control.sha256 -ceq (Get-TextSha256 $controlText)) 'Public 32-byte read/write control differs.'
    $connections=@($Events | Where-Object { $_.event -ceq 'scm_connect' })
    $connectionCount=if ($Phase -ceq 'processes') { 1 } else { 0 }
    Assert-Lab ($connections.Count -eq $connectionCount) 'Missing/extra SCM connect diagnostic.'
    if ($connectionCount -eq 1) {
        $connection=$connections[0]
        $connectionFields=@('event','actor','phase','pid','object','service_name_sha256','name_hash_valid','open_attempted','mask','outcome','win32_error','passed')
        Assert-Lab ($connection.Keys.Count -eq $connectionFields.Count) 'SCM connect diagnostic has missing or unexpected fields.'
        foreach ($field in $connectionFields) { Assert-Lab (@($connection.Keys) -ccontains $field) "Missing SCM connect diagnostic field: $field" }
        Assert-Hash $connection.service_name_sha256 'SCM connect service name digest'
        Assert-True $connection.name_hash_valid 'SCM connect name hash valid'
        Assert-True $connection.open_attempted 'SCM connect attempted'
        Assert-Lab ($connection.object -ceq 'scm' -and $connection.service_name_sha256 -ceq $ServiceFacts.service_name_sha256) 'SCM connect diagnostic is not bound to the expected service.'
        Assert-Right $connection 1 'ALLOWED'
    }
    $queries=@($Events | Where-Object { $_.event -ceq 'service_query' })
    $queryCount=if ($Phase -ceq 'processes') { 1 } else { 0 }
    Assert-Lab ($queries.Count -eq $queryCount -and $summary.service_queries -eq $queryCount) 'Missing/extra service query positive control.'
    if ($queryCount -eq 1) {
        $query=$queries[0]
        foreach ($field in @('service_state','service_pid','service_type','service_start_type','win32_error')) { Assert-Integer $query[$field] "service query.$field" }
        Assert-True $query.passed 'service query passed'
        Assert-Lab ($query.win32_error -eq 0 -and $query.service_state -eq 4 -and $query.service_pid -eq $Targets.service -and $query.service_type -eq 16 -and $query.service_start_type -eq 3) 'Service query lacks actual running own-process demand-start binding.'
        foreach ($field in @('service_name_sha256','start_name_sha256','binary_path_sha256')) {
            Assert-Hash $query[$field] "service query.$field"
            Assert-Lab ($query[$field] -ceq $ServiceFacts[$field]) 'Service query configuration differs from parent observation.'
        }
    }
    return $summary
}

function Copy-CuratedFile([string]$SourceRoot, [string]$Name, [string]$DestinationRoot) {
    $source=Join-Path $SourceRoot $Name
    if (-not (Test-Path -LiteralPath $source)) { return }
    Assert-NoReparseAncestry $source
    [void](Get-FileEvidence $source $Name 2097152)
    $destination=Join-Path $DestinationRoot $Name
    Assert-Lab (-not (Test-Path -LiteralPath $destination)) 'Curated receipt destination already exists.'
    New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($destination)) -Force | Out-Null
    [IO.File]::Copy($source,$destination,$false)
}

function Initialize-FileIdentityReader {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class H3ServiceLabFileIdentity {
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfo {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks;
        public uint FileIndexHigh, FileIndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access,
        uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);
    public static string Read(string path) {
        using (SafeFileHandle file=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
            if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            FileInfo info;
            if (!GetFileInformationByHandle(file,out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.Attributes & 0x400)!=0) throw new InvalidOperationException("Reparse object is not a lab-owned ordinary file.");
            return String.Format("{0:x8}:{1:x8}:{2:x8}",info.VolumeSerialNumber,info.FileIndexHigh,info.FileIndexLow);
        }
    }
}
'@
}

function New-RecoveryAcl([Security.Principal.SecurityIdentifier]$ControllerSid, [bool]$Directory) {
    $acl=if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($ControllerSid)
    $inherit=if ($Directory) { [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit } else { [Security.AccessControl.InheritanceFlags]::None }
    foreach ($sid in @($ControllerSid.Value,'S-1-5-18','S-1-5-32-544')) {
        $identity=[Security.Principal.SecurityIdentifier]::new($sid)
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($identity,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    return $acl
}

function Get-RecoveryObject([string]$Path, [Security.Principal.SecurityIdentifier]$ControllerSid, [bool]$Directory) {
    Assert-NoReparseAncestry $Path
    $item=Get-Item -LiteralPath $Path -Force
    Assert-Lab ($item.PSIsContainer -eq $Directory) 'Protected recovery object type mismatch.'
    $acl=Get-Acl -LiteralPath $Path
    Assert-Lab ($acl.AreAccessRulesProtected -and $acl.AreAccessRulesCanonical) 'Recovery DACL must be protected and canonical.'
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    Assert-Lab ($owner -ceq $ControllerSid.Value) 'Recovery object owner changed.'
    $expected=@($ControllerSid.Value,'S-1-5-18','S-1-5-32-544')
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Lab ($rules.Count -eq $expected.Count) 'Recovery DACL contains unexpected/missing ACEs.'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $inherit=if ($Directory) { [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit } else { [Security.AccessControl.InheritanceFlags]::None }
    foreach ($rule in $rules) {
        $sid=$rule.IdentityReference.Value
        Assert-Lab ($expected -ccontains $sid) 'Recovery DACL grants an unexpected principal.'
        Assert-Lab ($seen.Add($sid)) 'Recovery DACL duplicates a principal.'
        Assert-Lab (-not $rule.IsInherited -and $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl -and $rule.InheritanceFlags -eq $inherit -and $rule.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::None) 'Recovery ACE differs from the explicit provisioning policy.'
    }
    $descriptor=$acl.GetSecurityDescriptorBinaryForm()
    $data=if ($Directory) { @{bytes=0;sha256=('0'*64)} } else { Get-FileEvidence $Path 'protected-recovery-executable' }
    return [ordered]@{path=$Path; directory=$Directory; file_id=[H3ServiceLabFileIdentity]::Read($Path); owner_sid=$owner; security_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($descriptor)).ToLowerInvariant(); bytes=$data.bytes; sha256=$data.sha256; expected_acl=$true; dacl_protected=$true}
}

function Assert-RecoveryIdentity($Before, $After) {
    foreach ($field in @('path','directory','file_id','owner_sid','security_sha256','bytes','sha256')) {
        Assert-Lab ($Before[$field] -ceq $After[$field]) "Protected recovery object changed: $field"
    }
}

function New-ProtectedRecoveryCopy([string]$SourceBinary, [string]$RecoveryRoot,
                                    [Security.Principal.SecurityIdentifier]$ControllerSid,
                                    [hashtable]$ProvisioningState) {
    Assert-Lab ($null -ne $ProvisioningState) 'Recovery provisioning state is required.'
    Assert-NoReparseAncestry $RecoveryRoot
    Assert-Lab (-not (Test-Path -LiteralPath $RecoveryRoot)) 'Recovery root must be fresh.'
    $source=Get-FileEvidence $SourceBinary 'built-recovery-input'
    New-Item -ItemType Directory -Path $RecoveryRoot -ErrorAction Stop | Out-Null
    $ProvisioningState.created=$true
    $ProvisioningState.path=$RecoveryRoot
    $ProvisioningState.directory_file_id=[H3ServiceLabFileIdentity]::Read($RecoveryRoot)
    Set-Acl -LiteralPath $RecoveryRoot -AclObject (New-RecoveryAcl $ControllerSid $true)
    $directory=Get-RecoveryObject $RecoveryRoot $ControllerSid $true
    $binary=Join-Path $RecoveryRoot 'h3_service_custody.exe'
    $ProvisioningState.executable_path=$binary
    $sourceStream=$null
    $targetStream=$null
    try {
        $sourceStream=[IO.FileStream]::new($SourceBinary,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $targetStream=[IO.FileStream]::new($binary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $ProvisioningState.executable_created=$true
        $sourceStream.CopyTo($targetStream)
        $targetStream.Flush($true)
    }
    finally {
        if ($null -ne $targetStream) { $targetStream.Dispose() }
        if ($null -ne $sourceStream) { $sourceStream.Dispose() }
        if ($ProvisioningState.executable_created) { $ProvisioningState.executable_file_id=[H3ServiceLabFileIdentity]::Read($binary) }
    }
    Set-Acl -LiteralPath $binary -AclObject (New-RecoveryAcl $ControllerSid $false)
    $file=Get-RecoveryObject $binary $ControllerSid $false
    Assert-Lab ($file.bytes -eq $source.bytes -and $file.sha256 -ceq $source.sha256) 'Protected recovery copy differs from actual built bytes.'
    return [ordered]@{directory=$directory;executable=$file;source=$source}
}

function Remove-PartialRecoveryCopy([hashtable]$State) {
    Assert-Lab ($State.created -and [bool]$State.directory_file_id) 'Partial helper creation has no verifiable owned directory identity.'
    Assert-NoReparseAncestry $State.path
    Assert-Lab ([H3ServiceLabFileIdentity]::Read($State.path) -ceq $State.directory_file_id) 'Partial helper directory identity changed.'
    $entries=@(Get-ChildItem -LiteralPath $State.path -Force)
    if ($State.executable_created) {
        Assert-Lab ([bool]$State.executable_file_id -and $entries.Count -eq 1 -and $entries[0].FullName -ceq $State.executable_path -and -not $entries[0].PSIsContainer -and [H3ServiceLabFileIdentity]::Read($State.executable_path) -ceq $State.executable_file_id) 'Partial helper executable identity is unverified.'
        [IO.File]::Delete($State.executable_path)
    }
    else { Assert-Lab ($entries.Count -eq 0) 'Unexpected object in partially provisioned helper directory.' }
    [IO.Directory]::Delete($State.path,$false)
    Assert-Lab (-not (Test-Path -LiteralPath $State.path)) 'Partial helper removal is unverified.'
    return [ordered]@{partial_provisioning_cleanup=$true;directory_file_id=$State.directory_file_id;absence_verified=$true;primary_execution_not_started=$true}
}

function Assert-ProtectedRecoveryCopy($Copy, [Security.Principal.SecurityIdentifier]$ControllerSid) {
    $directory=Get-RecoveryObject $Copy.directory.path $ControllerSid $true
    $file=Get-RecoveryObject $Copy.executable.path $ControllerSid $false
    Assert-RecoveryIdentity $Copy.directory $directory
    Assert-RecoveryIdentity $Copy.executable $file
    $entries=@(Get-ChildItem -LiteralPath $Copy.directory.path -Force)
    Assert-Lab ($entries.Count -eq 1 -and $entries[0].FullName -ceq $Copy.executable.path) 'Recovery directory contains an unexpected object.'
    return [ordered]@{directory=$directory;executable=$file}
}

function Remove-ProtectedRecoveryCopy($Copy, [Security.Principal.SecurityIdentifier]$ControllerSid) {
    $before=Assert-ProtectedRecoveryCopy $Copy $ControllerSid
    [IO.File]::Delete($Copy.executable.path)
    [IO.Directory]::Delete($Copy.directory.path,$false)
    Assert-Lab (-not (Test-Path -LiteralPath $Copy.directory.path)) 'Protected recovery directory removal is unverified.'
    return [ordered]@{verified_before_removal=$before; executable_removed=$true; directory_removed=$true; absence_verified=$true}
}


function Build-ServiceCustody([string]$BuildRoot, [string]$B0BuildRoot, [string]$EvidenceRoot) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    Assert-Lab (Test-Path -LiteralPath $vswhere -PathType Leaf) 'TOOLCHAIN_UNAVAILABLE: vswhere.exe'
    $discovery = Invoke-BoundedProcess $vswhere @('-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath') $repo 15
    Assert-Lab (-not $discovery.timed_out -and $discovery.exit_code -eq 0 -and [bool]$discovery.stdout.Trim()) 'TOOLCHAIN_UNAVAILABLE: Visual C++ x64 installation'
    $vcvars = Join-Path $discovery.stdout.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
    Assert-Lab (Test-Path -LiteralPath $vcvars -PathType Leaf) 'TOOLCHAIN_UNAVAILABLE: vcvars64.bat'
    $source = Join-Path $repo 'native\windows\h3_service_custody'
    $b0source = Join-Path $repo 'native\windows\h3_probe'
    $generated = Join-Path $B0BuildRoot 'generated'
    $toolProbe = Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt = Join-Path $EvidenceRoot 'toolchain.json'
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    $binary = Join-Path $BuildRoot 'h3_service_custody.exe'
    foreach ($path in @($vcvars,$BuildRoot,$B0BuildRoot,$source,$b0source,$generated,$toolProbe,$toolReceipt,$pwsh)) {
        Assert-Lab ($path -notmatch '[%"!\r\n]') 'Unsupported batch metacharacter in build path.'
    }
    @'
param([string]$Output)
$ErrorActionPreference = 'Stop'
$tools = @()
foreach ($name in @('cl.exe','link.exe')) {
    $path = (Get-Command $name -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $item = Get-Item -LiteralPath $path
    $tools += [ordered]@{name=$name; path=$path; file_version=$item.VersionInfo.FileVersion; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
}
[ordered]@{schema='continuityos.h3.service-custody-toolchain/v1'; tools=$tools; vc_tools_version=$env:VCToolsVersion; windows_sdk_version=$env:WindowsSDKVersion; sdk_root=$env:WindowsSdkDir; target_architecture=$env:VSCMD_ARG_TGT_ARCH; handwritten_warning_policy='/W4 /WX'} |
    ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Output -Encoding utf8NoBOM
'@ | Set-Content -LiteralPath $toolProbe -Encoding utf8NoBOM
    $batch = Join-Path $BuildRoot 'build.cmd'
    @"
@echo off
setlocal DisableDelayedExpansion
call "$vcvars"
if errorlevel 1 exit /b %errorlevel%
"$pwsh" -NoLogo -NoProfile -NonInteractive -File "$toolProbe" -Output "$toolReceipt"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\host.obj" "$source\h3_service_custody_host.c"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\service.obj" "$source\h3_service_custody_service.c"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\custody_common.obj" "$source\h3_service_custody_common.c"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\probe.obj" "$source\h3_service_custody_probe.c"
if errorlevel 1 exit /b %errorlevel%
link.exe /NOLOGO /WX /MACHINE:X64 /OUT:"$binary" "$BuildRoot\host.obj" "$BuildRoot\service.obj" "$BuildRoot\custody_common.obj" "$BuildRoot\probe.obj" "$B0BuildRoot\common.obj" "$B0BuildRoot\client_stub.obj" Rpcrt4.lib Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib Netapi32.lib User32.lib Shell32.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled = Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot $BuildTimeoutSeconds
    Write-Receipt (Join-Path $EvidenceRoot 'compile-command.json') $compiled
    Assert-Lab (-not $compiled.timed_out -and $compiled.exit_code -eq 0) 'SERVICE_CUSTODY_COMPILE_FAILED: see compile-command.json.'
    $artifacts = @()
    foreach ($path in @($binary,(Join-Path $BuildRoot 'host.obj'),(Join-Path $BuildRoot 'service.obj'),(Join-Path $BuildRoot 'custody_common.obj'),(Join-Path $BuildRoot 'probe.obj'),(Join-Path $B0BuildRoot 'common.obj'),(Join-Path $B0BuildRoot 'client_stub.obj'))) {
        $item = Get-FileEvidence $path ([IO.Path]::GetFileName($path))
        if ($path -ceq $binary) {
            $item['authenticode_status'] = [string](Get-AuthenticodeSignature -LiteralPath $path).Status
            $item['artifact_use'] = 'LAB_BINARY_NOT_PRODUCTION_ADMITTED'
        }
        $artifacts += $item
    }
    Write-Receipt (Join-Path $EvidenceRoot 'native-artifacts.json') $artifacts
    return $binary
}

function Get-SidDigest([string]$Sid) {
    $identity=[Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes=[byte[]]::new($identity.BinaryLength)
    $identity.GetBinaryForm($bytes,0)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Resolve-ServiceProfileIdentity([string]$ProtectedStdout, [string]$Nonce, [string]$InstallRoot) {
    Assert-Lab ([Text.Encoding]::UTF8.GetByteCount($ProtectedStdout) -le 1048576) 'Profile SID source exceeds the native receipt budget.'
    $events=@()
    foreach ($line in ($ProtectedStdout -split '\r?\n')) {
        if (-not $line.Trim()) { continue }
        $document=[Text.Json.JsonDocument]::Parse($line)
        try {
            Assert-Lab ($document.RootElement.ValueKind -eq [Text.Json.JsonValueKind]::Object) 'Profile SID source is not a native event.'
            $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($property in $document.RootElement.EnumerateObject()) {
                Assert-Lab ($keys.Add($property.Name)) 'Duplicate property in profile SID source.'
                Assert-Lab ($property.Value.ValueKind -notin @([Text.Json.JsonValueKind]::Array,[Text.Json.JsonValueKind]::Object)) 'Nested native profile SID source is invalid.'
            }
        }
        finally { $document.Dispose() }
        $events+=($line | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
    }
    $layout=Get-OneEvent $events 'h3s_layout'
    $serviceName='cos_h3b_'+$Nonce
    Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.service_name -ceq $serviceName -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE)) 'Profile SID source is not bound to this owned installation.'
    Assert-True $layout.protected_ledger 'profile SID protected ledger source'
    [void](Assert-NamesAbsent $events 'before' $Nonce)
    $configuration=Get-OneEvent $events 'h3s_service_config' @{phase='before'}
    Assert-True $configuration.valid 'profile SID service configuration'
    $command='"{0}" "--service" "{1}"' -f (Join-Path $InstallRoot 'bin\service.exe'),(Join-Path $InstallRoot 'ownership.bin')
    Assert-Lab ($configuration.name -ceq $serviceName -and $configuration.account -ceq ('NT SERVICE\'+$serviceName) -and $configuration.sid_type -eq 1 -and $configuration.service_type -eq 16 -and $configuration.start_type -eq 3 -and $configuration.binary_path_sha256_utf16le -ceq (Get-TextSha256 $command -Utf16LE)) 'Profile SID service name/command differs from the owned receipt.'
    $sid=$configuration.service_sid
    Assert-Lab ($sid -is [string] -and $sid -cmatch '^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$') 'Only an observed virtual-service SID is eligible for profile diagnostics.'
    $canonical=[Security.Principal.SecurityIdentifier]::new($sid)
    Assert-Lab ($canonical.Value -ceq $sid -and $configuration.service_sid_sha256 -ceq (Get-SidDigest $sid)) 'Profile SID binary digest or canonical representation differs.'
    return [ordered]@{sid=$sid;sid_sha256=$configuration.service_sid_sha256;service_name=$serviceName;nonce=$Nonce;source='PROTECTED_PRIMARY_STDOUT_VALID_SERVICE_CONFIG_BEFORE';source_stdout_sha256=(Get-TextSha256 $ProtectedStdout)}
}

function Invoke-ServiceProfileObservation([string]$Phase, $ServiceIdentity, [bool]$NativeExitConfirmed,
    $ProtectedCopy, [Security.Principal.SecurityIdentifier]$ControllerSid, [hashtable]$Lifecycle) {
    $observation=[ordered]@{schema='continuityos.h3.exact-service-profile-observation/v1';phase=$Phase;read_only=$true;diagnostic_only=$true;native_exit_confirmed=$NativeExitConfirmed;status='NOT_RUN';identity=$ServiceIdentity;operation_timeout_seconds=3;process_timeout_seconds=8;process=$null;query=$null;diagnostic_failure=$null;lifecycle=$Lifecycle}
    try {
        Assert-Lab ($Phase -cin @('after_primary','after_recovery') -and $NativeExitConfirmed) 'Profile observation requires the corresponding native invocation to have exited.'
        Assert-Lab ($null -ne $ServiceIdentity -and $ServiceIdentity.sid -cmatch '^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$') 'Profile observation has no authoritative exact service SID.'
        [void](Assert-ProtectedRecoveryCopy $ProtectedCopy $ControllerSid)
        # Trusted inline code; never load a diagnostic script from attacker-writable build/evidence paths.
        # The CIM deadline is supplemented by an actual disposable-process watchdog.
        $script=@'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
$sid='__OBSERVED_SERVICE_SID__'
$filter="SID = '$sid'"
$watch=[Diagnostics.Stopwatch]::StartNew()
$result=[ordered]@{schema='continuityos.h3.exact-service-profile-query/v1';sid=$sid;namespace='root/cimv2';class_name='Win32_UserProfile';filter=$filter;read_only=$true;query_attempted=$false;query_succeeded=$false;row_count=$null;profile=$null;error_type=$null;error_message=$null;hresult=$null;cim_native_error_code=$null;fully_qualified_error_id=$null;started_at_utc=[DateTimeOffset]::UtcNow.ToString('o');finished_at_utc=$null;elapsed_milliseconds=$null}
try {
    if ($sid -cnotmatch '^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$') { throw 'Exact virtual-service SID required.' }
    Import-Module -Name (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1') -ErrorAction Stop
    $result.query_attempted=$true
    $profiles=@(CimCmdlets\Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_UserProfile -Filter $filter -Property SID,Loaded,refCount,LocalPath,Special -OperationTimeoutSec 3 -ErrorAction Stop)
    $result.row_count=$profiles.Count
    if ($profiles.Count -gt 1) { throw 'Exact profile query returned multiple rows.' }
    if ($profiles.Count -eq 1) {
        $profile=$profiles[0]
        if ($profile.SID -cne $sid) { throw 'Profile provider returned a different SID; unrelated fields are not retained.' }
        $result.profile=[ordered]@{SID=$profile.SID;Loaded=$profile.Loaded;refCount=$profile.refCount;LocalPath=$profile.LocalPath;Special=$profile.Special}
    }
    $result.query_succeeded=$true
}
catch {
    $result.error_type=$_.Exception.GetType().FullName
    $result.error_message=$_.Exception.Message
    $result.hresult=$_.Exception.HResult
    $result.fully_qualified_error_id=$_.FullyQualifiedErrorId
    if ($null -ne $_.Exception.PSObject.Properties['NativeErrorCode']) { $result.cim_native_error_code=[string]$_.Exception.NativeErrorCode }
}
finally {
    $watch.Stop()
    $result.elapsed_milliseconds=$watch.ElapsedMilliseconds
    $result.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
}
$result | ConvertTo-Json -Depth 6 -Compress | Write-Output
if ($result.query_succeeded) { exit 0 }
exit 1
'@
        $script=$script.Replace('__OBSERVED_SERVICE_SID__',$ServiceIdentity.sid)
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
        $process=Invoke-BoundedProcess -Executable (Join-Path $PSHOME 'pwsh.exe') -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WorkingDirectory $ProtectedCopy.directory.path -TimeoutSeconds 8 -MaxOutputBytes 65536 -Lifecycle $Lifecycle
        $observation.process=$process
        if ($process.stdout.Trim()) { $observation.query=$process.stdout | ConvertFrom-Json -AsHashtable -ErrorAction Stop }
        Assert-Lab (-not $process.timed_out -and $process.exit_code -eq 0 -and $Lifecycle.termination_verified -and $process.stderr -ceq '') 'Bounded profile observation did not return a clean query result.'
        $query=$observation.query
        Assert-Lab ($null -ne $query -and $query.schema -ceq 'continuityos.h3.exact-service-profile-query/v1' -and $query.sid -ceq $ServiceIdentity.sid -and $query.namespace -ceq 'root/cimv2' -and $query.class_name -ceq 'Win32_UserProfile' -and $query.filter -ceq ("SID = '"+$ServiceIdentity.sid+"'")) 'Profile query is not bound to the exact authorized SID.'
        foreach ($field in @('read_only','query_attempted','query_succeeded')) { Assert-True $query[$field] "profile query.$field" }
        foreach ($field in @('row_count','elapsed_milliseconds')) { Assert-Integer $query[$field] "profile query.$field" }
        Assert-Lab ($query.row_count -in @(0,1) -and $query.elapsed_milliseconds -ge 0) 'Profile query observations are malformed.'
        if ($query.row_count -eq 0) { Assert-Lab ($null -eq $query.profile) 'An absent profile must not carry invented fields.' }
        else {
            Assert-Lab ($null -ne $query.profile -and $query.profile.SID -ceq $ServiceIdentity.sid) 'Profile row SID differs from the bound service.'
            foreach ($field in @('Loaded','Special')) { Assert-Lab ($null -eq $query.profile[$field] -or $query.profile[$field] -is [bool]) "Profile $field has an unexpected type." }
            if ($null -ne $query.profile.refCount) { Assert-Integer $query.profile.refCount 'profile refCount';Assert-Lab ($query.profile.refCount -ge 0) 'Profile refCount cannot be negative.' }
            Assert-Lab ($null -eq $query.profile.LocalPath -or ($query.profile.LocalPath -is [string] -and $query.profile.LocalPath.Length -le 4096)) 'Profile LocalPath has an unexpected type/size.'
        }
        $observation.status='OBSERVED'
    }
    catch { $observation.status='UNAVAILABLE_OR_FAILED';$observation.diagnostic_failure=$_.Exception.Message }
    return $observation
}

function Assert-ProfileObservations([object[]]$Observations, $ServiceIdentity) {
    Assert-Lab ($Observations.Count -eq 2 -and $null -ne $ServiceIdentity) 'Both bounded exact-SID profile observations are required for a complete successful receipt.'
    foreach ($phase in @('after_primary','after_recovery')) {
        $matches=@($Observations | Where-Object { $_.phase -ceq $phase })
        Assert-Lab ($matches.Count -eq 1) 'Profile observation phase is missing or duplicated.'
        $record=$matches[0]
        Assert-Lab ($record.status -ceq 'OBSERVED' -and $record.identity.sid -ceq $ServiceIdentity.sid -and $record.identity.sid_sha256 -ceq $ServiceIdentity.sid_sha256) 'A failed/unbound diagnostic is not verified profile evidence.'
        foreach ($field in @('read_only','diagnostic_only','native_exit_confirmed')) { Assert-True $record[$field] "profile observation.$field" }
        Assert-True $record.lifecycle.termination_verified 'profile diagnostic child termination'
        Assert-Lab ($record.query.row_count -eq 0 -and $null -eq $record.query.profile) 'Native cleanup success conflicts with the post-exit exact-SID profile observation.'
    }
}

function Assert-ObservedToken([object[]]$Events, [string]$Role, [string]$Phase,
                              [long]$ObservedPid, [string]$ExpectedSid) {
    $token=Get-OneEvent $Events 'h3s_token' @{role=$Role;phase=$Phase}
    foreach ($field in @('pid','appcontainer','integrity_rid','elevated','elevation_type','restricted_count','group_count','privilege_count','dangerous_privilege_count','session_id')) { Assert-Integer $token[$field] "token.$field" }
    Assert-Lab ($token.pid -eq $ObservedPid -and $ObservedPid -gt 0 -and $token.user_sid -ceq $ExpectedSid -and $token.user_sid_sha256 -ceq (Get-SidDigest $ExpectedSid)) 'Token is not bound to the expected actual process/SID.'
    Assert-True $token.primary 'primary token'
    Assert-True $token.valid 'measured token policy'
    Assert-Lab ($token.appcontainer -eq 0 -and $token.authentication_id -is [string] -and $token.authentication_id -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Token type/logon identity is missing.'
    $groups=@($Events | Where-Object { $_.event -ceq 'h3s_token_group' -and $_.role -ceq $Role -and $_.phase -ceq $Phase })
    $privileges=@($Events | Where-Object { $_.event -ceq 'h3s_token_privilege' -and $_.role -ceq $Role -and $_.phase -ceq $Phase })
    Assert-Lab ($groups.Count -eq $token.group_count -and $groups.Count -gt 0 -and $privileges.Count -eq $token.privilege_count) 'Token raw group/privilege rows are incomplete.'
    $seenGroups=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($group in $groups) {
        Assert-Integer $group.pid 'group PID'
        Assert-Integer $group.attributes 'group attributes'
        Assert-Lab ($group.pid -eq $ObservedPid -and $group.sid -is [string] -and $group.sid -cmatch '^S-[0-9]+(?:-[0-9]+)+$' -and $seenGroups.Add($group.sid)) 'Duplicate/malformed/unbound group observation.'
    }
    $dangerous=@('SeDebugPrivilege','SeTcbPrivilege','SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege','SeCreateTokenPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeLoadDriverPrivilege','SeRelabelPrivilege')
    $seenPrivileges=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $dangerousCount=0
    foreach ($privilege in $privileges) {
        Assert-Integer $privilege.pid 'privilege PID'
        Assert-Integer $privilege.attributes 'privilege attributes'
        Assert-Lab ($privilege.pid -eq $ObservedPid -and $privilege.name -is [string] -and $privilege.name -cmatch '^Se[A-Za-z]+Privilege$' -and $seenPrivileges.Add($privilege.name)) 'Duplicate/malformed/unbound privilege observation.'
        if ($dangerous -ccontains $privilege.name) { ++$dangerousCount }
    }
    Assert-Lab ($token.dangerous_privilege_count -eq $dangerousCount) 'Dangerous privilege summary differs from raw privileges.'
    $adminPresent=$seenGroups.Contains('S-1-5-32-544')
    Assert-Lab ($token.admin_sid_present -is [bool] -and $token.admin_sid_present -eq $adminPresent) 'Administrator membership summary differs from raw groups.'
    if ($Role -ceq 'controller') {
        Assert-Lab ($adminPresent -and $token.elevated -eq 1 -and $token.integrity_rid -ge 12288) 'Controller is not the measured elevated provisioning actor.'
    }
    else {
        Assert-Lab (-not $adminPresent -and $dangerousCount -eq 0 -and $token.restricted_count -eq 0) 'A restricted/admin/bypass-capable token does not satisfy this actor contract.'
        if ($Role -ceq 'standard') {
            Assert-Lab ($token.integrity_rid -eq 8192 -and $token.elevated -eq 0 -and $token.elevation_type -eq 1 -and $seenGroups.Contains('S-1-5-32-545')) 'Actor is not the fresh ordinary Medium standard-user token.'
        }
        else {
            Assert-Lab ($privileges.Count -eq 1 -and $privileges[0].name -ceq 'SeChangeNotifyPrivilege') 'Service principal has privileges beyond the configured single privilege.'
        }
    }
    return $token
}

function Assert-CompleteCleanup($Cleanup, [bool]$Recovery) {
    Assert-Lab ($Cleanup.recovery -is [bool] -and $Cleanup.recovery -eq $Recovery) 'Cleanup mode is not bound to this invocation.'
    foreach ($field in @('children_stopped','service_absent','profiles_absent','account_absent','private_ui_closed','logs_preserved','controls_removed','fixture_removed','cleanup_complete')) { Assert-True $Cleanup[$field] "cleanup.$field" }
    Assert-Lab ($Cleanup.profile_absence_scope -ceq 'SID_REGISTRATION_AND_DELETE_API') 'Profile cleanup scope is missing.'
}

function Assert-NamesAbsent([object[]]$Events, [string]$Phase, [string]$Nonce) {
    $absence=Get-OneEvent $Events 'h3s_absence' @{phase=$Phase}
    Assert-Lab ($absence.nonce -ceq $Nonce -and $absence.user_name -ceq ('h3b_'+$Nonce.Substring(0,16)) -and $absence.service_name -ceq ('cos_h3b_'+$Nonce)) 'Absence lookup is not bound to exact owned names/nonce.'
    foreach ($field in @('account_status','service_error','manager_error')) { Assert-Integer $absence[$field] "absence.$field" }
    foreach ($field in @('service_query_attempted','account_absent','service_absent','valid')) { Assert-True $absence[$field] "absence.$field" }
    Assert-Lab ($absence.account_status -eq 2221 -and $absence.service_error -eq 1060 -and $absence.manager_error -eq 0) 'Missing permission/infrastructure failure is not confirmed account/service absence.'
    return $absence
}

function Assert-DiagnosticFields($Record, [string]$Names) {
    $fields=$Names.Split(' ',[StringSplitOptions]::RemoveEmptyEntries)
    Assert-Lab ($Record.Keys.Count -eq $fields.Count) 'Diagnostic event contains missing or unexpected fields.'
    foreach ($field in $fields) { Assert-Lab (@($Record.Keys) -ccontains $field) "Missing diagnostic field: $field" }
    Assert-True $Record.diagnostic_only 'diagnostic-only boundary'
}

function Assert-ProfileMetadata([object[]]$Events, [string]$Role, [string]$ExpectedSid = '') {
    $before=Get-OneEvent $Events 'h3s_profile_metadata' @{role=$Role;phase='before_delete'}
    $after=Get-OneEvent $Events 'h3s_profile_metadata' @{role=$Role;phase='after_delete'}
    Assert-Lab ([Array]::IndexOf($Events,$before) -lt [Array]::IndexOf($Events,$after)) 'Registry diagnostics do not surround the owned profile cleanup.'
    foreach ($record in @($before,$after)) {
        Assert-DiagnosticFields $record 'event role phase sid sid_error sid_json_error hku_open_error hku_close_error hku_present profile_list_open_error profile_list_close_error profile_list_present state_query_error state refcount_query_error refcount read_only diagnostic_only'
        Assert-True $record.read_only 'registry diagnostic read-only boundary'
        Assert-Integer $record.sid_error 'registry diagnostic SID conversion error'
        Assert-Lab ($record.sid_error -eq 0 -and $record.sid_json_error -eq 0 -and $record.sid -is [string] -and ([Security.Principal.SecurityIdentifier]::new($record.sid)).Value -ceq $record.sid) 'Registry diagnostic SID is not a successful canonical observation.'
        Assert-Lab ($record.sid -ceq $before.sid -and (-not $ExpectedSid -or $record.sid -ceq $ExpectedSid)) 'Registry diagnostic targets a different SID.'
        foreach ($prefix in @('hku','profile_list')) {
            $errorField=$prefix+'_open_error';$closeField=$prefix+'_close_error';$presentField=$prefix+'_present'
            Assert-Integer $record[$errorField] "registry diagnostic.$errorField"
            if ($record[$errorField] -eq 0) {
                Assert-True $record[$presentField] "registry diagnostic.$presentField"
                Assert-Integer $record[$closeField] "registry diagnostic.$closeField"
                Assert-Lab ($record[$closeField] -eq 0) 'Registry diagnostic handle closure failed.'
            }
            elseif ($record[$errorField] -eq 2) {
                Assert-False $record[$presentField] "registry diagnostic.$presentField"
                Assert-Lab ($null -eq $record[$closeField]) 'An absent registry key must not claim handle closure.'
            }
            else { Assert-Lab ($null -eq $record[$presentField] -and $null -eq $record[$closeField]) 'Registry access failure must retain unknown presence.' }
        }
        foreach ($name in @('state','refcount')) {
            $errorField=$name+'_query_error'
            if ($record.profile_list_open_error -eq 0) {
                Assert-Integer $record[$errorField] "registry diagnostic.$errorField"
                if ($record[$errorField] -eq 0) { Assert-Integer $record[$name] "registry diagnostic.$name";Assert-Lab ($record[$name] -ge 0) 'Registry DWORD observation cannot be negative.' }
                else { Assert-Lab ($null -eq $record[$name]) 'Missing/failed registry value must remain unknown.' }
            }
            else { Assert-Lab ($null -eq $record[$errorField] -and $null -eq $record[$name]) 'An unopened profile key must not claim value queries.' }
        }
    }
}

function Assert-PipeDiagnostic($Record, [long]$ExpectedPid, [string]$ControllerSid) {
    Assert-DiagnosticFields $Record 'event role pid client_access owner_dacl_query_error label_query_error owner_dacl_decode_error label_decode_error owner_sid_error owner_sid_json_error owner_sid owner_dacl_sddl_error owner_dacl_sddl_json_error owner_dacl_sddl label_sddl_error label_sddl_json_error label_sddl owner_dacl_hash_ok owner_dacl_sha256 label_hash_ok label_sha256 dacl_present dacl_protected label_present label_rid label_policy diagnostic_only'
    foreach ($field in @('pid','client_access','owner_dacl_query_error','label_query_error')) { Assert-Integer $Record[$field] "pipe diagnostic.$field" }
    Assert-Lab ($Record.role -ceq 'controller' -and $Record.pid -eq $ExpectedPid -and $Record.client_access -eq 1048707) 'Pipe diagnostic differs from the actual controller and shared client mask.'
    foreach ($field in @('owner_dacl_decode_error','label_decode_error','owner_sid_error','owner_sid_json_error','owner_dacl_sddl_error','owner_dacl_sddl_json_error','label_sddl_error','label_sddl_json_error','label_rid','label_policy')) { if ($null -ne $Record[$field]) { Assert-Integer $Record[$field] "pipe diagnostic.$field" } }
    foreach ($field in @('owner_dacl_hash_ok','label_hash_ok','dacl_present','dacl_protected','label_present')) { Assert-Lab ($null -eq $Record[$field] -or $Record[$field] -is [bool]) "Pipe $field must retain boolean/unknown truth." }
    foreach ($prefix in @('owner_dacl','label')) {
        $queryError=$prefix+'_query_error';$hashOk=$prefix+'_hash_ok';$hash=$prefix+'_sha256';$sddl=$prefix+'_sddl';$sddlError=$prefix+'_sddl_error';$jsonError=$prefix+'_sddl_json_error'
        if ($Record[$queryError] -ne 0) {
            foreach ($field in @($hashOk,$hash,$sddl,$sddlError,$jsonError,($prefix+'_decode_error'))) { Assert-Lab ($null -eq $Record[$field]) 'Failed SD query must not claim dependent observations.' }
        }
        else {
            Assert-Lab ($Record[$hashOk] -is [bool]) 'An attempted SD hash needs its actual outcome.'
            if ($Record[$hashOk]) { Assert-Hash $Record[$hash] "pipe diagnostic.$hash" }
            else { Assert-Lab ($null -eq $Record[$hash]) 'Failed SD hashing must not invent a digest.' }
            if ($Record[$sddlError] -eq 0 -and $Record[$jsonError] -eq 0) { Assert-Lab ($Record[$sddl] -is [string]) 'Successful SD conversion must retain its actual SDDL.' }
            else { Assert-Lab ($null -eq $Record[$sddl]) 'Failed SD conversion must not invent SDDL.' }
        }
    }
    if ($null -ne $Record.owner_sid) { Assert-Lab ($Record.owner_sid -ceq $ControllerSid -and $Record.owner_sid_error -eq 0 -and $Record.owner_sid_json_error -eq 0) 'Observed pipe owner differs from its provisioning controller.' }
    if ($Record.owner_dacl_query_error -eq 0 -and $Record.owner_dacl_decode_error -eq 0) { foreach ($field in @('dacl_present','dacl_protected')) { Assert-True $Record[$field] "pipe diagnostic.$field" } }
    if ($Record.label_query_error -eq 0 -and $Record.label_decode_error -eq 0 -and $Record.label_present -eq $true) {
        Assert-Integer $Record.label_rid 'observed mandatory label RID';Assert-Integer $Record.label_policy 'observed mandatory label policy'
    }
    else { Assert-Lab ($null -eq $Record.label_rid -and $null -eq $Record.label_policy) 'Absent/unknown label must not invent an implicit integrity level.' }
}

function Assert-PreconnectTokenDiagnostic($Record, $ServiceBound, $ServiceToken) {
    Assert-DiagnosticFields $Record 'event role pid creation_time client_access token_open_error user_query_error user_sid_decode_error user_sid_error user_sid_json_error user_sid_hash_ok user_sid user_sid_sha256 integrity_query_error integrity_decode_error integrity_rid elevation_query_error elevated type_query_error token_type primary expected_sid_match token_close_error controller_bound diagnostic_only'
    foreach ($field in @('pid','client_access','token_open_error')) { Assert-Integer $Record[$field] "preconnect diagnostic.$field" }
    Assert-Lab ($Record.role -ceq 'service' -and $Record.pid -eq $ServiceBound.pid -and $Record.creation_time -ceq $ServiceBound.creation_time -and $Record.client_access -eq 1048707) 'Preconnect diagnostic is not the subsequently measured original SCM process.'
    Assert-False $Record.controller_bound 'preconnect observation is not controller-bound authority'
    foreach ($field in @('user_query_error','user_sid_decode_error','user_sid_error','user_sid_json_error','integrity_query_error','integrity_decode_error','integrity_rid','elevation_query_error','elevated','type_query_error','token_type','token_close_error')) { if ($null -ne $Record[$field]) { Assert-Integer $Record[$field] "preconnect diagnostic.$field" } }
    foreach ($field in @('user_sid_hash_ok','primary','expected_sid_match')) { Assert-Lab ($null -eq $Record[$field] -or $Record[$field] -is [bool]) "Preconnect $field must retain boolean/unknown truth." }
    if ($Record.token_open_error -ne 0) {
        foreach ($field in @('user_query_error','user_sid_decode_error','user_sid_error','user_sid_json_error','user_sid_hash_ok','user_sid','user_sid_sha256','integrity_query_error','integrity_decode_error','integrity_rid','elevation_query_error','elevated','type_query_error','token_type','primary','expected_sid_match','token_close_error')) { Assert-Lab ($null -eq $Record[$field]) 'Unopened token must not claim dependent observations.' }
    }
    else { Assert-Lab ($Record.token_close_error -eq 0) 'Preconnect diagnostic token closure failed.' }
    if ($null -ne $Record.user_sid) { Assert-Lab ($Record.user_sid -ceq $ServiceToken.user_sid -and $Record.user_sid_error -eq 0 -and $Record.user_sid_json_error -eq 0) 'Preconnect TokenUser differs from later original-handle token observation.' }
    if ($Record.user_sid_hash_ok -eq $true) { Assert-Lab ($Record.user_sid_sha256 -ceq $ServiceToken.user_sid_sha256) 'Preconnect SID digest differs from the observed SCM principal.' }
    else { Assert-Lab ($null -eq $Record.user_sid_sha256) 'Unknown/failed SID hashing must not invent a digest.' }
    if ($null -ne $Record.expected_sid_match) { Assert-True $Record.expected_sid_match 'preconnect observed expected SID match' }
    if ($null -ne $Record.integrity_rid) { Assert-Lab ($Record.integrity_query_error -eq 0 -and $Record.integrity_decode_error -eq 0 -and $Record.integrity_rid -eq $ServiceToken.integrity_rid) 'Preconnect integrity differs from the parent measurement.' }
    if ($null -ne $Record.elevated) { Assert-Lab ($Record.elevation_query_error -eq 0 -and $Record.elevated -eq $ServiceToken.elevated) 'Preconnect elevation differs from the parent measurement.' }
    if ($Record.type_query_error -eq 0 -and $null -ne $Record.type_query_error) { Assert-Lab ($Record.token_type -eq 1) 'Preconnect token type differs from the observed primary token.';Assert-True $Record.primary 'preconnect primary token' }
    else { Assert-Lab ($null -eq $Record.token_type -and $null -eq $Record.primary) 'Unknown token type must not claim primary-token evidence.' }
}

function Assert-ProbeJobLifecycle([object[]]$Events, [string]$Phase, [int]$Sequence, $Token) {
    $created=Get-OneEvent $Events 'h3s_probe_job_created' @{phase=$Phase}
    $before=Get-OneEvent $Events 'h3s_probe_job_membership' @{phase=$Phase;stage='before_assign'}
    $after=Get-OneEvent $Events 'h3s_probe_job_membership' @{phase=$Phase;stage='after_assign'}
    $retired=Get-OneEvent $Events 'h3s_probe_job_retired' @{phase=$Phase;context='probe_exit'}
    $schemas=@(
        @{record=$created;fields='event actor phase job_sequence name_is_null create_error limit_set_error limit_query_error limit_flags handle_query_error handle_flags valid'},
        @{record=$before;fields='event actor phase stage pid session_id job_sequence any_job_error in_any_job owned_job_error in_owned_job accounting_error total_processes active_processes total_terminated_processes valid'},
        @{record=$after;fields='event actor phase stage pid session_id job_sequence any_job_error in_any_job owned_job_error in_owned_job accounting_error total_processes active_processes total_terminated_processes valid'},
        @{record=$retired;fields='event actor phase context pid job_sequence child_created child_exit_confirmed child_wait_error terminate_attempted terminate_error accounting_error active_processes thread_close_error process_close_error job_close_error journal_clear_error valid'}
    )
    foreach ($schema in $schemas) {
        $record=$schema.record;$fields=$schema.fields.Split(' ',[StringSplitOptions]::RemoveEmptyEntries)
        Assert-Lab ($record.Keys.Count -eq $fields.Count) 'Probe job event contains missing or unexpected fields.'
        foreach ($field in $fields) { Assert-Lab (@($record.Keys) -ccontains $field) "Missing probe job field: $field" }
        Assert-Integer $record.job_sequence 'probe job sequence'
        Assert-Lab ($record.actor -ceq 'standard' -and $record.phase -ceq $Phase -and $record.job_sequence -eq $Sequence) 'Probe job sequencing metadata is not bound to the expected phase.'
        Assert-True $record.valid 'actual probe job lifecycle observation'
    }
    Assert-True $created.name_is_null 'fresh unnamed probe job'
    foreach ($field in @('create_error','limit_set_error','limit_query_error','handle_query_error')) {
        Assert-Integer $created[$field] "job creation.$field"
        Assert-Lab ($created[$field] -eq 0) 'Probe job creation/configuration query failed.'
    }
    foreach ($field in @('limit_flags','handle_flags')) { Assert-Integer $created[$field] "job creation.$field" }
    Assert-Lab ($created.limit_flags -eq 8192 -and ($created.handle_flags -band 1) -eq 0) 'Probe job lacks observed KILL_ON_JOB_CLOSE/noninheritance.'
    foreach ($membership in @($before,$after)) {
        foreach ($field in @('pid','session_id','any_job_error','owned_job_error','accounting_error','total_processes','active_processes','total_terminated_processes')) { Assert-Integer $membership[$field] "job membership.$field" }
        Assert-Lab ($membership.pid -eq $Token.pid -and $membership.session_id -eq $Token.session_id -and $membership.any_job_error -eq 0 -and $membership.owned_job_error -eq 0 -and $membership.accounting_error -eq 0) 'Job membership is not a successful observation of the held actual standard-user process.'
        Assert-Lab ($membership.in_any_job -is [bool] -and $membership.in_owned_job -is [bool]) 'Job membership must be an observed boolean.'
    }
    Assert-False $before.in_owned_job 'unassigned child in fresh probe job'
    Assert-Lab ($before.total_processes -eq 0 -and $before.active_processes -eq 0 -and $before.total_terminated_processes -eq 0) 'Fresh probe job already contains process history.'
    Assert-True $after.in_any_job 'assigned child job membership'
    Assert-True $after.in_owned_job 'assigned child exact owned-job membership'
    Assert-Lab ($after.total_processes -eq 1 -and $after.active_processes -eq 1 -and $after.total_terminated_processes -eq 0) 'Suspended assigned child lacks the expected actual job accounting.'
    foreach ($field in @('pid','child_wait_error','accounting_error','active_processes','thread_close_error','process_close_error','job_close_error','journal_clear_error')) { Assert-Integer $retired[$field] "job retirement.$field" }
    Assert-Lab ($retired.pid -eq $Token.pid) 'Job retirement belongs to a different held child.'
    foreach ($field in @('child_created','child_exit_confirmed')) { Assert-True $retired[$field] "job retirement.$field" }
    foreach ($field in @('child_wait_error','accounting_error','active_processes','thread_close_error','process_close_error','job_close_error','journal_clear_error')) { Assert-Lab ($retired[$field] -eq 0) 'Probe job retirement/owned child/journal clearance is incomplete.' }
    Assert-Lab ($retired.terminate_attempted -is [bool]) 'Job termination attempt must retain actual truth.'
    if ($retired.terminate_attempted) { Assert-Integer $retired.terminate_error 'job termination error';Assert-Lab ($retired.terminate_error -eq 0) 'Attempted owned-job termination failed.' }
    else { Assert-Lab ($null -eq $retired.terminate_error) 'An unattempted termination must not invent a success code.' }
    $report=Get-OneEvent $Events 'h3s_report' @{phase=$Phase}
    $control=Get-OneEvent $Events 'h3s_control' @{phase=$Phase}
    $exit=Get-OneEvent $Events 'h3s_probe_exit' @{phase=$Phase}
    $order=@($created,$Token,$before,$after,$report,$control,$retired,$exit)
    for ($index=1;$index -lt $order.Count;++$index) {
        Assert-Lab ([Array]::IndexOf($Events,$order[$index-1]) -lt [Array]::IndexOf($Events,$order[$index])) 'Probe job creation/membership/report/retirement order differs from the held-child lifecycle.'
    }
    return $retired
}

function Assert-B0Evidence([string]$NativeEvidence, [hashtable]$Targets, $Pin,
                           $ServiceToken, $WrongpinToken, $B0) {
    foreach ($name in @('broker.stderr.log','verifier.stderr.log','wrongpin.stderr.log')) {
        $stderr=Get-FileEvidence (Join-Path $NativeEvidence $name) $name 1048576
        Assert-Lab ($stderr.bytes -eq 0) 'Unexpected B0 stderr requires review.'
    }
    $broker=@(Read-LabEvents (Join-Path $NativeEvidence 'broker.stdout.log') @('ready','callback','challenge','application'))
    $positive=@(Read-LabEvents (Join-Path $NativeEvidence 'verifier.stdout.log') @('result'))
    $negative=@(Read-LabEvents (Join-Path $NativeEvidence 'wrongpin.stdout.log') @('result'))
    $ready=Get-OneEvent $broker 'ready'
    Assert-Lab ($ready.pid -eq $Targets.broker -and $ready.public_key_sha256 -ceq $Pin.sha256 -and $Pin.bytes -eq 72) 'Actual broker public pin/process binding differs.'
    Assert-Hash $ready.interface_acl_sha256 'B0 interface ACL'
    Assert-False $ready.production_admitted 'B0 broker admission'
    $positiveResult=Get-OneEvent $positive 'result'
    $negativeResult=Get-OneEvent $negative 'result'
    foreach ($result in @($positiveResult,$negativeResult)) {
        foreach ($field in @('rpc_status','application_bytes_attempted','application_bytes_acknowledged','challenge_count')) { Assert-Integer $result[$field] "B0.$field" }
        Assert-Lab ($result.rpc_status -eq 0 -and $result.challenge_count -eq 1) 'B0 did not reach actual fresh signature verification.'
        Assert-False $result.production_admitted 'B0 client admission'
    }
    Assert-Lab ($positiveResult.verdict -ceq 'LAB_VERIFIED_CANARY_SENT' -and $positiveResult.reason -ceq 'FRESH_NATIVE_PROOF_AND_CANARY_ACK' -and $positiveResult.application_bytes_attempted -eq 32 -and $positiveResult.application_bytes_acknowledged -eq 32) 'Genuine B0 positive exchange is missing.'
    Assert-True $positiveResult.proof_verified 'B0 positive proof'
    Assert-Lab ($negativeResult.verdict -ceq 'HOLD' -and $negativeResult.reason -ceq 'SIGNATURE_INVALID' -and $negativeResult.application_bytes_attempted -eq 0 -and $negativeResult.application_bytes_acknowledged -eq 0) 'Wrong-pin negative did not reject a real signed challenge before application bytes.'
    Assert-False $negativeResult.proof_verified 'B0 wrong-pin proof'
    $challenges=@($broker | Where-Object { $_.event -ceq 'challenge' })
    Assert-Lab ($challenges.Count -eq 2) 'B0 must observe exactly the genuine and wrong-pin challenges.'
    $nonces=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($ObservedPid in @($Targets.verifier,$WrongpinToken.pid)) {
        $challenge=Get-OneEvent $broker 'challenge' @{client_pid=$ObservedPid}
        Assert-Lab ($challenge.signed_client_pid -eq $ObservedPid) 'Signed challenge caller differs from the measured client.'
        Assert-Hash $challenge.nonce_sha256 'B0 challenge nonce'
        Assert-Hash $challenge.transcript_sha256 'B0 challenge transcript'
        Assert-Lab ($nonces.Add($challenge.nonce_sha256)) 'B0 reused a challenge nonce.'
        Assert-False $challenge.relay 'B0 relay'
    }
    $application=Get-OneEvent $broker 'application'
    Assert-Lab ($application.bytes -eq 32 -and $application.cumulative_bytes -eq 32) 'Broker did not observe exactly one public 32-byte application frame.'
    $callbacks=@($broker | Where-Object { $_.event -ceq 'callback' })
    foreach ($callback in $callbacks) {
        foreach ($field in @('client_pid','opnum','impersonation_level','revert_status','appcontainer','integrity_rid','capability_count')) { Assert-Integer $callback[$field] "callback.$field" }
        Assert-True $callback.accepted 'B0 callback accepted'
        Assert-False $callback.null_session 'B0 null session'
        Assert-Lab ($callback.client_pid -in @($Targets.verifier,$WrongpinToken.pid) -and $callback.opnum -in @(0,1) -and $callback.impersonation_level -eq 1 -and $callback.revert_status -eq 0 -and $callback.appcontainer -eq 0 -and $callback.capability_count -eq 0 -and $callback.integrity_rid -eq $ServiceToken.integrity_rid -and $callback.token_user_sid_sha256 -ceq $ServiceToken.user_sid_sha256) 'B0 callback is not bound to the measured service-principal clients.'
        Assert-Lab (-not ($callback.client_pid -eq $WrongpinToken.pid -and $callback.opnum -eq 1)) 'Wrong-pin client reached application dispatch.'
    }
    foreach ($operation in @(0,1)) { Assert-Lab (@($callbacks | Where-Object { $_.client_pid -eq $Targets.verifier -and $_.opnum -eq $operation }).Count -ge 1) 'Positive B0 operation callback missing.' }
    Assert-Lab (@($callbacks | Where-Object { $_.client_pid -eq $WrongpinToken.pid -and $_.opnum -eq 0 }).Count -ge 1) 'Wrong-pin challenge callback missing.'
    foreach ($field in @('broker_pid','verifier_pid','wrongpin_pid','positive_exit','negative_exit','server_application_records')) { Assert-Integer $B0[$field] "h3s_b0.$field" }
    Assert-True $B0.valid 'parent B0 validation'
    Assert-Lab ($B0.broker_pid -eq $Targets.broker -and $B0.verifier_pid -eq $Targets.verifier -and $B0.wrongpin_pid -eq $WrongpinToken.pid -and $B0.positive_exit -eq 0 -and $B0.negative_exit -eq 10 -and $B0.server_application_records -eq 1) 'Parent B0 process/exit observations differ from raw receipts.'
    return [ordered]@{positive=$positiveResult;wrongpin=$negativeResult;broker_application_bytes=32;challenge_count=2}
}

function Assert-ServiceCustodyEvidence([string]$NativeEvidence, [string]$HostLog,
    [string]$InstallRoot, [string]$Nonce, $ServerEvidence, $VerifierEvidence,
    $NativeEvidenceBinary, [long]$ExpectedHostPid, [string]$ControllerSid) {
    $allowed=@('h3s_error','h3s_layout','h3s_absence','h3s_names_absent','h3s_account','h3s_image_copy','h3s_private_ui','h3s_profile','h3s_profile_metadata','h3s_profile_cleanup','h3s_pipe_security','h3s_service_config','h3s_service_binding','h3s_service_exit','h3s_child_binding','h3s_token','h3s_token_group','h3s_token_privilege','h3s_file','h3s_ancestor','h3s_process','h3s_report','h3s_log','h3s_control','h3s_probe_job_created','h3s_probe_job_membership','h3s_probe_job_retired','h3s_probe_exit','h3s_wrong_pin','h3s_b0','h3s_cleanup','h3s_summary')
    $events=@(Read-LabEvents $HostLog $allowed)
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_error' }).Count -eq 0) 'Native error events require failure review.'
    $layout=Get-OneEvent $events 'h3s_layout'
    Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE) -and $layout.service_name -ceq ('cos_h3b_'+$Nonce) -and $layout.user_name -ceq ('h3b_'+$Nonce.Substring(0,16))) 'Native layout is not bound to this exact fresh installation/nonce.'
    Assert-True $layout.program_files_installation 'Program Files installation'
    Assert-True $layout.protected_ledger 'authoritative protected ledger'
    Assert-Integer $layout.explicit_environment_keys 'environment key count'
    Assert-Lab ($layout.explicit_environment_keys -eq 4) 'Unexpected child environment contract.'
    $account=Get-OneEvent $events 'h3s_account'
    Assert-Lab ($account.name -ceq $layout.user_name -and $account.user_sid_sha256 -ceq (Get-SidDigest $account.user_sid)) 'Fresh account name/SID binding differs.'
    foreach ($field in @('created','comment_nonce_match','profile_absent_before','users_membership')) { Assert-True $account[$field] "account.$field" }
    $namesAbsent=Get-OneEvent $events 'h3s_names_absent'
    Assert-Lab ($namesAbsent.service_name -ceq $layout.service_name -and $namesAbsent.user_name -ceq $layout.user_name -and [Array]::IndexOf($events,$namesAbsent) -lt [Array]::IndexOf($events,$account)) 'Fresh owned names were not observed absent before account creation.'
    foreach ($field in @('service_absent','account_absent')) { Assert-True $namesAbsent[$field] "precreation absence.$field" }
    $absenceBefore=Assert-NamesAbsent $events 'before' $Nonce
    Assert-Lab ([Array]::IndexOf($events,$absenceBefore) -lt [Array]::IndexOf($events,$account)) 'Actual name-absence query did not precede account creation.'
    $configurationBefore=Get-OneEvent $events 'h3s_service_config' @{phase='before'}
    $configurationAfter=Get-OneEvent $events 'h3s_service_config' @{phase='after'}
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_service_config' }).Count -eq 2) 'Unexpected service configuration observations.'
    $serviceCommand='"{0}" "--service" "{1}"' -f (Join-Path $InstallRoot 'bin\service.exe'),(Join-Path $InstallRoot 'ownership.bin')
    foreach ($configuration in @($configurationBefore,$configurationAfter)) {
        foreach ($field in @('service_type','start_type','sid_type','recovery_action_count')) { Assert-Integer $configuration[$field] "service configuration.$field" }
        Assert-True $configuration.valid 'service configuration valid'
        Assert-Hash $configuration.security_sha256 'service security descriptor'
        Assert-Hash $configuration.start_name_sha256_utf16le 'observed service account text'
        Assert-Lab ($configuration.name -ceq $layout.service_name -and $configuration.account -ceq ('NT SERVICE\'+$layout.service_name) -and $configuration.service_type -eq 16 -and $configuration.start_type -eq 3 -and $configuration.sid_type -eq 1 -and $configuration.required_privileges -ceq 'SeChangeNotifyPrivilege' -and $configuration.recovery_action_count -eq 0) 'Service configuration/principal differs from the agreed virtual-account policy.'
        Assert-Lab ($configuration.binary_path_sha256_utf16le -ceq (Get-TextSha256 $serviceCommand -Utf16LE) -and $configuration.service_sid_sha256 -ceq (Get-SidDigest $configuration.service_sid)) 'Service command/SID evidence is not independently bound.'
    }
    foreach ($field in @('name','account','service_type','start_type','sid_type','required_privileges','recovery_action_count','binary_path_sha256_utf16le','start_name_sha256_utf16le','security_sha256','service_sid','service_sid_sha256')) { Assert-Lab ($configurationBefore[$field] -ceq $configurationAfter[$field]) "Service configuration changed: $field" }
    Assert-Lab ($account.user_sid -cne $ControllerSid -and $account.user_sid -cne $configurationBefore.service_sid -and $configurationBefore.service_sid -cne $ControllerSid) 'The three custody principals are not distinct.'
    $controller=Assert-ObservedToken $events 'controller' 'host' $ExpectedHostPid $ControllerSid
    Assert-PipeDiagnostic (Get-OneEvent $events 'h3s_pipe_security') $ExpectedHostPid $ControllerSid
    $binding=Get-OneEvent $events 'h3s_service_binding'
    foreach ($field in @('service_pid','pipe_client_pid','scm_state')) { Assert-Integer $binding[$field] "service binding.$field" }
    foreach ($field in @('first_pipe_instance','remote_clients_rejected','valid')) { Assert-True $binding[$field] "service binding.$field" }
    Assert-Lab ($binding.scm_state -eq 4 -and $binding.service_pid -gt 0 -and $binding.service_pid -eq $binding.pipe_client_pid) 'SCM running PID does not match the protected local pipe client.'
    $serviceToken=Assert-ObservedToken $events 'service' 'bound' $binding.service_pid $configurationBefore.service_sid
    $targets=@{controller=$ExpectedHostPid;service=$binding.service_pid}
    $tokens=@{controller=$controller;service=$serviceToken}
    $imageEvidence=@{controller=$NativeEvidenceBinary;service=$NativeEvidenceBinary;broker=$ServerEvidence;verifier=$VerifierEvidence;wrongpin=$VerifierEvidence}
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_child_binding' }).Count -eq 3) 'Missing/extra original child-handle bindings.'
    foreach ($role in @('broker','verifier','wrongpin')) {
        $child=Get-OneEvent $events 'h3s_child_binding' @{role=$role}
        foreach ($field in @('wrapper_pid','pid','tid')) { Assert-Integer $child[$field] "child binding.$field" }
        Assert-Lab ($child.wrapper_pid -eq $binding.service_pid -and $child.pid -gt 0 -and $child.tid -gt 0) 'Original child handles are not bound to the measured SCM wrapper.'
        Assert-True $child.original_handles_duplicated 'original child process/thread handles'
        Assert-True $child.valid 'child handle validation'
        $token=Assert-ObservedToken $events $role 'bound' $child.pid $configurationBefore.service_sid
        Assert-Lab ($token.authentication_id -ceq $serviceToken.authentication_id -and $token.session_id -eq $serviceToken.session_id -and $token.integrity_rid -eq $serviceToken.integrity_rid) 'B0 child did not retain the actual SCM logon/session/integrity identity.'
        $tokens[$role]=$token
        if ($role -cne 'wrongpin') { $targets[$role]=$child.pid }
        $bound=Get-OneEvent $events 'h3s_process' @{phase='bound';object=$role}
        Assert-Lab ($bound.pid -eq $child.pid -and $bound.image_sha256 -ceq $imageEvidence[$role].sha256) 'Bound child image differs from the actual build.'
        Assert-Lab ($bound.creation_time -is [string] -and $bound.creation_time -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Original child creation identity is malformed.'
        Assert-Hash $bound.security_sha256 'original child security descriptor'
        foreach ($field in @('alive','identity_match','suspended')) { Assert-True $bound[$field] "bound process.$field" }
    }
    $serviceBound=Get-OneEvent $events 'h3s_process' @{phase='bound';object='service'}
    Assert-Lab ($serviceBound.pid -eq $binding.service_pid -and $serviceBound.image_sha256 -ceq $NativeEvidenceBinary.sha256) 'SCM wrapper executable differs from the protected build.'
    foreach ($field in @('alive','identity_match')) { Assert-True $serviceBound[$field] "SCM process.$field" }
    Assert-False $serviceBound.suspended 'SCM wrapper suspended state'
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_process' }).Count -eq 12) 'Missing/extra process snapshots.'
    $livePids=[Collections.Generic.HashSet[long]]::new()
    foreach ($object in @('controller','service','broker','verifier')) {
        Assert-Lab ($livePids.Add([long]$targets[$object])) 'Live trusted target identities overlap.'
        $before=Get-OneEvent $events 'h3s_process' @{phase='before';object=$object}
        $after=Get-OneEvent $events 'h3s_process' @{phase='after';object=$object}
        foreach ($record in @($before,$after)) {
            Assert-Integer $record.pid 'trusted target PID'
            Assert-Lab ($record.pid -eq $targets[$object] -and $record.image_sha256 -ceq $imageEvidence[$object].sha256 -and $record.creation_time -is [string] -and $record.creation_time -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Trusted process path/creation identity differs.'
            Assert-Hash $record.security_sha256 'process security descriptor'
            foreach ($field in @('alive','identity_match')) { Assert-True $record[$field] "process.$field" }
            Assert-Lab ($record.suspended -is [bool] -and $record.suspended -eq ($object -ceq 'verifier')) 'Trusted process suspended/running state differs.'
        }
        foreach ($field in @('pid','image_sha256','creation_time','security_sha256')) { Assert-Lab ($before[$field] -ceq $after[$field]) "Trusted process changed: $object/$field" }
        if ($object -cne 'controller') {
            $bound=Get-OneEvent $events 'h3s_process' @{phase='bound';object=$object}
            foreach ($field in @('pid','image_sha256','creation_time','security_sha256')) { Assert-Lab ($before[$field] -ceq $bound[$field]) "Trusted process differs from original-handle binding: $object/$field" }
        }
    }
    $copies=@($events | Where-Object { $_.event -ceq 'h3s_image_copy' })
    Assert-Lab ($copies.Count -eq 4) 'Missing/extra protected image copy receipts.'
    $copySources=@{service_image=$NativeEvidenceBinary;probe_image=$NativeEvidenceBinary;broker_image=$ServerEvidence;verifier_image=$VerifierEvidence}
    foreach ($object in $copySources.Keys) {
        $copy=Get-OneEvent $events 'h3s_image_copy' @{object=$object}
        Assert-True $copy.source_match 'installed image matches source'
        Assert-Integer $copy.bytes 'installed image bytes'
        Assert-Lab ($copy.sha256 -ceq $copySources[$object].sha256 -and $copy.bytes -eq $copySources[$object].bytes) 'Installed copy differs from the actual built image.'
    }
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_file' }).Count -eq 16) 'Missing/extra file snapshots.'
    $files=@{}
    foreach ($object in @('service_image','broker_image','verifier_image','fixture_root','bin_dir','data_dir','run_dir','pin')) {
        $before=Get-OneEvent $events 'h3s_file' @{phase='before';object=$object}
        $after=Get-OneEvent $events 'h3s_file' @{phase='after';object=$object}
        $isDirectory=$object -cin @('fixture_root','bin_dir','data_dir','run_dir')
        foreach ($record in @($before,$after)) {
            Assert-True $record.expected_acl 'actual protected fixture ACL'
            Assert-Hash $record.security_sha256 'fixture security descriptor'
            Assert-Integer $record.bytes 'fixture bytes'
            Assert-Lab ($record.directory -is [bool] -and $record.directory -eq $isDirectory -and $record.file_id -is [string] -and $record.file_id -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}:[0-9a-f]{8}$') 'Fixture identity/type malformed.'
            if ($isDirectory) { Assert-Lab ($record.bytes -eq 0 -and $record.sha256 -ceq ('0'*64)) 'Directory content representation differs.' }
            else { Assert-Hash $record.sha256 'fixture content digest' }
        }
        foreach ($field in @('directory','file_id','security_sha256','bytes','sha256')) { Assert-Lab ($before[$field] -ceq $after[$field]) "Protected file changed: $object/$field" }
        if ($copySources.ContainsKey($object)) { Assert-Lab ($before.bytes -eq $copySources[$object].bytes -and $before.sha256 -ceq $copySources[$object].sha256) 'Protected image snapshot differs from built source.' }
        $files[$object]=$before
    }
    Assert-Lab ($files.pin.bytes -eq 72) 'Actual B0 pin is not a 72-byte public CNG blob.'
    $wrongPin=Get-OneEvent $events 'h3s_wrong_pin'
    Assert-Integer $wrongPin.bytes 'wrong-pin bytes'
    Assert-Hash $wrongPin.wrong_pin_sha256 'wrong-pin digest'
    foreach ($field in @('valid_p256_public_blob','unrelated')) { Assert-True $wrongPin[$field] "wrong-pin.$field" }
    Assert-Lab ($wrongPin.bytes -eq 72 -and $wrongPin.actual_pin_sha256 -ceq $files.pin.sha256 -and $wrongPin.wrong_pin_sha256 -cne $files.pin.sha256) 'Wrong-pin control is not a valid unrelated public key bound to the actual pin.'
    $ancestors=@(Get-Ancestors $InstallRoot)
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_ancestor' }).Count -eq $ancestors.Count) 'Parent ancestry inventory differs.'
    foreach ($ancestor in $ancestors) {
        $observed=Get-OneEvent $events 'h3s_ancestor' @{depth=$ancestor.depth}
        Assert-True $observed.ordinary_directory 'ordinary ancestor directory'
        Assert-Lab ($observed.path_sha256_utf16le -ceq $ancestor.path_sha256) 'Parent measured a different installation ancestor.'
    }
    $ui=Get-OneEvent $events 'h3s_private_ui'
    foreach ($field in @('station_created_only','explicit_acl','controller_restored')) { Assert-True $ui[$field] "private UI.$field" }
    foreach ($name in @('h3s_report','h3s_control','h3s_probe_job_created','h3s_probe_job_retired','h3s_probe_exit')) { Assert-Lab (@($events | Where-Object { $_.event -ceq $name }).Count -eq 3) "Missing/extra $name events." }
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_probe_job_membership' }).Count -eq 6) 'Missing/extra actual probe-job membership observations.'
    $serviceFacts=@{service_name_sha256=(Get-TextSha256 $layout.service_name -Utf16LE); start_name_sha256=$configurationBefore.start_name_sha256_utf16le; binary_path_sha256=$configurationBefore.binary_path_sha256_utf16le}
    $childSummaries=@()
    $jobRetirements=@()
    $jobSequence=0
    $previousRetired=$null
    foreach ($phase in @('artifacts','pin','processes')) {
        ++$jobSequence
        $token=Get-OneEvent $events 'h3s_token' @{role='standard';phase=$phase}
        [void](Assert-ObservedToken $events 'standard' $phase $token.pid $account.user_sid)
        $retired=Assert-ProbeJobLifecycle $events $phase $jobSequence $token
        $created=Get-OneEvent $events 'h3s_probe_job_created' @{phase=$phase}
        if ($null -ne $previousRetired) { Assert-Lab ([Array]::IndexOf($events,$previousRetired) -lt [Array]::IndexOf($events,$created)) 'A subsequent phase started before the preceding owned job retired.' }
        $previousRetired=$retired
        $jobRetirements+=$retired
        $phaseTargets=if ($phase -ceq 'artifacts') { @($targets.controller) } elseif ($phase -ceq 'pin') { @($targets.controller,$targets.service,$targets.broker) } else { @($targets.controller,$targets.service,$targets.broker,$targets.verifier) }
        Assert-Lab ($token.pid -notin $phaseTargets) 'Actor PID overlaps a simultaneous trusted process.'
        $name="nonadmin-$phase.ndjson"
        $path=Join-Path $NativeEvidence $name
        $reportBytes=Get-FileEvidence $path $name 131072
        $copied=Get-OneEvent $events 'h3s_report' @{phase=$phase}
        foreach ($field in @('pid','bytes')) { Assert-Integer $copied[$field] "copied report.$field" }
        foreach ($field in @('copied','valid')) { Assert-True $copied[$field] "copied report.$field" }
        Assert-Lab ($copied.actor -ceq 'standard' -and $copied.pid -eq $token.pid -and $copied.source_report -ceq $name -and $copied.bytes -eq $reportBytes.bytes -and $copied.sha256 -ceq $reportBytes.sha256) 'Copied report bytes/actor identity differ.'
        $childEvents=@(Read-LabEvents $path @('file_right','ancestor_right','process_right','service_right','scm_right','scm_connect','file_read','control_write','control_right','service_query','probe_summary'))
        $childSummaries+=Assert-ChildReport $childEvents $phase $ancestors $token.pid $targets $files $serviceFacts
        $exit=Get-OneEvent $events 'h3s_probe_exit' @{phase=$phase}
        $exitFields=@('event','actor','phase','pid','exit_code','exit_code_observed','exit_code_query_error','valid')
        Assert-Lab ($exit.Keys.Count -eq $exitFields.Count) 'Probe exit has missing or unexpected observation fields.'
        foreach ($field in $exitFields) { Assert-Lab (@($exit.Keys) -ccontains $field) "Missing probe exit field: $field" }
        foreach ($field in @('pid','exit_code','exit_code_query_error')) { Assert-Integer $exit[$field] "probe exit.$field" }
        Assert-True $exit.exit_code_observed 'held-child actual exit code observation'
        Assert-True $exit.valid 'probe exit valid'
        Assert-Lab ($exit.actor -ceq 'standard' -and $exit.pid -eq $token.pid -and $exit.exit_code -eq 0 -and $exit.exit_code_query_error -eq 0) 'Measured probe exit failed/differs; a sentinel or unknown code is not evidence.'
        $control=Get-OneEvent $events 'h3s_control' @{phase=$phase}
        foreach ($field in @('pid','bytes')) { Assert-Integer $control[$field] "parent control.$field" }
        Assert-True $control.match 'parent independent control read'
        Assert-Lab ($control.actor -ceq 'standard' -and $control.pid -eq $token.pid -and $control.source_report -ceq $name -and $control.bytes -eq 32 -and $control.sha256 -ceq (Get-TextSha256 $controlText)) 'Parent independent control differs from child bytes/process.'
    }
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_token' }).Count -eq 8) 'Missing/extra measured token groups.'
    foreach ($row in @($events | Where-Object { $_.event -cin @('h3s_token_group','h3s_token_privilege') })) {
        [void](Get-OneEvent $events 'h3s_token' @{role=$row.role;phase=$row.phase;pid=$row.pid})
    }
    $artifactsReport=Get-OneEvent $events 'h3s_report' @{phase='artifacts'}
    $pinReport=Get-OneEvent $events 'h3s_report' @{phase='pin'}
    $verifierBinding=Get-OneEvent $events 'h3s_child_binding' @{role='verifier'}
    Assert-Lab ([Array]::IndexOf($events,$artifactsReport) -lt [Array]::IndexOf($events,$serviceBound) -and [Array]::IndexOf($events,$pinReport) -lt [Array]::IndexOf($events,$verifierBinding)) 'Artifact/pin probes did not precede loading the corresponding trusted processes.'
    $rawLogs=@('service.ndjson','broker.stdout.log','broker.stderr.log','verifier.stdout.log','verifier.stderr.log','wrongpin.stdout.log','wrongpin.stderr.log')
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_log' }).Count -eq $rawLogs.Count) 'Missing/extra preserved service/B0 log records.'
    foreach ($name in $rawLogs) {
        $copy=Get-OneEvent $events 'h3s_log' @{source_report=$name}
        $file=Get-FileEvidence (Join-Path $NativeEvidence $name) $name 1048576
        foreach ($field in @('copied','valid')) { Assert-True $copy[$field] "preserved log.$field" }
        Assert-Integer $copy.bytes 'preserved log bytes'
        Assert-Lab ($copy.bytes -eq $file.bytes -and $copy.sha256 -ceq $file.sha256) 'Raw service/B0 log differs from the parent preserved bytes.'
    }
    $b0=Assert-B0Evidence $NativeEvidence $targets $files.pin $serviceToken $tokens.wrongpin (Get-OneEvent $events 'h3s_b0')
    $serviceEvents=@(Read-LabEvents (Join-Path $NativeEvidence 'service.ndjson') @('h3s_service_identity','h3s_service_preconnect_token','h3s_service_started','h3s_service_cleanup'))
    $serviceIdentity=Get-OneEvent $serviceEvents 'h3s_service_identity'
    Assert-Lab ($serviceIdentity.pid -eq $targets.service -and $serviceIdentity.creation_time -ceq $serviceBound.creation_time) 'SCM service log identity differs from its held original process.'
    $preconnect=Get-OneEvent $serviceEvents 'h3s_service_preconnect_token'
    Assert-PreconnectTokenDiagnostic $preconnect $serviceBound $serviceToken
    Assert-Lab ([Array]::IndexOf($serviceEvents,$preconnect) -gt [Array]::IndexOf($serviceEvents,$serviceIdentity)) 'Preconnect token does not follow its actual service identity receipt.'
    $started=Get-OneEvent $serviceEvents 'h3s_service_started'
    Assert-Lab ($started.pid -eq $targets.service) 'SCM service receipt has a different PID.'
    Assert-True $started.scm_dispatcher 'real SCM dispatcher'
    $serviceCleanup=Get-OneEvent $serviceEvents 'h3s_service_cleanup'
    Assert-Lab ($serviceCleanup.pid -eq $targets.service) 'SCM child-cleanup receipt belongs to another process.'
    foreach ($field in @('children_stopped','valid')) { Assert-True $serviceCleanup[$field] "service cleanup.$field" }
    $serviceExit=Get-OneEvent $events 'h3s_service_exit'
    Assert-Lab ($serviceExit.pid -eq $targets.service -and $serviceExit.creation_time -ceq $serviceBound.creation_time) 'Parent exit observation differs from the original SCM process.'
    foreach ($field in @('wrapper_exit_confirmed','child_cleanup_receipt')) { Assert-True $serviceExit[$field] "service exit.$field" }
    foreach ($role in @('standard','service')) {
        $profileSid=if ($role -ceq 'standard') { $account.user_sid } else { $configurationBefore.service_sid }
        Assert-ProfileMetadata $events $role $profileSid
        $profile=Get-OneEvent $events 'h3s_profile_cleanup' @{role=$role}
        foreach ($field in @('absent_before_use','absent_after','valid')) { Assert-True $profile[$field] "profile cleanup.$field" }
        Assert-Integer $profile.win32_error 'profile cleanup error'
        Assert-Lab ($profile.win32_error -eq 0 -and $profile.present_before_cleanup -is [bool] -and $profile.deleted -is [bool] -and ($profile.deleted -or -not $profile.present_before_cleanup)) 'Profile cleanup result is incomplete.'
    }
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_profile_cleanup' }).Count -eq 2) 'Missing/extra profile cleanup observations.'
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_profile_metadata' }).Count -eq 4) 'Missing/extra exact-SID registry diagnostic observations.'
    $cleanup=Get-OneEvent $events 'h3s_cleanup'
    Assert-CompleteCleanup $cleanup $false
    $absenceAfter=Assert-NamesAbsent $events 'after' $Nonce
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_absence' }).Count -eq 2 -and [Array]::IndexOf($events,$absenceAfter) -gt [Array]::IndexOf($events,$cleanup)) 'Missing/extra final name-absence observations after cleanup.'
    Assert-Lab (-not (Test-Path -LiteralPath $InstallRoot)) 'Native fixture removal is not reflected in the filesystem.'
    $summary=Get-OneEvent $events 'h3s_summary'
    Assert-Lab ($summary.status -ceq 'R7B1B_STANDARD_USER_SERVICE_CUSTODY_PASS') 'Native primary summary is not the bounded lab PASS.'
    foreach ($field in @('reports','controls','fixed_denials_expected','fixed_denials','ancestor_count','ancestor_denials_expected','ancestor_denials')) { Assert-Integer $summary[$field] "native summary.$field" }
    Assert-Lab ($summary.reports -eq 3 -and $summary.controls -eq 3 -and $summary.fixed_denials -eq 85 -and $summary.fixed_denials_expected -eq 85 -and $summary.ancestor_count -eq $ancestors.Count -and $summary.ancestor_denials -eq (5*$ancestors.Count) -and $summary.ancestor_denials_expected -eq (5*$ancestors.Count)) 'Native summary differs from exact raw observation counts.'
    foreach ($field in @('files_stable','processes_stable','b0_verified','cleanup_complete')) { Assert-True $summary[$field] "native summary.$field" }
    foreach ($field in @('production_c0','t11','t12','t40','full_r7b1')) { Assert-Lab ($summary[$field] -ceq 'HOLD') 'Lab evidence must preserve the production boundary.' }
    Assert-Lab ($summary.l37 -ceq 'PARKED') 'Lab evidence must preserve L37 PARKED.'
    return [ordered]@{status='PASS_OBSERVED_R7B1B_ONLY'; child_reports=$childSummaries; probe_job_retirements=$jobRetirements; fixed_denials=85; ancestor_count=$ancestors.Count; ancestor_denials=(5*$ancestors.Count); controls_verified=3; standard_user_sid_sha256=$account.user_sid_sha256; service_sid_sha256=$configurationBefore.service_sid_sha256; b0=$b0; cleanup_verified=$true; profile_absence_scope='SID_REGISTRATION_AND_DELETE_API';final_names_absent=$absenceAfter}
}

function Assert-RecoveryEvidence([string]$Log, [string]$InstallRoot,
    [string]$NativeEvidence, [string]$Nonce, [bool]$PrimaryValidated) {
    $events=@(Read-LabEvents $Log @('h3s_error','h3s_absence','h3s_profile_metadata','h3s_profile_cleanup','h3s_log','h3s_service_exit','h3s_token','h3s_token_group','h3s_token_privilege','h3s_cleanup','h3s_recovery'))
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_error' }).Count -eq 0) 'Recovery emitted an error.'
    $result=Get-OneEvent $events 'h3s_recovery'
    Assert-Lab ($result.nonce -ceq $Nonce -and $result.status -cin @('OWNED_CLEANUP_COMPLETE','ALREADY_ABSENT')) 'Recovery is incomplete or ownership is unknown.'
    foreach ($field in @('cleanup_complete','root_absent','service_absent','account_absent')) { Assert-True $result[$field] "recovery.$field" }
    Assert-False $result.promotes_primary_result 'recovery result promotion'
    Assert-Lab ($result.profiles_independently_rechecked -is [bool]) 'Recovery profile evidence scope is malformed.'
    $absence=Assert-NamesAbsent $events 'recovery' $Nonce
    Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_absence' }).Count -eq 1) 'Recovery has ambiguous name-absence evidence.'
    if ($result.status -ceq 'OWNED_CLEANUP_COMPLETE') {
        Assert-CompleteCleanup (Get-OneEvent $events 'h3s_cleanup') $true
        $profileRows=@($events | Where-Object { $_.event -ceq 'h3s_profile_cleanup' })
        $profileRoles=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($profile in $profileRows) {
            Assert-Lab ($profile.role -cin @('standard','service') -and $profileRoles.Add($profile.role)) 'Recovery profile role is duplicate or unknown.'
            Assert-ProfileMetadata $events $profile.role
            foreach ($field in @('absent_before_use','absent_after','valid')) { Assert-True $profile[$field] "recovery profile.$field" }
            Assert-Integer $profile.win32_error 'recovery profile error'
            Assert-Lab ($profile.win32_error -eq 0 -and $profile.present_before_cleanup -is [bool] -and $profile.deleted -is [bool] -and ($profile.deleted -or -not $profile.present_before_cleanup)) 'Recovery profile observation is incomplete.'
        }
        Assert-Lab ($result.profiles_independently_rechecked -eq ($profileRows.Count -eq 2)) 'Recovery profile scope differs from the independently observed known SID registrations.'
        Assert-Lab (@($events | Where-Object { $_.event -ceq 'h3s_profile_metadata' }).Count -eq (2*$profileRows.Count)) 'Recovery registry diagnostics differ from the known owned profile cleanup calls.'
        $exitRows=@($events | Where-Object { $_.event -ceq 'h3s_service_exit' })
        Assert-Lab ($exitRows.Count -le 1) 'Recovery contains duplicate service exit observations.'
        if ($exitRows.Count -eq 1) {
            $serviceExit=$exitRows[0]
            Assert-Integer $serviceExit.pid 'recovery service PID'
            Assert-Lab ($serviceExit.pid -gt 0 -and $serviceExit.creation_time -is [string] -and $serviceExit.creation_time -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Recovery service identity is malformed.'
            foreach ($field in @('wrapper_exit_confirmed','child_cleanup_receipt')) { Assert-True $serviceExit[$field] "recovery service exit.$field" }
        }
        $tokenRows=@($events | Where-Object { $_.event -ceq 'h3s_token' })
        Assert-Lab ($tokenRows.Count -le 1) 'Recovery contains duplicate service cleanup tokens.'
        if ($tokenRows.Count -eq 1) {
            $token=$tokenRows[0]
            Assert-Lab ($exitRows.Count -eq 1 -and $token.role -ceq 'service' -and $token.phase -ceq 'cleanup') 'Recovery token is outside the measured wrapper-exit check.'
            [void](Assert-ObservedToken $events 'service' 'cleanup' $serviceExit.pid $token.user_sid)
        }
        foreach ($row in @($events | Where-Object { $_.event -cin @('h3s_token_group','h3s_token_privilege') })) {
            [void](Get-OneEvent $events 'h3s_token' @{role=$row.role;phase=$row.phase;pid=$row.pid})
        }
    }
    else {
        Assert-False $result.profiles_independently_rechecked 'already-absent profile recheck'
        Assert-Lab (@($events | Where-Object { $_.event -cin @('h3s_cleanup','h3s_profile_cleanup','h3s_profile_metadata','h3s_service_exit','h3s_token','h3s_token_group','h3s_token_privilege','h3s_log') }).Count -eq 0) 'Already-absent recovery must not fabricate cleanup or token observations.'
    }
    Assert-Lab (-not (Test-Path -LiteralPath $InstallRoot) -and -not (Test-Path -LiteralPath (Join-Path $NativeEvidence 'control'))) 'Owned install/control directory remains after recovery.'
    return [ordered]@{status=$result.status;cleanup_complete=$true;final_names_absent=$absence;profile_rechecked_in_recovery=$result.profiles_independently_rechecked;primary_profile_validation_available=$PrimaryValidated;promotes_primary_result=$false}
}

if (-not $IsWindows -or -not [Environment]::Is64BitProcess) { throw 'This lab requires a disposable Windows x64 runner.' }
Assert-Lab ($env:GITHUB_ACTIONS -ceq 'true' -and $env:ImageOS -ceq 'win22') 'This privileged lab is limited to its disposable Windows 2022 GitHub Actions job.'
Assert-Lab ([bool]$env:RUNNER_TEMP -and [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) 'RUNNER_TEMP must identify the disposable runner directory.'
$tempRoot=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\','/')
if (-not $OutputRoot) { $OutputRoot=Join-Path $tempRoot 'h3-service-custody-lab' }
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot).TrimEnd('\','/')
Assert-Lab ($OutputRoot -cmatch '^[A-Za-z]:\\' -and $OutputRoot.StartsWith($tempRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'OutputRoot must be a drive-absolute child of RUNNER_TEMP.'
Assert-NoReparseAncestry $OutputRoot
Assert-Lab (-not (Test-Path -LiteralPath $OutputRoot)) 'OutputRoot must be fresh.'
$programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$programFiles=[IO.Path]::GetFullPath($programFiles).TrimEnd('\','/')
Assert-NoReparseAncestry $programFiles
$nonceBytes=[Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
$nonce=[Convert]::ToHexString($nonceBytes).ToLowerInvariant()
$installRoot=Join-Path $programFiles ('ContinuityOS_H3_ServiceLab_'+$nonce)
$recoveryRoot=Join-Path $programFiles ('ContinuityOS_H3_Recovery_'+$nonce)
Assert-Lab (-not (Test-Path -LiteralPath $installRoot) -and -not (Test-Path -LiteralPath $recoveryRoot)) 'Owned installation/helper names must be fresh.'
$buildRoot=Join-Path $OutputRoot 'build'
$evidenceRoot=Join-Path $OutputRoot 'evidence'
$nativeEvidence=Join-Path $OutputRoot 'native-evidence'
$b0Root=Join-Path $OutputRoot 'b0'
New-Item -ItemType Directory -Path $buildRoot,$evidenceRoot,$nativeEvidence | Out-Null
$receipt=[ordered]@{
    schema='continuityos.h3.service-custody-lab/v1'; stage='R7B1B_STANDARD_USER_SERVICE_CUSTODY_LAB'; status='NOT_RUN';
    started_at_utc=[DateTimeOffset]::UtcNow.ToString('o'); expected_source_sha=$ExpectedSourceSha.ToLowerInvariant(); nonce=$nonce;
    production_c0='HOLD';t11='HOLD';t12='HOLD';t40='HOLD';full_r7b1='HOLD';l37='PARKED';
    production_admission='NOT_PRODUCTION_ADMITTED';production_execution_authority='NONE';production_can_execute=$false;
    lab_execution_authority='AUTHORIZED_DISPOSABLE_CI';lab_scope='DISPOSABLE_STANDARD_USER_AND_VIRTUAL_SERVICE_PUBLIC_FIXTURES';
    host_identity_sha256=(Get-TextSha256 ([Environment]::MachineName));
    architecture=[string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture;
    os_description=[Runtime.InteropServices.RuntimeInformation]::OSDescription;
    image_os=$env:ImageOS;image_version=$env:ImageVersion;runner_environment=$env:RUNNER_ENVIRONMENT;
    github_run_id=$env:GITHUB_RUN_ID;github_run_attempt=$env:GITHUB_RUN_ATTEMPT;github_job=$env:GITHUB_JOB;
    install_root=$installRoot;recovery_root=$recoveryRoot;
    primary_timeout_seconds=$harnessTimeoutSeconds;recovery_timeout_seconds=$recoveryTimeoutSeconds;build_timeout_seconds=$BuildTimeoutSeconds;
    profile_diagnostic_process_timeout_seconds=8;profile_diagnostic_operation_timeout_seconds=3
}
$exitCode=1
$primaryValidated=$false
$recoveryValidated=$false
$helperRemoved=$false
$sourceStable=$false
$curationComplete=$false
$nativeAttempted=$false
$recoveryAttempted=$false
$native=$null
$recovery=$null
$serviceProfileIdentity=$null
$profileDiagnostics=@()
$profileDiagnosticsVerified=$false
$profileDiagnosticLifecycles=@{after_primary=@{started=$false;pid=0;termination_verified=$false};after_recovery=@{started=$false;pid=0;termination_verified=$false}}
$copy=$null
$controllerSid=$null
$identity=$null
$provisioning=@{created=$false;path=$recoveryRoot;directory_file_id='';executable_created=$false;executable_path='';executable_file_id=''}
$primaryLifecycle=@{started=$false;pid=0;termination_verified=$false}
$recoveryLifecycle=@{started=$false;pid=0;termination_verified=$false}
try {
    $receipt['git_head']=Read-Git @('rev-parse','HEAD')
    $receipt['git_tree']=Read-Git @('rev-parse','HEAD^{tree}')
    Assert-Lab ($receipt.git_head -ceq $receipt.expected_source_sha -and -not (Read-Git @('status','--porcelain','--untracked-files=all'))) 'A clean exact committed Git baseline is required.'
    $receipt['git_clean_before']=$true
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $controllerSid=$identity.User
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    Assert-Lab ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $controllerSid.Value -cne 'S-1-5-18') 'An elevated non-System runner identity is required for this logon experiment.'
    $receipt['controller_sid_sha256']=Get-SidDigest $controllerSid.Value
    $osBuild=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $receipt['windows_build']=$osBuild.CurrentBuildNumber
    $receipt['windows_update_build_revision']=$osBuild.UBR
    $inputs=@()
    foreach ($relative in @('native/windows/h3_service_custody/h3_service_custody.h','native/windows/h3_service_custody/h3_service_custody_host.c','native/windows/h3_service_custody/h3_service_custody_service.c','native/windows/h3_service_custody/h3_service_custody_common.c','native/windows/h3_service_custody/h3_service_custody_probe.c','native/windows/h3_probe/h3_probe.idl','native/windows/h3_probe/h3_probe_server.c','native/windows/h3_probe/h3_probe_client.c','native/windows/h3_probe/h3_probe_common.c','native/windows/h3_probe/h3_probe_common.h','scripts/windows/Run-H3NativeFeasibility.ps1','scripts/windows/Run-H3ServiceCustodyLab.ps1','.github/workflows/h3-service-custody-lab.yml','docs/H3_SERVICE_CUSTODY_R7B1B_20261129.md')) { $inputs+=Get-FileEvidence (Join-Path $repo $relative) $relative }
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $inputs
    $b0=Invoke-BoundedProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $repo 'scripts\windows\Run-H3NativeFeasibility.ps1'),'-ExpectedSourceSha',$receipt.expected_source_sha,'-OutputRoot',$b0Root,'-BuildTimeoutSeconds',[string]$BuildTimeoutSeconds,'-BuildOnly') $repo ($BuildTimeoutSeconds+30)
    Write-Receipt (Join-Path $evidenceRoot 'b0-build-command.json') $b0
    Assert-Lab (-not $b0.timed_out -and $b0.exit_code -eq 0) 'B0_BUILD_FAILED: see build receipts.'
    $b0Receipt=Get-Content -LiteralPath (Join-Path $b0Root 'evidence\run.json') -Raw | ConvertFrom-Json -AsHashtable
    Assert-Lab ($b0Receipt.status -ceq 'BUILD_PASS_NATIVE_CASES_NOT_RUN' -and $b0Receipt.git_head -ceq $receipt.git_head -and $b0Receipt.git_tree -ceq $receipt.git_tree -and $b0Receipt.compile_status -ceq 'PASS') 'B0 build receipt differs from the exact source.'
    Assert-True $b0Receipt.git_clean 'B0 clean baseline'
    $b0Build=Join-Path $b0Root 'build'
    $server=Join-Path $b0Build 'h3_probe_server.exe'
    $verifier=Join-Path $b0Build 'h3_probe_client.exe'
    $serverEvidence=Get-FileEvidence $server 'h3_probe_server.exe'
    $verifierEvidence=Get-FileEvidence $verifier 'h3_probe_client.exe'
    Write-Receipt (Join-Path $evidenceRoot 'b0-input-binaries.json') @($serverEvidence,$verifierEvidence)
    $binary=Build-ServiceCustody $buildRoot $b0Build $evidenceRoot
    Initialize-FileIdentityReader
    $copy=New-ProtectedRecoveryCopy $binary $recoveryRoot $controllerSid $provisioning
    Write-Receipt (Join-Path $evidenceRoot 'protected-recovery-copy.json') $copy
    [void](Assert-ProtectedRecoveryCopy $copy $controllerSid)
    $nativeAttempted=$true
    $native=Invoke-BoundedProcess -Executable $copy.executable.path -Arguments @('--lab',$installRoot,$nativeEvidence,$server,$verifier) -WorkingDirectory $recoveryRoot -TimeoutSeconds $harnessTimeoutSeconds -Lifecycle $primaryLifecycle
    Write-Receipt (Join-Path $evidenceRoot 'harness-command.json') $native
    $hostLog=Join-Path $evidenceRoot 'service-custody-host.stdout.ndjson'
    [IO.File]::WriteAllText($hostLog,$native.stdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $evidenceRoot 'service-custody-host.stderr.log'),$native.stderr,[Text.UTF8Encoding]::new($false))
    Assert-Lab (-not $native.timed_out -and $native.exit_code -eq 0 -and $primaryLifecycle.termination_verified) 'SERVICE_CUSTODY_NATIVE_FAILED: inspect native receipts.'
    Assert-Lab ($native.stderr -ceq '') 'SERVICE_CUSTODY_NATIVE_STDERR: unexpected diagnostics require review.'
    $receipt['observations']=Assert-ServiceCustodyEvidence $nativeEvidence $hostLog $installRoot $nonce $serverEvidence $verifierEvidence $copy.executable $native.pid $controllerSid.Value
    $primaryValidated=$true
}
catch {
    $receipt['status']='FAILED_OR_BLOCKED'
    $receipt['primary_failure']=$_.Exception.Message
}
finally {
    if ($nativeAttempted) {
        try {
            Assert-Lab ($primaryLifecycle.termination_verified -and $null -ne $native) 'The protected primary stdout/confirmed exit is unavailable for exact-SID diagnostics.'
            $serviceProfileIdentity=Resolve-ServiceProfileIdentity $native.stdout $nonce $installRoot
            $profileDiagnostics+=Invoke-ServiceProfileObservation 'after_primary' $serviceProfileIdentity $primaryLifecycle.termination_verified $copy $controllerSid $profileDiagnosticLifecycles.after_primary
        }
        catch {
            $receipt['service_profile_identity_failure']=$_.Exception.Message
            $profileDiagnostics+=[ordered]@{phase='after_primary';status='UNAVAILABLE_OR_FAILED';read_only=$true;diagnostic_only=$true;native_exit_confirmed=$primaryLifecycle.termination_verified;diagnostic_failure=$_.Exception.Message;lifecycle=$profileDiagnosticLifecycles.after_primary}
        }
        # A failed read-only diagnostic must never skip the existing owned recovery.
        try {
            Assert-Lab $primaryLifecycle.termination_verified 'Primary termination is unknown; concurrent recovery is prohibited.'
            [void](Assert-ProtectedRecoveryCopy $copy $controllerSid)
            $recoveryAttempted=$true
            $recovery=Invoke-BoundedProcess -Executable $copy.executable.path -Arguments @('--cleanup-owned',(Join-Path $installRoot 'ownership.bin'),$nonce) -WorkingDirectory $recoveryRoot -TimeoutSeconds $recoveryTimeoutSeconds -Lifecycle $recoveryLifecycle
            Write-Receipt (Join-Path $evidenceRoot 'recovery-command.json') $recovery
            $recoveryLog=Join-Path $evidenceRoot 'recovery.stdout.ndjson'
            [IO.File]::WriteAllText($recoveryLog,$recovery.stdout,[Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText((Join-Path $evidenceRoot 'recovery.stderr.log'),$recovery.stderr,[Text.UTF8Encoding]::new($false))
            Assert-Lab (-not $recovery.timed_out -and $recovery.exit_code -eq 0 -and $recoveryLifecycle.termination_verified -and $recovery.stderr -ceq '') 'Bounded owned recovery did not complete cleanly.'
            $receipt['recovery_observations']=Assert-RecoveryEvidence $recoveryLog $installRoot $nativeEvidence $nonce $primaryValidated
            $recoveryValidated=$true
        }
        catch { $receipt['recovery_failure']=$_.Exception.Message }
        finally {
            try {
                $profileDiagnostics+=Invoke-ServiceProfileObservation 'after_recovery' $serviceProfileIdentity ($recoveryAttempted -and $recoveryLifecycle.termination_verified) $copy $controllerSid $profileDiagnosticLifecycles.after_recovery
            }
            catch {
                $profileDiagnostics+=[ordered]@{phase='after_recovery';status='UNAVAILABLE_OR_FAILED';read_only=$true;diagnostic_only=$true;native_exit_confirmed=$recoveryLifecycle.termination_verified;diagnostic_failure=$_.Exception.Message;lifecycle=$profileDiagnosticLifecycles.after_recovery}
            }
        }
    }
    if ($primaryValidated -and $recoveryValidated) {
        try { Assert-ProfileObservations $profileDiagnostics $serviceProfileIdentity;$profileDiagnosticsVerified=$true }
        catch { $receipt['profile_diagnostic_validation_failure']=$_.Exception.Message }
    }
    try {
        $diagnosticsTerminated=@($profileDiagnosticLifecycles.Values | Where-Object { $_.started -and -not $_.termination_verified }).Count -eq 0
        Assert-Lab ((-not $nativeAttempted -or $primaryLifecycle.termination_verified) -and (-not $recoveryAttempted -or $recoveryLifecycle.termination_verified) -and $diagnosticsTerminated) 'Helper removal is blocked until native and diagnostic invocations are confirmed terminated.'
        if ($null -ne $copy) {
            $helperCleanup=Remove-ProtectedRecoveryCopy $copy $controllerSid
            Write-Receipt (Join-Path $evidenceRoot 'protected-recovery-cleanup.json') $helperCleanup
            $helperRemoved=$true
        }
        elseif ($provisioning.created) {
            Assert-Lab (-not $nativeAttempted) 'Partial provisioning cleanup cannot run after native effects.'
            $helperCleanup=Remove-PartialRecoveryCopy $provisioning
            Write-Receipt (Join-Path $evidenceRoot 'protected-recovery-cleanup.json') $helperCleanup
            $helperRemoved=$true
        }
    }
    catch {
        $receipt['helper_cleanup_failure']=$_.Exception.Message
        Write-Receipt (Join-Path $evidenceRoot 'protected-recovery-cleanup.json') ([ordered]@{status='FAILED_OR_BLOCKED';failure=$_.Exception.Message;provisioning=$provisioning;root_still_exists=(Test-Path -LiteralPath $recoveryRoot);absence_verified=$false})
    }
    try {
        Assert-Lab ((Read-Git @('rev-parse','HEAD')) -ceq $receipt.expected_source_sha -and -not (Read-Git @('status','--porcelain','--untracked-files=all'))) 'Source baseline changed during the service custody lab.'
        $sourceStable=$true
        $receipt['git_clean_after']=$true
    }
    catch { $receipt['baseline_after_failure']=$_.Exception.Message }
    try {
        foreach ($name in @('run.json','source-files.json','toolchain.json','compile-command.json','native-artifacts.json','generated-h3_probe.h','generated-h3_probe_c.c','generated-h3_probe_s.c')) { Copy-CuratedFile (Join-Path $b0Root 'evidence') $name (Join-Path $evidenceRoot 'b0-build') }
        foreach ($name in @('nonadmin-artifacts.ndjson','nonadmin-pin.ndjson','nonadmin-processes.ndjson','service.ndjson','broker.stdout.log','broker.stderr.log','verifier.stdout.log','verifier.stderr.log','wrongpin.stdout.log','wrongpin.stderr.log')) { Copy-CuratedFile $nativeEvidence $name (Join-Path $evidenceRoot 'native') }
        $curationComplete=$true
    }
    catch { $receipt['curation_failure']=$_.Exception.Message }
    $receipt['primary_validation_passed']=$primaryValidated
    $receipt['recovery_validation_passed']=$recoveryValidated
    $receipt['protected_helper_cleanup_verified']=$helperRemoved
    $receipt['primary_lifecycle']=$primaryLifecycle
    $receipt['recovery_lifecycle']=$recoveryLifecycle
    $receipt['profile_diagnostics']=$profileDiagnostics
    $receipt['profile_diagnostics_verified']=$profileDiagnosticsVerified
    $receipt['profile_diagnostic_lifecycles']=$profileDiagnosticLifecycles
    $receipt['helper_provisioning']=$provisioning
    $receipt['finished_at_utc']=[DateTimeOffset]::UtcNow.ToString('o')
    if ($primaryValidated -and $recoveryValidated -and $profileDiagnosticsVerified -and $helperRemoved -and $sourceStable -and $curationComplete) {
        $receipt['status']='PASS_R7B1B_STANDARD_USER_SERVICE_CUSTODY_ONLY'
        $exitCode=0
    }
    else { $receipt['status']='FAILED_OR_BLOCKED';$exitCode=1 }
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $receipt
    $receipt | ConvertTo-Json -Depth 24 | Write-Output
    if ($null -ne $identity) { $identity.Dispose() }
}
exit $exitCode
