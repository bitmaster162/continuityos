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
          [hashtable]$Lifecycle = $null, [hashtable]$TimeBounds = $null)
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
        if ($null -ne $TimeBounds) { $TimeBounds.start_call_before_utc=[DateTimeOffset]::UtcNow.ToString('o') }
        if (-not $process.Start()) { throw 'Process failed to start.' }
        $started = $true
        if ($null -ne $TimeBounds) { $TimeBounds.pid=$process.Id }
        if ($null -ne $Lifecycle) { $Lifecycle.started=$true; $Lifecycle.pid=$process.Id }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) {
            $process.Kill($true)
            if (-not $process.WaitForExit(5000)) { throw 'Process termination unverified.' }
        }
        if ($null -ne $TimeBounds) { $TimeBounds.termination_observed_at_utc=[DateTimeOffset]::UtcNow.ToString('o') }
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
                if ($terminated -and $null -ne $TimeBounds -and $null -eq $TimeBounds.termination_observed_at_utc) {
                    $TimeBounds.termination_observed_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
                }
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

function Assert-Fields($Record, [string[]]$Fields, [string]$Name) {
    Assert-Lab ($Record -is [Collections.IDictionary] -and $Record.Keys.Count -eq $Fields.Count) "Missing/extra fields: $Name"
    foreach ($field in $Fields) { Assert-Lab (@($Record.Keys) -ccontains $field) "Missing $Name field: $field" }
}

function Assert-UInt32($Value, [string]$Name, [switch]$Nullable) {
    if ($Nullable -and $null -eq $Value) { return }
    Assert-Integer $Value $Name
    Assert-Lab ($Value -ge 0 -and $Value -le 4294967295) "Unsigned DWORD required: $Name"
}

function Assert-NullableBoolean($Value, [string]$Name) {
    Assert-Lab ($null -eq $Value -or $Value -is [bool]) "Nullable boolean required: $Name"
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
    if ($Phase -cne 'processes') { Assert-Lab (@($Events | Where-Object { $_.event -cin @('scm_rpc_eei_record','scm_rpc_eei_summary') }).Count -eq 0) 'RPC observations are not permitted in a non-process probe phase.' }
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
    Assert-Lab (@($Events | Where-Object { $_.event -ceq 'scm_thread_token' }).Count -eq $connectionCount) 'Missing/extra SCM thread-token observation.'
    if ($connectionCount -eq 1) {
        $threadContext=Assert-ScmThreadToken (Get-OneEvent $Events 'scm_thread_token') $ExpectedPid
        Assert-Lab ($threadContext -ceq 'CONFIRMED_NO_THREAD_TOKEN') 'Full ordinary-actor admission requires confirmed absence of an SCM calling-thread token.'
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
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\logon.obj" "$source\h3_service_custody_logon.c"
if errorlevel 1 exit /b %errorlevel%
link.exe /NOLOGO /WX /MACHINE:X64 /OUT:"$binary" "$BuildRoot\host.obj" "$BuildRoot\service.obj" "$BuildRoot\custody_common.obj" "$BuildRoot\probe.obj" "$BuildRoot\logon.obj" "$B0BuildRoot\common.obj" "$B0BuildRoot\client_stub.obj" Rpcrt4.lib Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib Netapi32.lib User32.lib Shell32.lib Secur32.lib Authz.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled = Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot $BuildTimeoutSeconds
    Write-Receipt (Join-Path $EvidenceRoot 'compile-command.json') $compiled
    Assert-Lab (-not $compiled.timed_out -and $compiled.exit_code -eq 0) 'SERVICE_CUSTODY_COMPILE_FAILED: see compile-command.json.'
    $artifacts = @()
    foreach ($path in @($binary,(Join-Path $BuildRoot 'host.obj'),(Join-Path $BuildRoot 'service.obj'),(Join-Path $BuildRoot 'custody_common.obj'),(Join-Path $BuildRoot 'probe.obj'),(Join-Path $BuildRoot 'logon.obj'),(Join-Path $B0BuildRoot 'common.obj'),(Join-Path $B0BuildRoot 'client_stub.obj'))) {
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
    $events=@(Read-ProtectedEventText $ProtectedStdout)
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
    $identity=[ordered]@{sid=$sid;sid_sha256=$configuration.service_sid_sha256;service_name=$serviceName;nonce=$Nonce;source='PROTECTED_PRIMARY_STDOUT_VALID_SERVICE_CONFIG_BEFORE';source_stdout_sha256=(Get-TextSha256 $ProtectedStdout);logon_identity_status='UNAVAILABLE';logon_identity_failure=$null;authentication_id=$null;service_pid=$null;service_creation_time=$null;session_id=$null}
    try {
        $token=Get-OneEvent $events 'h3s_token' @{role='service';phase='bound'}
        [void](Assert-ObservedToken $events 'service' 'bound' $token.pid $sid)
        $binding=Get-OneEvent $events 'h3s_service_binding'
        $process=Get-OneEvent $events 'h3s_process' @{object='service';phase='bound'}
        Assert-True $binding.valid 'logon identity original service binding'
        Assert-True $process.identity_match 'logon identity original process image'
        Assert-Lab ($binding.service_pid -eq $token.pid -and $binding.pipe_client_pid -eq $token.pid -and $process.pid -eq $token.pid -and $process.creation_time -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Logon session source lacks the parent-bound original service process.'
        Assert-Lab ($token.authentication_id -cne '00000000:00000000') 'Zero is not an observed service logon session.'
        $identity.logon_identity_status='BOUND_ORIGINAL_SERVICE_TOKEN'
        $identity.authentication_id=$token.authentication_id
        $identity.service_pid=$token.pid
        $identity.service_creation_time=$process.creation_time
        $identity.session_id=$token.session_id
    }
    catch { $identity.logon_identity_failure=$_.Exception.Message }
    return $identity
}

function Invoke-ServiceProfileObservation([string]$Phase, $ServiceIdentity, [bool]$NativeExitConfirmed,
    $ProtectedCopy, [Security.Principal.SecurityIdentifier]$ControllerSid, [hashtable]$Lifecycle,
    [int]$TimeoutSeconds = 6) {
    $observation=[ordered]@{schema='continuityos.h3.exact-service-profile-observation/v1';phase=$Phase;read_only=$true;diagnostic_only=$true;native_exit_confirmed=$NativeExitConfirmed;status='NOT_RUN';identity=$ServiceIdentity;operation_timeout_seconds=3;process_timeout_seconds=$TimeoutSeconds;process=$null;query=$null;diagnostic_failure=$null;lifecycle=$Lifecycle}
    try {
        Assert-Lab ($TimeoutSeconds -ge 1 -and $TimeoutSeconds -le 6) 'Profile diagnostic execution budget is exhausted/invalid.'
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
        $process=Invoke-BoundedProcess -Executable (Join-Path $PSHOME 'pwsh.exe') -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WorkingDirectory $ProtectedCopy.directory.path -TimeoutSeconds $TimeoutSeconds -MaxOutputBytes 65536 -Lifecycle $Lifecycle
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

function Assert-LogonQueryRecord($Query, $ServiceIdentity, [long]$ObserverPid, [long]$ExitCode) {
    $fields=@('event','observer_pid','requested_authentication_id','expected_sid_sha256','input_win32_error','reason','query_attempted','query_ntstatus','query_win32_error','buffer_returned','returned_size','returned_authentication_id','returned_sid_sha256','authentication_id_match','sid_match','logon_type','session_id','buffer_free_attempted','free_ntstatus','free_win32_error','observation_status','read_only','diagnostic_only')
    Assert-Fields $Query $fields 'LSA observation'
    Assert-UInt32 $Query.observer_pid 'LSA observer PID'
    Assert-Lab ($Query.event -ceq 'h3s_logon_session_observation' -and $Query.observer_pid -eq $ObserverPid -and $ObserverPid -gt 0) 'LSA observation is not from the directly held observer process.'
    foreach ($field in @('read_only','diagnostic_only')) { Assert-True $Query[$field] "LSA.$field" }
    foreach ($field in @('query_attempted','buffer_free_attempted')) { Assert-Lab ($Query[$field] -is [bool]) "LSA boolean required: $field" }
    foreach ($field in @('input_win32_error','query_ntstatus','query_win32_error','returned_size','logon_type','session_id','free_ntstatus','free_win32_error')) { Assert-UInt32 $Query[$field] "LSA.$field" -Nullable }
    foreach ($field in @('buffer_returned','authentication_id_match','sid_match')) { Assert-NullableBoolean $Query[$field] "LSA.$field" }
    if ($null -ne $Query.requested_authentication_id) { Assert-Lab ($Query.requested_authentication_id -ceq $ServiceIdentity.authentication_id) 'LSA requested LUID differs from the original parent-bound service token.' }
    if ($null -ne $Query.expected_sid_sha256) { Assert-Hash $Query.expected_sid_sha256 'LSA expected SID';Assert-Lab ($Query.expected_sid_sha256 -ceq $ServiceIdentity.sid_sha256) 'LSA expected SID digest differs.' }
    if ($null -ne $Query.returned_authentication_id) {
        Assert-Lab ($Query.returned_authentication_id -is [string] -and $Query.returned_authentication_id -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$' -and $Query.authentication_id_match -is [bool] -and $Query.authentication_id_match -eq ($Query.returned_authentication_id -ceq $ServiceIdentity.authentication_id)) 'LSA returned LUID/match observation is inconsistent.'
    }
    else { Assert-Lab ($null -eq $Query.authentication_id_match) 'Unobserved returned LUID must not have a match result.' }
    if ($null -ne $Query.returned_sid_sha256) {
        Assert-Hash $Query.returned_sid_sha256 'LSA returned SID'
        Assert-Lab ($Query.sid_match -is [bool] -and $Query.sid_match -eq ($Query.returned_sid_sha256 -ceq $ServiceIdentity.sid_sha256)) 'LSA returned SID/match observation is inconsistent.'
    }
    else { Assert-Lab ($null -eq $Query.sid_match) 'Unobserved returned SID must not have a match result.' }
    $conclusive=$Query.observation_status -cin @('PRESENT_MATCHED','SESSION_NOT_FOUND')
    Assert-Lab ($Query.observation_status -cin @('PRESENT_MATCHED','SESSION_NOT_FOUND','QUERY_ERROR','INVALID_RETURN','IDENTITY_MISMATCH','NOT_ATTEMPTED','BUFFER_RELEASE_FAILED')) 'Unknown LSA observation status.'
    Assert-Lab ($ExitCode -eq $(if ($conclusive) { 0 } else { 1 })) 'LSA process exit does not agree with its observation status.'
    if ($Query.query_attempted) {
        Assert-Lab ($Query.requested_authentication_id -ceq $ServiceIdentity.authentication_id -and $Query.expected_sid_sha256 -ceq $ServiceIdentity.sid_sha256 -and $null -eq $Query.input_win32_error -and $null -ne $Query.query_ntstatus -and $null -ne $Query.query_win32_error -and $Query.buffer_returned -is [bool]) 'Attempted LSA query lacks bound inputs or actual statuses.'
        Assert-Lab ($Query.buffer_free_attempted -eq $Query.buffer_returned) 'An actual returned LSA buffer must have an observed release attempt.'
        if ($Query.query_ntstatus -ne 0 -or -not $Query.buffer_returned) {
            foreach ($field in @('returned_size','returned_authentication_id','returned_sid_sha256','authentication_id_match','sid_match','logon_type','session_id')) { Assert-Lab ($null -eq $Query[$field]) "LSA field was not observed after failed/empty query: $field" }
        }
        else { Assert-Lab ($Query.query_win32_error -eq 0 -and $null -ne $Query.returned_size) 'Successful LSA buffer lacks its observed size.' }
    }
    else {
        Assert-Lab ($Query.observation_status -ceq 'NOT_ATTEMPTED' -and -not $Query.buffer_free_attempted) 'Unattempted LSA query cannot claim a result or buffer release.'
        foreach ($field in @('query_ntstatus','query_win32_error','buffer_returned','returned_size','returned_authentication_id','returned_sid_sha256','authentication_id_match','sid_match','logon_type','session_id')) { Assert-Lab ($null -eq $Query[$field]) "Unattempted LSA query invented $field." }
    }
    if ($Query.buffer_free_attempted) { Assert-Lab ($null -ne $Query.free_ntstatus -and $null -ne $Query.free_win32_error) 'LSA buffer release lacks actual status.' }
    else { Assert-Lab ($null -eq $Query.free_ntstatus -and $null -eq $Query.free_win32_error) 'Unattempted LSA release must have null statuses.' }
    if ($null -ne $Query.logon_type -or $null -ne $Query.session_id) { Assert-Lab ($Query.authentication_id_match -eq $true -and $Query.sid_match -eq $true -and $null -ne $Query.logon_type -and $null -ne $Query.session_id) 'LSA session facts lack exact observed LUID/SID binding.' }
    switch -CaseSensitive ($Query.observation_status) {
        'PRESENT_MATCHED' {
            # Windows x64 SECURITY_LOGON_SESSION_DATA through the Sid member occupies 80 bytes.
            Assert-Lab ($Query.query_attempted -and $Query.query_ntstatus -eq 0 -and $Query.query_win32_error -eq 0 -and $Query.buffer_returned -eq $true -and $Query.returned_size -ge 80 -and $Query.authentication_id_match -eq $true -and $Query.sid_match -eq $true -and $null -ne $Query.logon_type -and $null -ne $Query.session_id -and $Query.buffer_free_attempted -and $Query.free_ntstatus -eq 0 -and $Query.free_win32_error -eq 0 -and $null -eq $Query.reason) 'LSA present identity or successful release is unproven.'
        }
        'SESSION_NOT_FOUND' { Assert-Lab ($Query.query_attempted -and $Query.query_ntstatus -eq 3221225567 -and $Query.query_win32_error -eq 1312 -and $Query.buffer_returned -eq $false -and -not $Query.buffer_free_attempted -and $null -eq $Query.reason) 'LSA absence requires exact STATUS_NO_SUCH_LOGON_SESSION, its mapped error, and no buffer.' }
        'QUERY_ERROR' { Assert-Lab ($Query.query_attempted -and $Query.query_ntstatus -ne 0 -and $Query.reason -ceq 'LSA_QUERY_FAILED' -and -not ($Query.query_ntstatus -eq 3221225567 -and $Query.query_win32_error -eq 1312 -and $Query.buffer_returned -eq $false)) 'LSA query-error status is inconsistent.' }
        'INVALID_RETURN' { Assert-Lab ($Query.query_attempted -and $Query.query_ntstatus -eq 0 -and $Query.reason -cin @('NULL_SUCCESS_BUFFER','RETURNED_SIZE_TOO_SMALL','INVALID_RETURNED_SID','RETURNED_SID_HASH_FAILED')) 'Malformed LSA return lacks a specific observed reason.' }
        'IDENTITY_MISMATCH' { Assert-Lab ($Query.query_attempted -and $Query.query_ntstatus -eq 0 -and $Query.buffer_returned -eq $true -and ($Query.authentication_id_match -eq $false -or $Query.sid_match -eq $false) -and $Query.reason -ceq 'RETURNED_IDENTITY_MISMATCH') 'LSA identity mismatch is unproven.' }
        'BUFFER_RELEASE_FAILED' { Assert-Lab ($Query.buffer_free_attempted -and $Query.free_ntstatus -ne 0 -and $Query.reason -ceq 'LSA_BUFFER_RELEASE_FAILED') 'LSA release failure lacks an actual failed release.' }
        'NOT_ATTEMPTED' { Assert-Lab ($Query.reason -cin @('INVALID_ARGUMENTS','SID_CONVERSION_FAILED','INVALID_SERVICE_SID','SID_COPY_FAILED','INPUT_BUFFER_RELEASE_FAILED','SID_HASH_FAILED')) 'Unattempted LSA query has no exact input-stage reason.' }
    }
    if ($Query.buffer_free_attempted -and $Query.observation_status -cne 'BUFFER_RELEASE_FAILED') { Assert-Lab ($Query.free_ntstatus -eq 0 -and $Query.free_win32_error -eq 0) 'A failed LSA buffer release must remain explicit.' }
    return $conclusive
}

function Invoke-ServiceLogonObservation([string]$Phase, $ServiceIdentity, [bool]$NativeExitConfirmed,
    $ProtectedCopy, [Security.Principal.SecurityIdentifier]$ControllerSid, [hashtable]$Lifecycle) {
    $record=[ordered]@{schema='continuityos.h3.exact-service-logon-observation/v1';phase=$Phase;read_only=$true;diagnostic_only=$true;native_exit_confirmed=$NativeExitConfirmed;status='NOT_ATTEMPTED';identity=$ServiceIdentity;process_timeout_seconds=2;process=$null;query=$null;schema_valid=$false;conclusive=$false;diagnostic_failure=$null;lifecycle=$Lifecycle}
    try {
        Assert-Lab ($Phase -cin @('after_primary','after_recovery') -and $NativeExitConfirmed) 'LSA observation requires confirmed native exit.'
        Assert-Lab ($null -ne $ServiceIdentity -and $ServiceIdentity.logon_identity_status -ceq 'BOUND_ORIGINAL_SERVICE_TOKEN' -and $ServiceIdentity.authentication_id -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Original service AuthenticationId is unavailable; no LUID fallback is allowed.'
        [void](Assert-ProtectedRecoveryCopy $ProtectedCopy $ControllerSid)
        $record.process=Invoke-BoundedProcess -Executable $ProtectedCopy.executable.path -Arguments @('--observe-logon-session',$ServiceIdentity.sid,$ServiceIdentity.authentication_id) -WorkingDirectory $ProtectedCopy.directory.path -TimeoutSeconds 2 -MaxOutputBytes 16384 -Lifecycle $Lifecycle
        $process=$record.process
        $queries=@(Read-ProtectedEventText $process.stdout @('h3s_logon_session_observation'))
        Assert-Lab ($queries.Count -eq 1) 'Expected one exact LSA observation record.'
        $record.query=$queries[0]
        Assert-Lab (-not $process.timed_out -and $Lifecycle.termination_verified -and $process.stderr -ceq '') 'LSA observer timeout/termination/stderr requires review.'
        $record.conclusive=Assert-LogonQueryRecord $record.query $ServiceIdentity $process.pid $process.exit_code
        $record.schema_valid=$true
        $record.status='OBSERVED'
    }
    catch { $record.status='UNAVAILABLE_OR_FAILED';$record.diagnostic_failure=$_.Exception.Message }
    return $record
}

function Invoke-ServiceDiagnosticPair([string]$Phase, $ServiceIdentity, [bool]$NativeExitConfirmed,
    $ProtectedCopy, [Security.Principal.SecurityIdentifier]$ControllerSid, [hashtable]$LogonLifecycle,
    [hashtable]$ProfileLifecycle) {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $logon=Invoke-ServiceLogonObservation $Phase $ServiceIdentity $NativeExitConfirmed $ProtectedCopy $ControllerSid $LogonLifecycle
    $remaining=[Math]::Min(6,[Math]::Floor((8000-$watch.ElapsedMilliseconds)/1000))
    $timedOut=$null -ne $logon.process -and $logon.process.timed_out
    if (-not $timedOut -and (-not $LogonLifecycle.started -or $LogonLifecycle.termination_verified) -and $remaining -ge 1) {
        $profile=Invoke-ServiceProfileObservation $Phase $ServiceIdentity $NativeExitConfirmed $ProtectedCopy $ControllerSid $ProfileLifecycle ([int]$remaining)
    }
    else {
        $profile=[ordered]@{schema='continuityos.h3.exact-service-profile-observation/v1';phase=$Phase;status='NOT_RUN_BUDGET_OR_OBSERVER_TERMINATION';read_only=$true;diagnostic_only=$true;native_exit_confirmed=$NativeExitConfirmed;identity=$ServiceIdentity;process=$null;query=$null;diagnostic_failure='Shared diagnostic budget exhausted, observer timed out, or observer termination is unconfirmed.';lifecycle=$ProfileLifecycle}
    }
    $watch.Stop()
    return [ordered]@{phase=$Phase;logon=$logon;profile=$profile;execution_budget_seconds=8;termination_confirmation_grace_seconds=5;elapsed_milliseconds=$watch.ElapsedMilliseconds;execution_budget_exceeded=($watch.ElapsedMilliseconds -gt 8000);promotes_native_result=$false}
}

function Read-ProfileEventXml([string]$Raw, [string]$Channel, [string]$ProviderGuid,
    [string]$Sid, [string]$Account, [string]$StartUtc, [string]$EndUtc) {
    # Only structured payload leaf values establish association. System/Security,
    # System/Execution, comments, attributes, paths and rendered messages do not.
    if ([Text.Encoding]::UTF8.GetByteCount($Raw) -gt 32768) { throw 'XML_SIZE_LIMIT' }
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null;$settings.MaxCharactersInDocument=32768
    $xmlInput=[IO.StringReader]::new($Raw);$reader=$null
    try {
        $reader=[Xml.XmlReader]::Create($xmlInput,$settings)
        $xml=[Xml.XmlDocument]::new();$xml.XmlResolver=$null;$xml.Load($reader)
    }
    finally { if ($null -ne $reader) { $reader.Dispose() };$xmlInput.Dispose() }
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('e','http://schemas.microsoft.com/win/2004/08/events/event')
    if ($xml.DocumentElement.LocalName -cne 'Event' -or $xml.DocumentElement.NamespaceURI -cne $ns.LookupNamespace('e')) { throw 'XML_ROOT' }
    $system=@($xml.SelectNodes('/e:Event/e:System',$ns));if ($system.Count -ne 1) { throw 'XML_SYSTEM' }
    $provider=@($xml.SelectNodes('/e:Event/e:System/e:Provider',$ns));$channelNode=@($xml.SelectNodes('/e:Event/e:System/e:Channel',$ns))
    $time=@($xml.SelectNodes('/e:Event/e:System/e:TimeCreated',$ns));$id=@($xml.SelectNodes('/e:Event/e:System/e:EventRecordID',$ns))
    $eventId=@($xml.SelectNodes('/e:Event/e:System/e:EventID',$ns))
    if ($provider.Count -ne 1 -or $channelNode.Count -ne 1 -or $time.Count -ne 1 -or $id.Count -ne 1 -or $eventId.Count -ne 1) { throw 'XML_FIELDS' }
    if ($provider[0].GetAttribute('Name') -cne 'Microsoft-Windows-User Profiles Service' -or $channelNode[0].InnerText -cne $Channel -or ([guid]$provider[0].GetAttribute('Guid')).ToString('D') -cne $ProviderGuid) { throw 'XML_SOURCE' }
    $utc=$time[0].GetAttribute('SystemTime')
    if ($utc -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7}|\.\d{7}0{1,2})?Z$') { throw 'XML_TIME' }
    $comparisonUtc=$utc -creplace '(\.\d{7})0{1,2}Z$','$1Z'
    $stamp=[DateTimeOffset]::Parse($comparisonUtc,[Globalization.CultureInfo]::InvariantCulture)
    if ($stamp -lt [DateTimeOffset]::Parse($StartUtc) -or $stamp -gt [DateTimeOffset]::Parse($EndUtc)) { throw 'XML_WINDOW' }
    if ($id[0].InnerText -cnotmatch '^(0|[1-9][0-9]*)$' -or $eventId[0].InnerText -cnotmatch '^(0|[1-9][0-9]*)$') { throw 'XML_IDS' }
    $recordId=[long]::Parse($id[0].InnerText);$number=[int]::Parse($eventId[0].InnerText)
    if ($recordId -lt 0 -or $number -lt 0 -or $number -gt 65535) { throw 'XML_ID_RANGE' }
    $bindings=@();$eventFields=@($xml.SelectNodes('/e:Event/e:EventData/e:Data[not(*)]',$ns))
    $userFields=@($xml.SelectNodes('/e:Event/e:UserData//*[not(*)]',$ns))
    foreach ($kind in @('EventData','UserData')) {
        $fields=@(if ($kind -ceq 'EventData') { $eventFields } else { $userFields })
        for ($i=0;$i -lt $fields.Count;$i++) {
            $value=$fields[$i].InnerText
            $match=if ($value -ceq $Sid) { 'EXACT_SID' } elseif ($value -ceq $Account) { 'EXACT_SERVICE_ACCOUNT' } else { $null }
            if ($null -ne $match) { $bindings+=,[ordered]@{container=$kind;leaf_index=$i;kind=$match} }
        }
    }
    $correlation=@($xml.SelectNodes('/e:Event/e:System/e:Correlation',$ns));$activity=$null
    if ($correlation.Count -gt 1) { throw 'XML_CORRELATION' }
    if ($correlation.Count -eq 1 -and $correlation[0].HasAttribute('ActivityID')) { $activity=([guid]$correlation[0].GetAttribute('ActivityID')).ToString('D') }
    return [ordered]@{record_id=$recordId;event_id=$number;time_created_utc=$utc;activity_id=$activity;event_data_fields=$eventFields.Count;user_data_fields=$userFields.Count;bindings=$bindings}
}

function Get-ProfileEventChannelStatus($Channel) {
    if ($Channel.configuration_status -ceq 'MISSING') { return 'MISSING' }
    if ($Channel.error_type -ceq 'System.TimeoutException') { return 'QUERY_TIMEOUT' }
    if ($Channel.configuration_status -ceq 'ERROR' -or $null -ne $Channel.error_type) { return 'QUERY_ERROR' }
    if ($Channel.configuration_status -ceq 'NOT_ATTEMPTED') { return 'NOT_ATTEMPTED' }
    if (-not $Channel.enabled) { return 'DISABLED' }
    if (-not $Channel.eof_observed -or $Channel.sentinel_observed -or $Channel.oversized_xml -or $Channel.invalid_xml -or $Channel.duplicates -or $Channel.output_dropped -or $Channel.release_failures) { return 'INCOMPLETE' }
    if ($Channel.processed -eq 0) { return 'NO_EVENTS' }
    if ($Channel.matched -eq 0) { return 'NO_OWNED_MATCHES' }
    return 'OWNED_RECORDS'
}

function Invoke-ProfileEventQuery([string]$Sid, [string]$Account, [string]$StartUtc, [string]$EndUtc) {
    # Executed only in the bounded disposable pwsh subprocess. No log settings,
    # provider settings, messages, subscriptions or ETW sessions are changed.
    $provider='Microsoft-Windows-User Profiles Service';$channels=@('Application','Microsoft-Windows-User Profile Service/Operational')
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $result=[ordered]@{schema='continuityos.h3.profile-events-query/v1';observer_pid=$PID;sid=$Sid;account=$Account;window_start_utc=$StartUtc;window_end_utc=$EndUtc;provider=$provider;provider_guid=$null;provider_metadata_status='NOT_ATTEMPTED';provider_error_type=$null;provider_error_hresult=$null;provider_release_failed=$false;record_cap=256;xml_byte_cap=32768;output_byte_cap=524288;read_only=$true;diagnostic_only=$true;promotes_native_result=$false;causal_attribution='NOT_ESTABLISHED';profile_cleanup_proven=$false;status='INCOMPLETE';started_at_utc=[DateTimeOffset]::UtcNow.ToString('o');finished_at_utc=$null;elapsed_milliseconds=0;channels=@()}
    foreach ($name in $channels) {
        $result.channels+=,[ordered]@{channel=$name;configuration_status='NOT_ATTEMPTED';enabled=$null;query_attempted=$false;eof_observed=$false;sentinel_observed=$false;read_count=0;processed=0;duplicates=0;oversized_xml=0;invalid_xml=0;unbound=0;matched=0;retained=0;output_dropped=0;event_data_fields=0;user_data_fields=0;release_failures=0;error_type=$null;error_hresult=$null;status='NOT_ATTEMPTED';records=@()}
    }
    $metadata=$null
    try {
        [void][Reflection.Assembly]::Load('System.Diagnostics.EventLog')
        $metadata=[Diagnostics.Eventing.Reader.ProviderMetadata]::new($provider)
        $result.provider_guid=$metadata.Id.ToString('D');$result.provider_metadata_status='AVAILABLE'
    }
    catch { $result.provider_metadata_status='ERROR';$result.provider_error_type=$_.Exception.GetBaseException().GetType().FullName;$result.provider_error_hresult=$_.Exception.GetBaseException().HResult }
    finally { if ($null -ne $metadata) { try { $metadata.Dispose() } catch { $result.provider_release_failed=$true } } }
    if ($result.provider_metadata_status -ceq 'AVAILABLE') {
        $from=([DateTimeOffset]::Parse($StartUtc)).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
        $to=([DateTimeOffset]::Parse($EndUtc)).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
        $xpath="*[System[Provider[@Name='$provider'] and TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$to']]]"
        foreach ($channel in $result.channels) {
            $configuration=$null;$reader=$null;$seen=[Collections.Generic.HashSet[long]]::new()
            try {
                try {
                    $configuration=[Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel.channel)
                    $channel.enabled=$configuration.IsEnabled;$channel.configuration_status='AVAILABLE'
                    if ($configuration.LogName -cne $channel.channel) { throw 'CHANNEL_MISMATCH' }
                }
                catch [Diagnostics.Eventing.Reader.EventLogNotFoundException] { $channel.configuration_status='MISSING';continue }
                catch { $channel.configuration_status='ERROR';throw }
                if (-not $channel.enabled) { continue }
                $channel.query_attempted=$true
                $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($channel.channel,[Diagnostics.Eventing.Reader.PathType]::LogName,$xpath)
                $query.ReverseDirection=$false;$query.TolerateQueryErrors=$false
                $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query);$reader.BatchSize=1
                for ($n=0;$n -lt 257;$n++) {
                    $record=$null
                    try {
                        $record=$reader.ReadEvent([TimeSpan]::FromMilliseconds(500))
                        if ($null -eq $record) { $channel.eof_observed=$true;break }
                        $channel.read_count++
                        if ($n -eq 256) { $channel.sentinel_observed=$true;break }
                        $channel.processed++
                        try { $raw=$record.ToXml();$actualId=$record.RecordId }
                        catch { $channel.invalid_xml++;continue }
                        if ([Text.Encoding]::UTF8.GetByteCount($raw) -gt 32768) { $channel.oversized_xml++;continue }
                        try { $item=Read-ProfileEventXml $raw $channel.channel $result.provider_guid $Sid $Account $StartUtc $EndUtc }
                        catch { $channel.invalid_xml++;continue }
                        if ($null -eq $actualId -or $actualId -ne $item.record_id) { $channel.invalid_xml++;continue }
                        if (-not $seen.Add($item.record_id)) { $channel.duplicates++;continue }
                        $channel.event_data_fields+=$item.event_data_fields;$channel.user_data_fields+=$item.user_data_fields
                        if ($item.bindings.Count -eq 0) { $channel.unbound++;continue }
                        $channel.matched++
                        $item['xml_bytes']=[Text.Encoding]::UTF8.GetByteCount($raw)
                        $item['xml_sha256']=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($raw))).ToLowerInvariant()
                        $item['raw_xml']=$raw;$channel.records+=,$item;$channel.retained++
                        # Account for JSON escaping and metadata, not just raw XML bytes.
                        if ([Text.Encoding]::UTF8.GetByteCount(($result | ConvertTo-Json -Compress -Depth 16)) -gt 522240) {
                            $channel.records=@($channel.records | Select-Object -SkipLast 1);$channel.retained--;$channel.output_dropped++
                        }
                    }
                    finally { if ($null -ne $record) { try { $record.Dispose() } catch { $channel.release_failures++ } } }
                }
            }
            catch { $channel.error_type=$_.Exception.GetBaseException().GetType().FullName;$channel.error_hresult=$_.Exception.GetBaseException().HResult }
            finally {
                if ($null -ne $reader) { try { $reader.Dispose() } catch { $channel.release_failures++ } }
                if ($null -ne $configuration) { try { $configuration.Dispose() } catch { $channel.release_failures++ } }
                $channel.status=Get-ProfileEventChannelStatus $channel
            }
        }
    }
    $watch.Stop();$result.elapsed_milliseconds=$watch.ElapsedMilliseconds;$result.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    if ($result.provider_metadata_status -ceq 'AVAILABLE' -and -not $result.provider_release_failed -and @($result.channels | Where-Object { $_.status -cnotin @('NO_EVENTS','NO_OWNED_MATCHES','OWNED_RECORDS') }).Count -eq 0) { $result.status='COMPLETE' }
    $json=$result | ConvertTo-Json -Compress -Depth 16
    if ([Text.Encoding]::UTF8.GetByteCount($json)+2 -gt 524288) { throw 'OUTPUT_SIZE_LIMIT' }
    [Console]::Out.WriteLine($json)
}

function Assert-ProfileEventQuery($Query, $ServiceIdentity, [string]$StartUtc, [string]$EndUtc, [long]$ObserverPid) {
    Assert-Fields $Query ('schema observer_pid sid account window_start_utc window_end_utc provider provider_guid provider_metadata_status provider_error_type provider_error_hresult provider_release_failed record_cap xml_byte_cap output_byte_cap read_only diagnostic_only promotes_native_result causal_attribution profile_cleanup_proven status started_at_utc finished_at_utc elapsed_milliseconds channels' -split ' ') 'ProfSvc query'
    foreach ($name in @('observer_pid','record_cap','xml_byte_cap','output_byte_cap')) { Assert-Integer $Query[$name] "ProfSvc.$name" }
    Assert-Lab ($Query.schema -ceq 'continuityos.h3.profile-events-query/v1' -and $Query.observer_pid -eq $ObserverPid -and $Query.sid -ceq $ServiceIdentity.sid -and $Query.account -ceq ('NT SERVICE\'+$ServiceIdentity.service_name) -and $Query.window_start_utc -ceq $StartUtc -and $Query.window_end_utc -ceq $EndUtc) 'ProfSvc query identity/window differs from the protected invocation.'
    Assert-Lab ($Query.provider -ceq 'Microsoft-Windows-User Profiles Service' -and $Query.record_cap -eq 256 -and $Query.xml_byte_cap -eq 32768 -and $Query.output_byte_cap -eq 524288 -and $Query.causal_attribution -ceq 'NOT_ESTABLISHED') 'ProfSvc scope/caps changed.'
    foreach ($name in @('read_only','diagnostic_only')) { Assert-True $Query[$name] "ProfSvc.$name" }
    foreach ($name in @('promotes_native_result','profile_cleanup_proven')) { Assert-False $Query[$name] "ProfSvc.$name" }
    Assert-Lab ($Query.provider_release_failed -is [bool] -and $Query.provider_metadata_status -cin @('AVAILABLE','ERROR')) 'ProfSvc provider metadata result is incomplete.'
    if ($Query.provider_metadata_status -ceq 'AVAILABLE') { Assert-Lab ($Query.provider_guid -is [string] -and ([guid]$Query.provider_guid).ToString('D') -ceq $Query.provider_guid -and $null -eq $Query.provider_error_type -and $null -eq $Query.provider_error_hresult) 'ProfSvc provider metadata is invalid.' }
    else { Assert-Lab ($null -eq $Query.provider_guid -and $Query.provider_error_type -is [string] -and $Query.provider_error_type.Length -gt 0) 'ProfSvc provider failure is missing.';Assert-Integer $Query.provider_error_hresult 'ProfSvc provider HRESULT' }
    foreach ($name in @('started_at_utc','finished_at_utc')) { Assert-Lab ($Query[$name] -is [string] -and $Query[$name] -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}\+00:00$') 'ProfSvc observation time is not canonical UTC.' }
    Assert-Integer $Query.elapsed_milliseconds 'ProfSvc elapsed time'
    Assert-Lab ($Query.elapsed_milliseconds -ge 0 -and [DateTimeOffset]::Parse($Query.started_at_utc) -ge [DateTimeOffset]::Parse($EndUtc) -and [DateTimeOffset]::Parse($Query.finished_at_utc) -ge [DateTimeOffset]::Parse($Query.started_at_utc)) 'ProfSvc observation chronology is invalid.'
    $names=@('Application','Microsoft-Windows-User Profile Service/Operational')
    Assert-Lab ($Query.channels -is [array] -and $Query.channels.Count -eq 2) 'ProfSvc channels are missing or duplicated.'
    for ($i=0;$i -lt 2;$i++) {
        $channel=$Query.channels[$i]
        Assert-Fields $channel ('channel configuration_status enabled query_attempted eof_observed sentinel_observed read_count processed duplicates oversized_xml invalid_xml unbound matched retained output_dropped event_data_fields user_data_fields release_failures error_type error_hresult status records' -split ' ') 'ProfSvc channel'
        Assert-Lab ($channel.channel -ceq $names[$i] -and $channel.configuration_status -cin @('NOT_ATTEMPTED','AVAILABLE','MISSING','ERROR')) 'ProfSvc channel/configuration changed.'
        foreach ($name in @('query_attempted','eof_observed','sentinel_observed')) { Assert-Lab ($channel[$name] -is [bool]) "ProfSvc boolean required: $name" }
        Assert-NullableBoolean $channel.enabled 'ProfSvc channel enabled'
        foreach ($name in @('read_count','processed','duplicates','oversized_xml','invalid_xml','unbound','matched','retained','output_dropped','event_data_fields','user_data_fields','release_failures')) { Assert-Integer $channel[$name] "ProfSvc.$name";Assert-Lab ($channel[$name] -ge 0) 'ProfSvc counts cannot be negative.' }
        Assert-Lab ($channel.read_count -le 257 -and $channel.processed -le 256 -and $channel.read_count -eq ($channel.processed+[int]$channel.sentinel_observed) -and $channel.processed -eq ($channel.duplicates+$channel.oversized_xml+$channel.invalid_xml+$channel.unbound+$channel.matched) -and $channel.matched -eq ($channel.retained+$channel.output_dropped)) 'ProfSvc record accounting differs.'
        Assert-Lab (-not ($channel.eof_observed -and $channel.sentinel_observed) -and (-not $channel.sentinel_observed -or $channel.processed -eq 256)) 'ProfSvc sentinel/eof accounting differs.'
        if ($channel.configuration_status -ceq 'AVAILABLE') { Assert-Lab ($channel.enabled -is [bool]) 'ProfSvc channel availability is incomplete.' }
        if ($channel.configuration_status -ceq 'AVAILABLE' -and $channel.enabled) { Assert-True $channel.query_attempted 'available ProfSvc query attempt' }
        if ($channel.configuration_status -ceq 'MISSING') { Assert-Lab ($null -eq $channel.enabled -and $null -eq $channel.error_type -and -not $channel.query_attempted) 'Missing ProfSvc channel fabricated availability/query.' }
        if ($channel.configuration_status -ceq 'ERROR') { Assert-Lab ($null -ne $channel.error_type -and -not $channel.query_attempted) 'ProfSvc configuration error lacks failure or fabricated query.' }
        if ($channel.query_attempted) { Assert-Lab ($channel.configuration_status -ceq 'AVAILABLE' -and $channel.enabled -and $Query.provider_metadata_status -ceq 'AVAILABLE') 'ProfSvc query lacks available source.' }
        else { Assert-Lab ($channel.read_count -eq 0 -and -not $channel.eof_observed -and -not $channel.sentinel_observed) 'Unattempted ProfSvc query fabricated results.' }
        if ($channel.configuration_status -ceq 'NOT_ATTEMPTED') { Assert-Lab ($Query.provider_metadata_status -ceq 'ERROR' -and $null -eq $channel.enabled) 'Unattempted ProfSvc channel lacks reason.' }
        if ($null -eq $channel.error_type) { Assert-Lab ($null -eq $channel.error_hresult) 'ProfSvc error code has no failure.' }
        else { Assert-Lab ($channel.error_type -is [string] -and $channel.error_type.Length -gt 0);Assert-Integer $channel.error_hresult 'ProfSvc query HRESULT' }
        Assert-Lab ($channel.records -is [array] -and $channel.records.Count -eq $channel.retained) 'ProfSvc retained-record count differs.'
        $seen=[Collections.Generic.HashSet[long]]::new();$eventFields=0;$userFields=0
        foreach ($item in $channel.records) {
            Assert-Fields $item ('record_id event_id time_created_utc activity_id event_data_fields user_data_fields bindings xml_bytes xml_sha256 raw_xml' -split ' ') 'ProfSvc event'
            foreach ($name in @('record_id','event_id','event_data_fields','user_data_fields','xml_bytes')) { Assert-Integer $item[$name] "ProfSvc event.$name" }
            Assert-Lab ($item.raw_xml -is [string] -and $item.xml_bytes -eq [Text.Encoding]::UTF8.GetByteCount($item.raw_xml) -and $item.xml_bytes -le 32768 -and $item.xml_sha256 -ceq (Get-TextSha256 $item.raw_xml)) 'ProfSvc raw XML integrity/size differs.'
            $derived=Read-ProfileEventXml $item.raw_xml $channel.channel $Query.provider_guid $Query.sid $Query.account $StartUtc $EndUtc
            foreach ($name in @('record_id','event_id','time_created_utc','activity_id','event_data_fields','user_data_fields')) { Assert-Lab ($item[$name] -ceq $derived[$name]) "ProfSvc raw field differs: $name" }
            Assert-Lab ($seen.Add($derived.record_id) -and $derived.bindings.Count -gt 0 -and $item.bindings -is [array] -and $item.bindings.Count -eq $derived.bindings.Count) 'ProfSvc duplicate/unbound event retained.'
            for ($b=0;$b -lt $derived.bindings.Count;$b++) { Assert-Fields $item.bindings[$b] @('container','leaf_index','kind') 'ProfSvc binding';Assert-Integer $item.bindings[$b].leaf_index 'ProfSvc binding index';foreach ($name in @('container','leaf_index','kind')) { Assert-Lab ($item.bindings[$b][$name] -ceq $derived.bindings[$b][$name]) 'ProfSvc payload binding differs.' } }
            $eventFields+=$derived.event_data_fields;$userFields+=$derived.user_data_fields
        }
        Assert-Lab ($channel.event_data_fields -ge $eventFields -and $channel.user_data_fields -ge $userFields -and $channel.status -ceq (Get-ProfileEventChannelStatus $channel)) 'ProfSvc status/field accounting differs.'
    }
    $complete=$Query.provider_metadata_status -ceq 'AVAILABLE' -and -not $Query.provider_release_failed -and @($Query.channels | Where-Object { $_.status -cnotin @('NO_EVENTS','NO_OWNED_MATCHES','OWNED_RECORDS') }).Count -eq 0
    Assert-Lab ($Query.status -ceq $(if ($complete) { 'COMPLETE' } else { 'INCOMPLETE' })) 'ProfSvc query completeness differs.'
}

function Invoke-ServiceProfileEventObservation($ServiceIdentity, $PrimaryBounds, $RecoveryBounds,
    [bool]$NativeExitsConfirmed, $ProtectedCopy, [Security.Principal.SecurityIdentifier]$ControllerSid, [hashtable]$Lifecycle) {
    $record=[ordered]@{schema='continuityos.h3.profile-events-observation/v1';phase='after_recovery';read_only=$true;diagnostic_only=$true;promotes_native_result=$false;status='NOT_ATTEMPTED';identity=$ServiceIdentity;primary_time_bounds=$PrimaryBounds;recovery_time_bounds=$RecoveryBounds;window_scope='PRIMARY_START_CALL_BEFORE_TO_RECOVERY_TERMINATION_OBSERVED';process_timeout_seconds=5;worker_source_sha256=$null;encoded_command_characters=$null;process=$null;query=$null;schema_valid=$false;failure=$null;lifecycle=$Lifecycle}
    try {
        Assert-Lab ($NativeExitsConfirmed -and $null -ne $ServiceIdentity -and $ServiceIdentity.sid -cmatch '^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$' -and $ServiceIdentity.service_name -cmatch '^cos_h3b_[0-9a-f]{32}$') 'ProfSvc observation requires bound owned identity and terminated primary/recovery.'
        $start=$PrimaryBounds.start_call_before_utc;$end=$RecoveryBounds.termination_observed_at_utc
        foreach ($value in @($start,$end)) { Assert-Lab ($value -is [string] -and $value -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}\+00:00$') 'ProfSvc observation requires measured UTC boundaries.' }
        Assert-Lab ($PrimaryBounds.pid -gt 0 -and $RecoveryBounds.pid -gt 0 -and [DateTimeOffset]::Parse($start) -le [DateTimeOffset]::Parse($end)) 'ProfSvc observed process/time bindings are invalid.'
        [void](Assert-ProtectedRecoveryCopy $ProtectedCopy $ControllerSid)
        $script="`$ErrorActionPreference='Stop';`$ProgressPreference='SilentlyContinue';Set-StrictMode -Version Latest;"
        foreach ($name in @('Read-ProfileEventXml','Get-ProfileEventChannelStatus','Invoke-ProfileEventQuery')) {
            $body=(((Get-Command $name -CommandType Function).Definition -split '\r?\n' | ForEach-Object { $_.TrimStart() }) -join "`n")
            $script+="function $name {"+$body+"}`n"
        }
        $script+="Invoke-ProfileEventQuery '$($ServiceIdentity.sid)' 'NT SERVICE\$($ServiceIdentity.service_name)' '$start' '$end'"
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
        $record.worker_source_sha256=Get-TextSha256 $script;$record.encoded_command_characters=$encoded.Length
        Assert-Lab ($encoded.Length -le 30000) 'ProfSvc encoded command exceeds the Windows command-line budget.'
        $record.status='STARTING'
        $record.process=Invoke-BoundedProcess -Executable (Join-Path $PSHOME 'pwsh.exe') -Arguments @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WorkingDirectory $ProtectedCopy.directory.path -TimeoutSeconds 5 -MaxOutputBytes 524288 -Lifecycle $Lifecycle
        if ($record.process.timed_out) { $record.status='PROCESS_TIMEOUT';return $record }
        Assert-Lab ($record.process.exit_code -eq 0 -and $Lifecycle.termination_verified -and $record.process.stderr -ceq '') 'ProfSvc subprocess failed or did not close cleanly.'
        $options=[Text.Json.JsonDocumentOptions]::new();$options.MaxDepth=16
        $document=[Text.Json.JsonDocument]::Parse($record.process.stdout,$options)
        try {
            $pending=[Collections.Generic.Stack[Text.Json.JsonElement]]::new();$pending.Push($document.RootElement)
            while ($pending.Count) {
                $node=$pending.Pop()
                if ($node.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                    $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                    foreach ($property in $node.EnumerateObject()) { Assert-Lab ($keys.Add($property.Name)) 'Duplicate ProfSvc JSON field.';$pending.Push($property.Value) }
                }
                elseif ($node.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($value in $node.EnumerateArray()) { $pending.Push($value) } }
            }
            $record.query=$record.process.stdout | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            $queryJson=$document.RootElement
            Assert-Lab ($queryJson.ValueKind -eq [Text.Json.JsonValueKind]::Object -and $record.query -is [Collections.IDictionary]) 'ProfSvc JSON query must be an object.'
            # ConvertFrom-Json may coerce timestamp strings to DateTime. Preserve the
            # original JSON string values for the existing lexical and binding checks.
            foreach ($name in @('window_start_utc','window_end_utc','started_at_utc','finished_at_utc')) {
                $timeJson=$queryJson.GetProperty($name)
                Assert-Lab ($timeJson.ValueKind -eq [Text.Json.JsonValueKind]::String) 'ProfSvc timestamps must be literal JSON strings.'
                $record.query[$name]=$timeJson.GetString()
            }
            $channelsJson=$queryJson.GetProperty('channels')
            Assert-Lab ($channelsJson.ValueKind -eq [Text.Json.JsonValueKind]::Array -and $record.query.channels -is [array] -and $record.query.channels.Count -eq $channelsJson.GetArrayLength()) 'ProfSvc JSON channels must remain an array.'
            for ($i=0;$i -lt $channelsJson.GetArrayLength();$i++) {
                $channelJson=$channelsJson[$i];$channelQuery=$record.query.channels[$i]
                Assert-Lab ($channelJson.ValueKind -eq [Text.Json.JsonValueKind]::Object -and $channelQuery -is [Collections.IDictionary]) 'ProfSvc JSON channel must be an object.'
                $recordsJson=$channelJson.GetProperty('records')
                Assert-Lab ($recordsJson.ValueKind -eq [Text.Json.JsonValueKind]::Array -and $channelQuery.records -is [array] -and $channelQuery.records.Count -eq $recordsJson.GetArrayLength()) 'ProfSvc JSON records must remain an array.'
                for ($j=0;$j -lt $recordsJson.GetArrayLength();$j++) {
                    $eventJson=$recordsJson[$j];$eventQuery=$channelQuery.records[$j]
                    Assert-Lab ($eventJson.ValueKind -eq [Text.Json.JsonValueKind]::Object -and $eventQuery -is [Collections.IDictionary]) 'ProfSvc JSON record must be an object.'
                    $timeJson=$eventJson.GetProperty('time_created_utc')
                    Assert-Lab ($timeJson.ValueKind -eq [Text.Json.JsonValueKind]::String) 'ProfSvc event timestamps must be literal JSON strings.'
                    $eventQuery.time_created_utc=$timeJson.GetString()
                }
            }
        }
        finally { $document.Dispose() }
        Assert-ProfileEventQuery $record.query $ServiceIdentity $start $end $record.process.pid
        $record.schema_valid=$true;$record.status=if ($record.query.status -ceq 'COMPLETE') { 'OBSERVED' } else { 'INCOMPLETE' }
    }
    catch { if ($record.status -cne 'NOT_ATTEMPTED') { $record.status='INVALID_OR_FAILED' };$record.failure=$_.Exception.Message }
    return $record
}

function Assert-ScmRpcSnapshot([object[]]$Events, [string]$Snapshot, [long]$PidExpected, [long]$ThreadId, $ScmError) {
    $summary=Get-OneEvent $Events 'scm_rpc_eei_summary' @{snapshot=$Snapshot}
    Assert-DiagnosticFields $summary 'event actor phase pid snapshot thread_id scm_mask scm_open_error start_status count_status total_records record_cap records_captured next_calls next_status end_status truncated missing_record_flags complete diagnostic_only valid'
    foreach ($name in @('pid','thread_id','scm_mask','start_status','record_cap','records_captured','next_calls')) { Assert-UInt32 $summary[$name] "RPC.$name" }
    foreach ($name in @('scm_open_error','count_status','next_status','end_status','missing_record_flags')) { Assert-UInt32 $summary[$name] "RPC.$name" -Nullable }
    foreach ($name in @('truncated','complete','valid')) { Assert-Lab ($summary[$name] -is [bool]) "RPC boolean required: $name" }
    Assert-Lab ($summary.actor -ceq 'standard' -and $summary.phase -ceq 'processes' -and $summary.pid -eq $PidExpected -and $summary.thread_id -eq $ThreadId -and $ThreadId -gt 0 -and $summary.scm_mask -eq 1 -and $summary.record_cap -eq 8 -and $summary.records_captured -le 8 -and $summary.next_calls -le 9 -and $summary.scm_open_error -ceq $ScmError) 'RPC snapshot is not bound to the actual SCM thread/call.'
    $records=@($Events | Where-Object { $_.event -ceq 'scm_rpc_eei_record' -and $_.snapshot -ceq $Snapshot })
    Assert-Lab ($records.Count -eq $summary.records_captured) 'RPC summary/record count differs.'
    $missing=0;$unknown=0;$allValid=$true
    for ($i=0;$i -lt $records.Count;$i++) {
        $row=$records[$i]
        Assert-DiagnosticFields $row 'event actor phase pid snapshot thread_id index version generator_pid component status detection_location flags filetime_high filetime_low parameter_count p0_type p0_value p1_type p1_value p2_type p2_value p3_type p3_value diagnostic_only valid'
        foreach ($name in @('pid','thread_id','index','version','generator_pid','component','status','detection_location','flags','filetime_high','filetime_low')) { Assert-UInt32 $row[$name] "RPC record.$name" }
        Assert-Integer $row.parameter_count 'RPC parameter count'
        Assert-Lab ($row.actor -ceq 'standard' -and $row.phase -ceq 'processes' -and $row.pid -eq $PidExpected -and $row.thread_id -eq $ThreadId -and $row.index -eq $i -and $row.parameter_count -ge -2147483648 -and $row.parameter_count -le 2147483647 -and $row.valid -is [bool] -and [Array]::IndexOf($Events,$row) -lt [Array]::IndexOf($Events,$summary)) 'RPC record source/order/index differs.'
        $metadataValid=$row.version -eq 1 -and $row.parameter_count -ge 0 -and $row.parameter_count -le 4
        $valid=$metadataValid
        for ($p=0;$p -lt 4;$p++) {
            $kind=$row['p'+$p+'_type'];$value=$row['p'+$p+'_value']
            if (-not $metadataValid -or $p -ge $row.parameter_count) { Assert-Lab ($null -eq $kind -and $null -eq $value) 'RPC unobserved parameter fabricated data.';continue }
            Assert-Integer $kind 'RPC parameter type'
            Assert-Lab ($kind -ge -2147483648 -and $kind -le 2147483647) 'RPC parameter type is outside native range.'
            if ($kind -in @(3,4)) { Assert-Integer $value 'RPC numeric parameter';$min=if ($kind -eq 3) { -2147483648 } else { -32768 };$max=if ($kind -eq 3) { 2147483647 } else { 32767 };Assert-Lab ($value -ge $min -and $value -le $max) 'RPC numeric parameter outside native range.' }
            else { Assert-Lab ($null -eq $value) 'RPC string/pointer/binary value must not be retained.' }
            $valid=$valid -and $kind -in @(1,2,3,4,5,6,7)
        }
        Assert-Lab ($row.valid -eq $valid) 'RPC record validity differs from raw metadata.'
        if (-not $valid) { Assert-Lab ($i -eq $records.Count-1) 'RPC enumeration continued after invalid record.';$allValid=$false }
        $missing=$missing -bor ($row.flags -band 3);$unknown=$unknown -bor ($row.flags -band (-bnot 7))
    }
    $valid=$false;$complete=$false
    if ($summary.start_status -ne 0) {
        foreach ($name in @('count_status','next_status','end_status')) { Assert-Lab ($null -eq $summary[$name]) 'RPC unstarted enumeration fabricated an API result.' }
        Assert-Lab ($summary.records_captured -eq 0 -and $summary.next_calls -eq 0 -and -not $summary.truncated) 'RPC unstarted enumeration fabricated records.'
        if ($summary.start_status -eq 1761) { Assert-Lab ($summary.total_records -ceq 0 -and $summary.missing_record_flags -ceq 0) 'RPC empty-chain receipt differs.';$valid=$true;$complete=$true }
        else { Assert-Lab ($null -eq $summary.total_records -and $null -eq $summary.missing_record_flags) 'RPC failed start invented a count.' }
    }
    else {
        Assert-Lab ($null -ne $summary.count_status -and $null -ne $summary.end_status) 'Started RPC enumeration lacks count/release outcome.'
        if ($summary.count_status -ne 0) {
            Assert-Lab ($null -eq $summary.total_records -and $null -eq $summary.missing_record_flags -and $summary.records_captured -eq 0 -and $summary.next_calls -eq 0 -and $null -eq $summary.next_status -and -not $summary.truncated) 'RPC failed count fabricated iteration.'
        }
        else {
            Assert-Integer $summary.total_records 'RPC reported count'
            Assert-Lab ($summary.total_records -ge -2147483648 -and $summary.total_records -le 2147483647 -and $summary.missing_record_flags -eq $missing) 'RPC count/missing flags differ.'
            if ($summary.total_records -lt 0) { Assert-Lab ($summary.records_captured -eq 0 -and $summary.next_calls -eq 0 -and $null -eq $summary.next_status -and -not $summary.truncated) 'RPC invalid count fabricated iteration.' }
            else {
                $target=[Math]::Min(8,$summary.total_records)
                Assert-Lab ($summary.records_captured -le $target -and $null -ne $summary.next_status) 'RPC iteration count/status differs.'
                if (-not $allValid) { Assert-Lab ($summary.next_calls -eq $summary.records_captured -and $summary.next_status -eq 0 -and $summary.truncated -eq ($summary.total_records -gt 8)) 'RPC invalid-record stop differs.' }
                elseif ($summary.records_captured -lt $target) { Assert-Lab ($summary.next_calls -eq $summary.records_captured+1 -and $summary.next_status -ne 0 -and $summary.truncated -eq ($summary.total_records -gt 8)) 'RPC partial iteration accounting differs.' }
                elseif ($summary.total_records -gt 8) { Assert-Lab ($summary.next_calls -eq 8 -and $summary.next_status -eq 0 -and $summary.truncated) 'RPC bounded truncation differs.';$valid=$summary.end_status -eq 0 }
                else {
                    Assert-Lab ($summary.next_calls -eq $summary.records_captured+1 -and $summary.truncated -eq ($summary.next_status -eq 0)) 'RPC sentinel accounting differs.'
                    $valid=$summary.next_status -eq 1761 -and $summary.end_status -eq 0
                }
                $complete=$valid -and -not $summary.truncated -and $missing -eq 0 -and $unknown -eq 0
            }
        }
    }
    Assert-Lab ($summary.valid -eq $valid -and $summary.complete -eq $complete) 'RPC validity/completeness differs from the raw API outcomes.'
    return [ordered]@{summary=$summary;records=$records;unknown_record_flags=$unknown;schema_valid=$true;complete=$complete}
}

function Get-ScmRpcObservation($Native, [string]$NativeEvidence, [string]$Nonce, [string]$InstallRoot) {
    $result=[ordered]@{schema='continuityos.h3.scm-rpc-observation/v1';status='NOT_OBSERVED';read_only=$true;diagnostic_only=$true;promotes_native_result=$false;schema_valid=$false;complete=$false;protected_stdout_sha256=$null;child_report=$null;actor=$null;thread_context=$null;actual_scm_connect=$null;before=$null;after_failure=$null;association='NOT_ESTABLISHED';causal_attribution='NOT_ESTABLISHED';failure=$null}
    try {
        Assert-Lab ($null -ne $Native -and $Native.termination_verified -and -not $Native.timed_out -and $Native.stderr -ceq '') 'RPC evidence requires protected primary output and confirmed exit.'
        $events=@(Read-ProtectedEventText $Native.stdout);$result.protected_stdout_sha256=Get-TextSha256 $Native.stdout
        $layout=Get-OneEvent $events 'h3s_layout'
        Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.service_name -ceq ('cos_h3b_'+$Nonce) -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE)) 'RPC source belongs to a different invocation.'
        $account=Get-OneEvent $events 'h3s_account';$token=Get-OneEvent $events 'h3s_token' @{role='standard';phase='processes'}
        Assert-Lab ($account.name -ceq ('h3b_'+$Nonce.Substring(0,16)) -and $account.user_sid_sha256 -ceq (Get-SidDigest $account.user_sid)) 'RPC actor is not the fresh owned account.'
        foreach ($name in @('created','comment_nonce_match','profile_absent_before','users_membership')) { Assert-True $account[$name] "RPC actor.$name" }
        $result.actor=Assert-ObservedToken $events 'standard' 'processes' $token.pid $account.user_sid
        $report=Get-OneEvent $events 'h3s_report' @{phase='processes'};Assert-True $report.copied 'RPC child report copied'
        Assert-Lab ($report.actor -ceq 'standard' -and $report.pid -eq $token.pid -and $report.source_report -ceq 'nonadmin-processes.ndjson' -and [Array]::IndexOf($events,$token) -lt [Array]::IndexOf($events,$report)) 'RPC child report is not bound to the parent actor.'
        $path=Join-Path $NativeEvidence 'nonadmin-processes.ndjson';$result.child_report=Get-FileEvidence $path 'RPC actual child report' 1048576
        Assert-Lab ($report.bytes -eq $result.child_report.bytes -and $report.sha256 -ceq $result.child_report.sha256) 'RPC child report differs from the protected parent hash.'
        $child=@(Read-LabEvents $path @('file_right','ancestor_right','process_right','service_right','scm_right','scm_connect','scm_thread_token','scm_rpc_eei_record','scm_rpc_eei_summary','file_read','control_write','control_right','service_query','probe_summary'))
        foreach ($row in $child) { Assert-Lab ($row.actor -ceq 'standard' -and $row.phase -ceq 'processes' -and $row.pid -eq $token.pid) 'RPC child row has an unbound actor.' }
        $thread=Get-OneEvent $child 'scm_thread_token';$result.thread_context=Assert-ScmThreadToken $thread $token.pid
        $connection=Get-OneEvent $child 'scm_connect';$result.actual_scm_connect=$connection
        Assert-Fields $connection @('event','actor','phase','pid','object','service_name_sha256','name_hash_valid','open_attempted','mask','outcome','win32_error','passed') 'RPC actual SCM call'
        foreach ($name in @('name_hash_valid','open_attempted')) { Assert-True $connection[$name] "RPC SCM.$name" }
        Assert-UInt32 $connection.win32_error 'RPC SCM actual error'
        Assert-Lab ($connection.object -ceq 'scm' -and $connection.mask -eq 1 -and $connection.service_name_sha256 -ceq (Get-TextSha256 ('cos_h3b_'+$Nonce) -Utf16LE) -and $connection.passed -is [bool]) 'RPC SCM call target differs.'
        $success=$connection.win32_error -eq 0
        $outcome=if ($success) { 'ALLOWED' } elseif ($connection.win32_error -eq 5) { 'DENIED' } else { 'ERROR' }
        Assert-Lab ($connection.outcome -ceq $outcome -and $connection.passed -eq $success) 'RPC compared real SCM outcome differs.'
        $snapshots=@('before');if (-not $success) { $snapshots+='after_failure' }
        $summaries=@($child | Where-Object { $_.event -ceq 'scm_rpc_eei_summary' })
        Assert-Lab ($summaries.Count -eq $snapshots.Count) 'RPC snapshots missing/duplicated.'
        $sequence=@($thread)
        foreach ($snapshot in $snapshots) {
            $scmError=if ($snapshot -ceq 'before') { $null } else { $connection.win32_error }
            $observation=Assert-ScmRpcSnapshot $child $snapshot $token.pid $thread.thread_id $scmError
            $result[$snapshot]=$observation;$sequence+=@($observation.records);$sequence+=,$observation.summary
        }
        foreach ($row in @($child | Where-Object { $_.event -cin @('scm_rpc_eei_record','scm_rpc_eei_summary') })) { Assert-Lab ($row.snapshot -cin $snapshots) 'RPC unexpected snapshot.' }
        $sequence+=,$connection
        for ($i=1;$i -lt $sequence.Count;$i++) { Assert-Lab ([Array]::IndexOf($child,$sequence[$i]) -eq [Array]::IndexOf($child,$sequence[$i-1])+1) 'RPC same-thread receipt sequence differs.' }
        $result.schema_valid=$true;$result.complete=$result.before.complete -and ($success -or $result.after_failure.complete)
        $result.status=if ($result.complete) { 'VALIDATED_OBSERVATION_ONLY' } else { 'INCOMPLETE_OBSERVATION_ONLY' }
        if (-not $success -and $result.before.complete -and $result.before.summary.total_records -eq 0 -and $result.after_failure.complete -and $result.after_failure.summary.total_records -gt 0) { $result.association='NEW_SAME_THREAD_RECORDS_BETWEEN_SNAPSHOTS_CAUSE_NOT_PROVEN' }
    }
    catch { $result.status='INVALID_OR_UNAVAILABLE';$result.failure=$_.Exception.Message }
    return $result
}

function Assert-LuidText($Value, [string]$Name) {
    Assert-Lab ($Value -is [string] -and $Value -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') "Canonical LUID/FILETIME required: $Name"
}

function Assert-StringMultiset([string[]]$First, [string[]]$Second, [string]$Name) {
    $left=@($First | Sort-Object -CaseSensitive)
    $right=@($Second | Sort-Object -CaseSensitive)
    Assert-Lab ($left.Count -eq $right.Count) "Incomplete multiset: $Name"
    for ($index=0;$index -lt $left.Count;++$index) { Assert-Lab ($left[$index] -ceq $right[$index]) "Different multiset member: $Name" }
}

function Assert-ScmDescriptor([object[]]$Events, [string]$Phase, [long]$ControllerPid,
    [long]$ProbePid, [string]$BeforeDigest = '') {
    $record=Get-OneEvent $Events 'h3s_scm_descriptor' @{phase=$Phase}
    Assert-DiagnosticFields $record 'event phase controller_pid probe_pid mask security_information stage error open_error query_error close_error sd_bytes sd_sha256 chunk_count owner_sid group_sid control dacl_present dacl_null dacl_defaulted ace_count same_as_before label_observed diagnostic_only valid'
    foreach ($field in @('controller_pid','probe_pid','mask','security_information','error','open_error','query_error','close_error','sd_bytes','chunk_count','control','ace_count')) { Assert-UInt32 $record[$field] "SCM descriptor.$field" }
    Assert-True $record.valid 'SCM descriptor complete observation'
    Assert-False $record.label_observed 'SCM descriptor label was not queried'
    Assert-Lab ($record.controller_pid -eq $ControllerPid -and $record.probe_pid -eq $ProbePid -and $record.mask -eq 131073 -and $record.security_information -eq 7 -and $record.stage -ceq 'COMPLETE') 'SCM descriptor target/query differs from the held controller/probe contract.'
    Assert-Lab ($record.error -eq 0 -and $record.open_error -eq 0 -and $record.query_error -eq 0 -and $record.close_error -eq 0) 'SCM descriptor query or handle closure is incomplete.'
    Assert-Hash $record.sd_sha256 'SCM descriptor raw hash'
    Assert-Lab ($record.sd_bytes -gt 0 -and $record.sd_bytes -le 8192 -and $record.chunk_count -eq [Math]::Ceiling($record.sd_bytes/512.0)) 'SCM descriptor length/chunk count is invalid.'
    $chunks=@($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor_chunk' -and $_.phase -ceq $Phase })
    Assert-Lab ($chunks.Count -eq $record.chunk_count) 'SCM descriptor raw chunks are incomplete.'
    $raw=[byte[]]::new([int]$record.sd_bytes)
    $seen=[Collections.Generic.HashSet[long]]::new()
    foreach ($chunk in $chunks) {
        Assert-Fields $chunk @('event','phase','probe_pid','index','offset','bytes','hex') 'SCM descriptor chunk'
        foreach ($field in @('probe_pid','index','offset','bytes')) { Assert-UInt32 $chunk[$field] "SCM chunk.$field" }
        Assert-Lab ($chunk.probe_pid -eq $ProbePid -and $chunk.index -lt $chunks.Count -and $seen.Add([long]$chunk.index) -and $chunk.offset -eq ($chunk.index*512) -and $chunk.bytes -eq [Math]::Min(512,$record.sd_bytes-$chunk.offset)) 'SCM descriptor chunk target/index/range differs.'
        Assert-Lab ($chunk.hex -is [string] -and $chunk.hex -cmatch '^[0-9a-f]+$' -and $chunk.hex.Length -eq (2*$chunk.bytes)) 'SCM descriptor chunk bytes are malformed.'
        $bytes=[Convert]::FromHexString($chunk.hex)
        [Array]::Copy($bytes,0,$raw,[int]$chunk.offset,$bytes.Length)
        Assert-Lab ([Array]::IndexOf($Events,$chunk) -gt [Array]::IndexOf($Events,$record)) 'SCM descriptor chunks precede their metadata.'
    }
    $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
    Assert-Lab ($digest -ceq $record.sd_sha256) 'SCM descriptor chunk digest differs from its native observation.'
    $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($raw,0)
    Assert-Lab ($descriptor.BinaryLength -eq $raw.Length -and $descriptor.Owner.Value -ceq $record.owner_sid -and $descriptor.Group.Value -ceq $record.group_sid -and [long]$descriptor.ControlFlags -eq $record.control) 'Decoded SCM descriptor owner/group/control differs from raw bytes.'
    foreach ($field in @('dacl_present','dacl_null','dacl_defaulted')) { Assert-Lab ($record[$field] -is [bool]) "SCM descriptor boolean missing: $field" }
    $daclPresent=([long]$descriptor.ControlFlags -band 4) -ne 0
    $daclDefaulted=([long]$descriptor.ControlFlags -band 8) -ne 0
    $daclNull=$null -eq $descriptor.DiscretionaryAcl
    $aceCount=if ($daclNull) { 0 } else { $descriptor.DiscretionaryAcl.Count }
    Assert-Lab (($record.control -band 32768) -ne 0 -and $record.dacl_present -eq $daclPresent -and $record.dacl_null -eq $daclNull -and $record.dacl_defaulted -eq $daclDefaulted -and $record.ace_count -eq $aceCount) 'SCM descriptor DACL facts differ from raw bytes.'
    if ($Phase -ceq 'before_setup') { Assert-Lab ($null -eq $record.same_as_before) 'Initial SCM descriptor cannot claim a previous comparison.' }
    else { Assert-Lab ($record.same_as_before -is [bool] -and $record.same_as_before -eq ($record.sd_sha256 -ceq $BeforeDigest)) 'SCM descriptor comparison differs from actual raw hashes.' }
    return [ordered]@{record=$record;raw_bytes_verified=$true;raw_bytes=$raw.Length;raw_sha256=$digest;label_scope='NOT_QUERIED';chunk_count=$chunks.Count}
}

function Assert-ScmToken([object[]]$Events, [string]$Source, [long]$ProbePid, $ParentToken) {
    $record=Get-OneEvent $Events 'h3s_scm_token' @{token_source=$Source}
    Assert-Fields $record @('event','phase','pid','token_source','stage','error','user_sid','user_sid_sha256','token_type','impersonation_level','session_id','authentication_id','token_id','modified_id','group_count','privilege_count','valid') 'SCM token'
    foreach ($field in @('pid','error','token_type','session_id','group_count','privilege_count')) { Assert-UInt32 $record[$field] "SCM token.$field" }
    Assert-True $record.valid 'SCM token readback'
    Assert-Lab ($record.phase -ceq 'processes' -and $record.pid -eq $ProbePid -and $record.stage -ceq 'COMPLETE' -and $record.error -eq 0) 'SCM token readback is incomplete or targets another process.'
    foreach ($field in @('authentication_id','token_id','modified_id')) { Assert-LuidText $record[$field] "SCM token.$field" }
    Assert-Lab ($record.user_sid -ceq $ParentToken.user_sid -and $record.user_sid_sha256 -ceq $ParentToken.user_sid_sha256 -and $record.user_sid_sha256 -ceq (Get-SidDigest $record.user_sid) -and $record.authentication_id -ceq $ParentToken.authentication_id -and $record.session_id -eq $ParentToken.session_id) 'SCM token differs from the original parent-observed standard actor.'
    if ($Source -ceq 'source') { Assert-Lab ($record.token_type -eq 1 -and $null -eq $record.impersonation_level) 'SCM source must be the actual primary token.' }
    else { Assert-UInt32 $record.impersonation_level 'SCM duplicate impersonation level';Assert-Lab ($record.token_type -eq 2 -and $record.impersonation_level -eq 2) 'SCM duplicate type/level differs from the unassigned AccessCheck token contract.' }
    Assert-Lab ($record.group_count -le 1024 -and $record.privilege_count -le 128) 'SCM token row budget exceeded.'
    $groups=@($Events | Where-Object { $_.event -ceq 'h3s_scm_token_group' -and $_.token_source -ceq $Source })
    $privileges=@($Events | Where-Object { $_.event -ceq 'h3s_scm_token_privilege' -and $_.token_source -ceq $Source })
    Assert-Lab ($groups.Count -eq $record.group_count -and $privileges.Count -eq $record.privilege_count) 'SCM token raw rows are incomplete.'
    $groupKeys=@();$privilegeKeys=@();$privilegeNameKeys=@()
    $seenGroups=[Collections.Generic.HashSet[long]]::new()
    foreach ($group in $groups) {
        Assert-Fields $group @('event','phase','pid','token_source','index','sid','attributes') 'SCM token group'
        foreach ($field in @('pid','index','attributes')) { Assert-UInt32 $group[$field] "SCM group.$field" }
        Assert-Lab ($group.phase -ceq 'processes' -and $group.pid -eq $ProbePid -and $group.index -lt $groups.Count -and $seenGroups.Add([long]$group.index) -and $group.sid -is [string] -and ([Security.Principal.SecurityIdentifier]::new($group.sid)).Value -ceq $group.sid) 'SCM group identity/index is invalid.'
        Assert-Lab ([Array]::IndexOf($Events,$group) -lt [Array]::IndexOf($Events,$record)) 'SCM group row follows its completed token summary.'
        $groupKeys+="$($group.sid)|$($group.attributes)"
    }
    $seenPrivileges=[Collections.Generic.HashSet[long]]::new()
    foreach ($privilege in $privileges) {
        Assert-Fields $privilege @('event','phase','pid','token_source','index','luid','name','attributes') 'SCM token privilege'
        foreach ($field in @('pid','index','attributes')) { Assert-UInt32 $privilege[$field] "SCM privilege.$field" }
        Assert-LuidText $privilege.luid 'SCM privilege LUID'
        Assert-Lab ($privilege.phase -ceq 'processes' -and $privilege.pid -eq $ProbePid -and $privilege.index -lt $privileges.Count -and $seenPrivileges.Add([long]$privilege.index) -and $privilege.name -is [string] -and $privilege.name -cmatch '^Se[A-Za-z]+Privilege$') 'SCM privilege identity/index is invalid.'
        Assert-Lab ([Array]::IndexOf($Events,$privilege) -lt [Array]::IndexOf($Events,$record)) 'SCM privilege row follows its completed token summary.'
        $privilegeKeys+="$($privilege.luid)|$($privilege.attributes)"
        $privilegeNameKeys+="$($privilege.name)|$($privilege.attributes)"
    }
    $parentGroups=@($Events | Where-Object { $_.event -ceq 'h3s_token_group' -and $_.role -ceq 'standard' -and $_.phase -ceq 'processes' } | ForEach-Object { "$($_.sid)|$($_.attributes)" })
    $parentPrivileges=@($Events | Where-Object { $_.event -ceq 'h3s_token_privilege' -and $_.role -ceq 'standard' -and $_.phase -ceq 'processes' } | ForEach-Object { "$($_.name)|$($_.attributes)" })
    Assert-StringMultiset $groupKeys $parentGroups 'SCM groups versus original standard token'
    Assert-StringMultiset $privilegeNameKeys $parentPrivileges 'SCM privileges versus original standard token'
    return [ordered]@{record=$record;groups=$groups;privileges=$privileges;group_keys=$groupKeys;privilege_keys=$privilegeKeys;privilege_name_keys=$privilegeNameKeys}
}

function Assert-ScmThreadToken($Record, [long]$ProbePid) {
    Assert-DiagnosticFields $Record 'event actor phase pid thread_id open_as_self desired_access open_error present query_error query_stage user_sid_sha256 token_type impersonation_level session_id authentication_id token_id modified_id close_error diagnostic_only valid'
    foreach ($field in @('pid','thread_id','desired_access','open_error')) { Assert-UInt32 $Record[$field] "SCM thread token.$field" }
    Assert-Lab ($Record.actor -ceq 'standard' -and $Record.phase -ceq 'processes' -and $Record.pid -eq $ProbePid -and $Record.thread_id -gt 0 -and $Record.desired_access -eq 8) 'SCM thread-token context differs from the actual child.'
    Assert-True $Record.open_as_self 'SCM thread-token OpenAsSelf'
    Assert-True $Record.valid 'SCM thread-token complete observation'
    if ($Record.open_error -eq 1008) {
        Assert-False $Record.present 'SCM calling thread has no token'
        Assert-Lab ($Record.query_stage -ceq 'NOT_ATTEMPTED') 'Absent SCM thread token cannot claim a token query.'
        foreach ($field in @('query_error','user_sid_sha256','token_type','impersonation_level','session_id','authentication_id','token_id','modified_id','close_error')) { Assert-Lab ($null -eq $Record[$field]) "Absent SCM thread token invented $field." }
        return 'CONFIRMED_NO_THREAD_TOKEN'
    }
    Assert-Lab ($Record.open_error -eq 0 -and $Record.query_stage -ceq 'COMPLETE') 'SCM thread-token context is unknown.'
    Assert-True $Record.present 'SCM actual thread token present'
    foreach ($field in @('query_error','token_type','session_id','close_error')) { Assert-UInt32 $Record[$field] "SCM thread token.$field" }
    Assert-Lab ($Record.query_error -eq 0 -and $Record.close_error -eq 0 -and $Record.token_type -in @(1,2)) 'SCM thread-token query/close is incomplete.'
    Assert-Hash $Record.user_sid_sha256 'SCM actual thread SID'
    foreach ($field in @('authentication_id','token_id','modified_id')) { Assert-LuidText $Record[$field] "SCM thread token.$field" }
    if ($Record.token_type -eq 2) { Assert-UInt32 $Record.impersonation_level 'SCM thread impersonation level';Assert-Lab ($Record.impersonation_level -le 3) 'Unknown thread impersonation level.' }
    else { Assert-Lab ($null -eq $Record.impersonation_level) 'Primary thread-token observation invented an impersonation level.' }
    return 'ACTUAL_THREAD_TOKEN_PRESENT'
}

function Assert-ScmCharacterization([object[]]$Events, [string]$NativeEvidence, [long]$ControllerPid,
    [string]$Nonce, [string]$InstallRoot) {
    $layout=Get-OneEvent $Events 'h3s_layout'
    Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE) -and $layout.service_name -ceq ('cos_h3b_'+$Nonce)) 'SCM characterization layout differs from this exact invocation.'
    $account=Get-OneEvent $Events 'h3s_account'
    Assert-Lab ($account.name -ceq ('h3b_'+$Nonce.Substring(0,16)) -and $account.user_sid_sha256 -ceq (Get-SidDigest $account.user_sid)) 'SCM characterization standard principal is not the fresh bound account.'
    foreach ($field in @('created','comment_nonce_match','profile_absent_before','users_membership')) { Assert-True $account[$field] "SCM bound account.$field" }
    $actor=Get-OneEvent $Events 'h3s_token' @{role='standard';phase='processes'}
    $actor=Assert-ObservedToken $Events 'standard' 'processes' $actor.pid $account.user_sid
    Assert-Lab (@($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor' }).Count -eq 2) 'Exactly two SCM descriptor observations are required.'
    foreach ($row in @($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor_chunk' })) { Assert-Lab ($row.phase -cin @('before_setup','before_processes')) 'Unexpected SCM chunk phase.' }
    $before=Assert-ScmDescriptor $Events 'before_setup' $ControllerPid 0
    $current=Assert-ScmDescriptor $Events 'before_processes' $ControllerPid $actor.pid $before.raw_sha256
    $assigned=Get-OneEvent $Events 'h3s_probe_job_membership' @{phase='processes';stage='after_assign'}
    Assert-True $assigned.valid 'SCM measured suspended probe job membership'
    Assert-Lab ($assigned.pid -eq $actor.pid -and [Array]::IndexOf($Events,$before.record) -lt [Array]::IndexOf($Events,$account) -and [Array]::IndexOf($Events,$actor) -lt [Array]::IndexOf($Events,$assigned) -and [Array]::IndexOf($Events,$assigned) -lt [Array]::IndexOf($Events,$current.record)) 'SCM descriptor timing differs from the before-setup/suspended-probe sequence.'
    $tokenRows=@($Events | Where-Object { $_.event -ceq 'h3s_scm_token' })
    Assert-Lab ($tokenRows.Count -eq 2) 'SCM source/duplicate token observations are missing or duplicated.'
    foreach ($row in @($Events | Where-Object { $_.event -cin @('h3s_scm_token','h3s_scm_token_group','h3s_scm_token_privilege') })) { Assert-Lab ($row.token_source -cin @('source','duplicate') -and $row.phase -ceq 'processes' -and $row.pid -eq $actor.pid) 'Unbound extra SCM token row.' }
    $source=Assert-ScmToken $Events 'source' $actor.pid $actor
    $duplicate=Assert-ScmToken $Events 'duplicate' $actor.pid $actor
    Assert-StringMultiset $source.group_keys $duplicate.group_keys 'SCM source/duplicate group multiset'
    Assert-StringMultiset $source.privilege_keys $duplicate.privilege_keys 'SCM source/duplicate privilege LUID multiset'
    Assert-StringMultiset $source.privilege_name_keys $duplicate.privilege_name_keys 'SCM source/duplicate privilege-name multiset'
    $access=Get-OneEvent $Events 'h3s_scm_access_check'
    Assert-DiagnosticFields $access 'event phase pid descriptor_phase sd_sha256 mask generic_read generic_write generic_execute generic_all held_process_pid process_creation_time process_identity_error source_open_error duplicate_error source_query_valid duplicate_query_valid identity_match groups_match privileges_match check_attempted api_success api_error access_status access_error granted_access privilege_count privilege_control privilege_buffer_bytes privilege_set_bytes privilege_set_valid source_close_error duplicate_close_error diagnostic_only valid'
    foreach ($field in @('pid','mask','generic_read','generic_write','generic_execute','generic_all','held_process_pid','process_identity_error','source_open_error','duplicate_error','api_error','access_error','granted_access','privilege_count','privilege_control','privilege_buffer_bytes','privilege_set_bytes','source_close_error','duplicate_close_error')) { Assert-UInt32 $access[$field] "SCM AccessCheck.$field" }
    foreach ($field in @('source_query_valid','duplicate_query_valid','identity_match','groups_match','privileges_match','check_attempted','api_success','privilege_set_valid','valid')) { Assert-True $access[$field] "SCM AccessCheck.$field" }
    Assert-LuidText $access.process_creation_time 'SCM held probe creation time'
    Assert-Lab ($access.phase -ceq 'processes' -and $access.pid -eq $actor.pid -and $access.held_process_pid -eq $actor.pid -and $access.process_identity_error -eq 0 -and $access.descriptor_phase -ceq 'before_processes' -and $access.sd_sha256 -ceq $current.raw_sha256 -and $access.mask -eq 1) 'SCM AccessCheck is not bound to the actual held probe and measured descriptor.'
    Assert-Lab ($access.generic_read -eq 131092 -and $access.generic_write -eq 131106 -and $access.generic_execute -eq 131081 -and $access.generic_all -eq 983103) 'SCM generic mapping differs from the specific observed query.'
    Assert-Lab ($access.source_open_error -eq 0 -and $access.duplicate_error -eq 0 -and $access.api_error -eq 0 -and $access.source_close_error -eq 0 -and $access.duplicate_close_error -eq 0 -and $access.access_status -is [bool]) 'SCM AccessCheck API/handle closure is incomplete.'
    if ($access.access_status) { Assert-Lab ($access.access_error -eq 0 -and ($access.granted_access -band 1) -eq 1) 'Allowed AccessCheck lacks the requested access.' }
    # AccessStatus=false is a successful API observation; its immediate GetLastError is preserved without assigning a required value.
    Assert-Lab ($access.privilege_buffer_bytes -eq 8192 -and $access.privilege_set_bytes -ge 8 -and $access.privilege_set_bytes -le 8192 -and $access.privilege_count -le [Math]::Floor(($access.privilege_set_bytes-8)/12)) 'SCM AccessCheck privilege-set output exceeds its actual returned buffer.'
    $used=@($Events | Where-Object { $_.event -ceq 'h3s_scm_access_privilege' })
    Assert-Lab ($used.Count -eq $access.privilege_count) 'SCM AccessCheck used-privilege rows are incomplete.'
    $seenUsed=[Collections.Generic.HashSet[long]]::new()
    foreach ($row in $used) {
        Assert-Fields $row @('event','phase','pid','index','luid','attributes') 'SCM used privilege'
        foreach ($field in @('pid','index','attributes')) { Assert-UInt32 $row[$field] "SCM used privilege.$field" }
        Assert-LuidText $row.luid 'SCM used privilege LUID'
        Assert-Lab ($row.phase -ceq 'processes' -and $row.pid -eq $actor.pid -and $row.index -lt $used.Count -and $seenUsed.Add([long]$row.index) -and @($source.privileges | Where-Object { $_.luid -ceq $row.luid }).Count -gt 0) 'SCM used privilege is not bound to the original token.'
    }
    Assert-Lab ([Array]::IndexOf($Events,$current.record) -lt [Array]::IndexOf($Events,$source.record) -and [Array]::IndexOf($Events,$source.record) -lt [Array]::IndexOf($Events,$duplicate.record) -and [Array]::IndexOf($Events,$duplicate.record) -lt [Array]::IndexOf($Events,$access)) 'SCM access/token observations are out of order.'
    $report=Get-OneEvent $Events 'h3s_report' @{phase='processes'}
    Assert-True $report.copied 'SCM child raw report preserved'
    Assert-Lab ($report.actor -ceq 'standard' -and $report.pid -eq $actor.pid -and $report.source_report -ceq 'nonadmin-processes.ndjson' -and [Array]::IndexOf($Events,$access) -lt [Array]::IndexOf($Events,$report)) 'SCM child report is not bound to the measured actor/order.'
    $path=Join-Path $NativeEvidence 'nonadmin-processes.ndjson'
    $file=Get-FileEvidence $path 'SCM raw child report' 1048576
    Assert-Lab ($report.bytes -eq $file.bytes -and $report.sha256 -ceq $file.sha256) 'SCM child raw report changed after the protected parent measured it.'
    $child=@(Read-LabEvents $path @('file_right','ancestor_right','process_right','service_right','scm_right','scm_connect','scm_thread_token','scm_rpc_eei_record','scm_rpc_eei_summary','file_read','control_write','control_right','service_query','probe_summary'))
    foreach ($row in $child) { Assert-Lab ($row.actor -ceq 'standard' -and $row.phase -ceq 'processes' -and $row.pid -eq $actor.pid) 'SCM raw child event has an unbound actor/phase/PID.' }
    $comparisonChild=@($child | Where-Object { $_.event -cnotin @('scm_rpc_eei_record','scm_rpc_eei_summary') })
    $context=Get-OneEvent $child 'scm_thread_token'
    $contextState=Assert-ScmThreadToken $context $actor.pid
    $connection=Get-OneEvent $child 'scm_connect'
    Assert-Fields $connection @('event','actor','phase','pid','object','service_name_sha256','name_hash_valid','open_attempted','mask','outcome','win32_error','passed') 'SCM actual connect'
    Assert-True $connection.name_hash_valid 'SCM actual service name hash'
    Assert-True $connection.open_attempted 'SCM actual connect attempted'
    foreach ($field in @('mask','win32_error')) { Assert-UInt32 $connection[$field] "SCM connect.$field" }
    Assert-Lab ($connection.object -ceq 'scm' -and $connection.mask -eq 1 -and $connection.service_name_sha256 -ceq (Get-TextSha256 ('cos_h3b_'+$Nonce) -Utf16LE) -and $connection.passed -is [bool] -and [Array]::IndexOf($comparisonChild,$connection) -eq ([Array]::IndexOf($comparisonChild,$context)+1)) 'SCM actual call lacks immediate thread-token/target binding.'
    if ($connection.win32_error -eq 0) { Assert-Lab ($connection.outcome -ceq 'ALLOWED' -and $connection.passed) 'Successful actual SCM call has an inconsistent result.' }
    elseif ($connection.win32_error -eq 5) { Assert-Lab ($connection.outcome -ceq 'DENIED' -and -not $connection.passed) 'Actual SCM access denial is inconsistent.' }
    else { Assert-Lab ($connection.outcome -ceq 'ERROR' -and -not $connection.passed) 'Actual SCM infrastructure failure is inconsistent.' }
    $comparison='NOT_COMPARABLE_EFFECTIVE_THREAD_TOKEN'
    if ($contextState -ceq 'CONFIRMED_NO_THREAD_TOKEN') {
        $comparison=if ($connection.outcome -ceq 'ERROR') { 'ACTUAL_CALL_ERROR' } elseif ($access.access_status -and $connection.outcome -ceq 'ALLOWED') { 'BOTH_ALLOWED_OBSERVED' } elseif (-not $access.access_status -and $connection.outcome -ceq 'DENIED') { 'BOTH_DENIED_OBSERVED' } else { 'OFFLINE_AND_ACTUAL_RESULTS_DIFFER' }
    }
    return [ordered]@{before_setup=$before;before_processes=$current;descriptor_bytes_unchanged=($before.raw_sha256 -ceq $current.raw_sha256);actor=$actor;source_token=$source.record;duplicate_token=$duplicate.record;token_multisets_verified=$true;access_check=$access;thread_context=$context;thread_context_status=$contextState;actual_scm_connect=$connection;raw_child_report=$file;comparison=$comparison;causal_attribution='NOT_ESTABLISHED';privilege_used_rows=$used}
}

function Assert-AuthzIdentity([object[]]$Events, [string]$Origin, $Actor) {
    $record=Get-OneEvent $Events 'h3s_authz_identity' @{origin=$Origin}
    Assert-Fields $record @('event','method','phase','pid','origin','stage','error','user_sid','user_sid_sha256','user_attributes','group_count','restricted_count','privilege_count','token_type','session_id','authentication_id','token_id','modified_id','valid') 'Authz identity'
    foreach ($field in @('pid','error','user_attributes','group_count','restricted_count','privilege_count')) { Assert-UInt32 $record[$field] "Authz identity.$field" }
    Assert-True $record.valid 'Authz identity readback'
    Assert-Lab ($record.method -ceq 'AUTHZ_QUERY_ONLY' -and $record.phase -ceq 'processes' -and $record.pid -eq $Actor.pid -and $record.stage -ceq 'COMPLETE' -and $record.error -eq 0) 'Authz identity readback is incomplete or targets another actor.'
    Assert-Lab ($record.user_sid -ceq $Actor.user_sid -and $record.user_sid_sha256 -ceq $Actor.user_sid_sha256 -and $record.user_sid_sha256 -ceq (Get-SidDigest $record.user_sid)) 'Authz identity differs from the original measured standard user.'
    if ($Origin -ceq 'source_token') {
        foreach ($field in @('token_type','session_id')) { Assert-UInt32 $record[$field] "Authz source.$field" }
        foreach ($field in @('authentication_id','token_id','modified_id')) { Assert-LuidText $record[$field] "Authz source.$field" }
        Assert-Lab ($record.token_type -eq 1 -and $record.session_id -eq $Actor.session_id -and $record.authentication_id -ceq $Actor.authentication_id) 'Authz source is not the original measured primary token/logon.'
    }
    else {
        Assert-Lab ($Origin -ceq 'authz_context') 'Unknown Authz identity origin.'
        foreach ($field in @('token_type','session_id','authentication_id','token_id','modified_id')) { Assert-Lab ($null -eq $record[$field]) "Authz context must not invent reserved/token-only identity: $field" }
    }
    Assert-Lab ($record.group_count -le 1024 -and $record.restricted_count -le 1024 -and $record.privilege_count -le 128 -and $record.restricted_count -eq $Actor.restricted_count) 'Authz identity row budget/restricted-token binding differs.'
    $groups=@($Events | Where-Object { $_.event -ceq 'h3s_authz_group' -and $_.origin -ceq $Origin })
    $privileges=@($Events | Where-Object { $_.event -ceq 'h3s_authz_privilege' -and $_.origin -ceq $Origin })
    Assert-Lab ($groups.Count -eq ($record.group_count+$record.restricted_count) -and $privileges.Count -eq $record.privilege_count) 'Authz raw identity rows are incomplete.'
    $normalKeys=@();$restrictedKeys=@();$privilegeKeys=@();$privilegeNameKeys=@()
    $seenGroups=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($group in $groups) {
        Assert-Fields $group @('event','method','phase','pid','origin','set','index','sid','attributes') 'Authz group'
        foreach ($field in @('pid','index','attributes')) { Assert-UInt32 $group[$field] "Authz group.$field" }
        Assert-Lab ($group.method -ceq 'AUTHZ_QUERY_ONLY' -and $group.phase -ceq 'processes' -and $group.pid -eq $Actor.pid -and $group.set -cin @('normal','restricted')) 'Authz group row is unbound.'
        $count=if ($group.set -ceq 'normal') { $record.group_count } else { $record.restricted_count }
        Assert-Lab ($group.index -lt $count -and $seenGroups.Add("$($group.set)/$($group.index)") -and $group.sid -is [string] -and ([Security.Principal.SecurityIdentifier]::new($group.sid)).Value -ceq $group.sid) 'Authz group index/SID is malformed or duplicated.'
        Assert-Lab ([Array]::IndexOf($Events,$group) -lt [Array]::IndexOf($Events,$record)) 'Authz group row follows its completed identity summary.'
        if ($group.set -ceq 'normal') { $normalKeys+="$($group.sid)|$($group.attributes)" } else { $restrictedKeys+="$($group.sid)|$($group.attributes)" }
    }
    Assert-Lab ($normalKeys.Count -eq $record.group_count -and $restrictedKeys.Count -eq $record.restricted_count) 'Authz normal/restricted SID sets are incomplete.'
    $seenPrivileges=[Collections.Generic.HashSet[long]]::new()
    foreach ($privilege in $privileges) {
        Assert-Fields $privilege @('event','method','phase','pid','origin','index','luid','name','attributes') 'Authz privilege'
        foreach ($field in @('pid','index','attributes')) { Assert-UInt32 $privilege[$field] "Authz privilege.$field" }
        Assert-LuidText $privilege.luid 'Authz privilege LUID'
        Assert-Lab ($privilege.method -ceq 'AUTHZ_QUERY_ONLY' -and $privilege.phase -ceq 'processes' -and $privilege.pid -eq $Actor.pid -and $privilege.index -lt $privileges.Count -and $seenPrivileges.Add([long]$privilege.index) -and $privilege.name -is [string] -and $privilege.name -cmatch '^Se[A-Za-z]+Privilege$') 'Authz privilege identity/index is invalid.'
        Assert-Lab ([Array]::IndexOf($Events,$privilege) -lt [Array]::IndexOf($Events,$record)) 'Authz privilege row follows its completed identity summary.'
        $privilegeKeys+="$($privilege.luid)|$($privilege.attributes)";$privilegeNameKeys+="$($privilege.name)|$($privilege.attributes)"
    }
    $parentGroups=@($Events | Where-Object { $_.event -ceq 'h3s_token_group' -and $_.role -ceq 'standard' -and $_.phase -ceq 'processes' } | ForEach-Object { "$($_.sid)|$($_.attributes)" })
    $parentPrivileges=@($Events | Where-Object { $_.event -ceq 'h3s_token_privilege' -and $_.role -ceq 'standard' -and $_.phase -ceq 'processes' } | ForEach-Object { "$($_.name)|$($_.attributes)" })
    Assert-StringMultiset $normalKeys $parentGroups 'Authz groups versus original actor'
    Assert-StringMultiset $privilegeNameKeys $parentPrivileges 'Authz privileges versus original actor'
    return [ordered]@{record=$record;normal_keys=$normalKeys;restricted_keys=$restrictedKeys;privilege_keys=$privilegeKeys;privilege_name_keys=$privilegeNameKeys}
}

function Assert-AuthzDescriptor([object[]]$Events, $CurrentDescriptor, [long]$ProbePid) {
    $record=Get-OneEvent $Events 'h3s_authz_descriptor'
    Assert-DiagnosticFields $record 'event method phase pid sd_sha256 compatible reason ace_count unsupported_ace_count unsupported_flags_count unsupported_mask_count unsupported_sid_count validation_error diagnostic_only'
    foreach ($field in @('pid','ace_count','unsupported_ace_count','unsupported_flags_count','unsupported_mask_count','unsupported_sid_count','validation_error')) { Assert-UInt32 $record[$field] "Authz descriptor.$field" }
    Assert-True $record.compatible 'Authz descriptor supported semantics'
    Assert-Lab ($record.method -ceq 'AUTHZ_QUERY_ONLY' -and $record.phase -ceq 'processes' -and $record.pid -eq $ProbePid -and $record.sd_sha256 -ceq $CurrentDescriptor.raw_sha256 -and $record.reason -ceq 'SIMPLE_DACL_SUPPORTED' -and $record.validation_error -eq 0) 'Authz descriptor support observation is incomplete or unbound.'
    foreach ($field in @('unsupported_ace_count','unsupported_flags_count','unsupported_mask_count','unsupported_sid_count')) { Assert-Lab ($record[$field] -eq 0) 'Unsupported SCM semantics cannot be approximated by this Authz method.' }
    $raw=[byte[]]::new([int]$CurrentDescriptor.raw_bytes)
    foreach ($chunk in @($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor_chunk' -and $_.phase -ceq 'before_processes' })) {
        $bytes=[Convert]::FromHexString($chunk.hex);[Array]::Copy($bytes,0,$raw,[int]$chunk.offset,$bytes.Length)
    }
    Assert-Lab ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant() -ceq $CurrentDescriptor.raw_sha256) 'Authz descriptor bytes differ from the verified SCM snapshot.'
    $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($raw,0)
    Assert-Lab (([long]$descriptor.ControlFlags -band 4) -ne 0 -and $null -ne $descriptor.DiscretionaryAcl -and $descriptor.DiscretionaryAcl.Count -eq $record.ace_count) 'Authz requires the actual non-null present DACL.'
    $observed=@()
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        Assert-Lab ([int]$ace.AceType -in @(0,1) -and [int]$ace.AceFlags -eq 0 -and $ace -is [Security.AccessControl.CommonAce] -and -not $ace.IsCallback -and $ace.OpaqueLength -eq 0) 'Authz descriptor has unsupported ACE semantics.'
        $mask=([long]$ace.AccessMask -band 4294967295)
        Assert-Lab (($mask -band (4294967295 -bxor 983103)) -eq 0 -and $ace.BinaryLength -eq (8+$ace.SecurityIdentifier.BinaryLength) -and $ace.SecurityIdentifier.Value -cnotin @('S-1-5-10','S-1-3-4')) 'Authz descriptor mask, ACE size or special trustee is outside this method.'
        $observed+=[ordered]@{type=[int]$ace.AceType;flags=[int]$ace.AceFlags;mask=$mask;sid=$ace.SecurityIdentifier.Value;bytes=$ace.BinaryLength}
    }
    return [ordered]@{record=$record;raw_support_verified=$true;aces=$observed;mandatory_label_scope='NOT_QUERIED'}
}

function Assert-AuthzScmCharacterization([object[]]$Events, [string]$NativeEvidence, [long]$ControllerPid,
    [string]$Nonce, [string]$InstallRoot) {
    $authzEvents=@('h3s_authz_identity','h3s_authz_group','h3s_authz_privilege','h3s_authz_descriptor','h3s_authz_check')
    foreach ($row in @($Events | Where-Object { $_.event -clike 'h3s_authz_*' })) { Assert-Lab ($row.event -cin $authzEvents) 'Unknown Authz diagnostic event.' }
    $layout=Get-OneEvent $Events 'h3s_layout'
    Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE) -and $layout.service_name -ceq ('cos_h3b_'+$Nonce)) 'Authz characterization layout differs from this exact invocation.'
    $account=Get-OneEvent $Events 'h3s_account'
    Assert-Lab ($account.name -ceq ('h3b_'+$Nonce.Substring(0,16)) -and $account.user_sid_sha256 -ceq (Get-SidDigest $account.user_sid)) 'Authz source is not the fresh bound standard account.'
    foreach ($field in @('created','comment_nonce_match','profile_absent_before','users_membership')) { Assert-True $account[$field] "Authz bound account.$field" }
    $actor=Get-OneEvent $Events 'h3s_token' @{role='standard';phase='processes'}
    $actor=Assert-ObservedToken $Events 'standard' 'processes' $actor.pid $account.user_sid
    Assert-Lab (@($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor' }).Count -eq 2) 'Authz requires exactly two original SCM snapshots.'
    foreach ($row in @($Events | Where-Object { $_.event -ceq 'h3s_scm_descriptor_chunk' })) { Assert-Lab ($row.phase -cin @('before_setup','before_processes')) 'Unexpected SCM chunk phase.' }
    $before=Assert-ScmDescriptor $Events 'before_setup' $ControllerPid 0
    $current=Assert-ScmDescriptor $Events 'before_processes' $ControllerPid $actor.pid $before.raw_sha256
    $assigned=Get-OneEvent $Events 'h3s_probe_job_membership' @{phase='processes';stage='after_assign'}
    Assert-True $assigned.valid 'Authz measured suspended probe membership'
    Assert-Lab ($assigned.pid -eq $actor.pid -and [Array]::IndexOf($Events,$before.record) -lt [Array]::IndexOf($Events,$account) -and [Array]::IndexOf($Events,$actor) -lt [Array]::IndexOf($Events,$assigned) -and [Array]::IndexOf($Events,$assigned) -lt [Array]::IndexOf($Events,$current.record)) 'Authz descriptor timing differs from the owned before-setup/suspended-probe sequence.'
    $descriptor=Assert-AuthzDescriptor $Events $current $actor.pid
    Assert-Lab (@($Events | Where-Object { $_.event -ceq 'h3s_authz_identity' }).Count -eq 2) 'Authz source/context identity summaries are missing or duplicated.'
    foreach ($row in @($Events | Where-Object { $_.event -cin @('h3s_authz_identity','h3s_authz_group','h3s_authz_privilege') })) { Assert-Lab ($row.origin -cin @('source_token','authz_context') -and $row.method -ceq 'AUTHZ_QUERY_ONLY' -and $row.phase -ceq 'processes' -and $row.pid -eq $actor.pid) 'Unbound extra Authz identity row.' }
    $source=Assert-AuthzIdentity $Events 'source_token' $actor
    $contextIdentity=Assert-AuthzIdentity $Events 'authz_context' $actor
    Assert-Lab ($source.record.user_attributes -eq $contextIdentity.record.user_attributes) 'Authz context user attributes differ from the actual source token.'
    Assert-StringMultiset $source.normal_keys $contextIdentity.normal_keys 'Authz source/context normal groups'
    Assert-StringMultiset $source.restricted_keys $contextIdentity.restricted_keys 'Authz source/context restricted groups'
    Assert-StringMultiset $source.privilege_keys $contextIdentity.privilege_keys 'Authz source/context privilege LUIDs and attributes'
    Assert-StringMultiset $source.privilege_name_keys $contextIdentity.privilege_name_keys 'Authz source/context privilege names and attributes'
    $check=Get-OneEvent $Events 'h3s_authz_check'
    Assert-DiagnosticFields $check 'event method phase pid held_process_pid process_creation_time process_identity_error sd_sha256 descriptor_compatible source_open_access source_open_error source_query_valid source_actor_match resource_manager_flags resource_manager_error context_flags context_error context_query_valid user_match groups_match restricted_match privileges_match request_flags desired_access reply_length cache_requested audit_requested callbacks_configured check_attempted api_success api_error reply_error granted_access outcome sacl_evaluation sacl_evaluation_result context_free_success resource_manager_free_success source_close_success context_free_error resource_manager_free_error source_close_error diagnostic_only valid'
    foreach ($field in @('pid','held_process_pid','process_identity_error','source_open_access','source_open_error','resource_manager_flags','resource_manager_error','context_flags','context_error','request_flags','desired_access','reply_length','api_error','reply_error','granted_access','context_free_error','resource_manager_free_error','source_close_error')) { Assert-UInt32 $check[$field] "Authz check.$field" }
    foreach ($field in @('descriptor_compatible','source_query_valid','source_actor_match','context_query_valid','user_match','groups_match','restricted_match','privileges_match','check_attempted','api_success','context_free_success','resource_manager_free_success','source_close_success','valid')) { Assert-True $check[$field] "Authz check.$field" }
    foreach ($field in @('cache_requested','audit_requested','callbacks_configured')) { Assert-False $check[$field] "Authz check.$field" }
    Assert-LuidText $check.process_creation_time 'Authz held original probe creation time'
    Assert-Lab ($check.method -ceq 'AUTHZ_QUERY_ONLY' -and $check.phase -ceq 'processes' -and $check.pid -eq $actor.pid -and $check.held_process_pid -eq $actor.pid -and $check.process_identity_error -eq 0 -and $check.sd_sha256 -ceq $current.raw_sha256 -and $check.source_open_access -eq 8) 'Authz read-only source/descriptor is not bound to the original held actor.'
    Assert-Lab ($check.resource_manager_flags -eq 1 -and $check.context_flags -eq 0 -and $check.request_flags -eq 0 -and $check.desired_access -eq 1 -and $check.reply_length -eq 1) 'Authz resource-manager/context/request parameters differ from the bounded query-only method.'
    foreach ($field in @('source_open_error','resource_manager_error','context_error','api_error','context_free_error','resource_manager_free_error','source_close_error')) { Assert-Lab ($check[$field] -eq 0) "Authz API/handle completion failed: $field" }
    Assert-Lab ($check.sacl_evaluation -ceq 'NOT_REQUESTED' -and $null -eq $check.sacl_evaluation_result) 'Unrequested audit evaluation must not be reported as an observation.'
    if ($check.reply_error -eq 0 -and $check.granted_access -eq 1) { Assert-Lab ($check.outcome -ceq 'ALLOWED') 'Authz allowed result is inconsistent.' }
    elseif ($check.reply_error -eq 5 -and $check.granted_access -eq 0) { Assert-Lab ($check.outcome -ceq 'DENIED') 'Authz denied result is inconsistent.' }
    else { throw 'Authz reply is outside the conclusive exact CONNECT1 result contract.' }
    $legacy=Get-OneEvent $Events 'h3s_scm_access_check'
    foreach ($field in @('pid','held_process_pid','process_creation_time','sd_sha256')) {
        if ($null -ne $legacy[$field]) { Assert-Lab ($legacy[$field] -ceq $check[$field]) "Legacy/Authz observed binding differs: $field" }
    }
    $order=@($current.record,$legacy,$descriptor.record,$source.record,$contextIdentity.record,$check)
    for ($index=1;$index -lt $order.Count;++$index) { Assert-Lab ([Array]::IndexOf($Events,$order[$index-1]) -lt [Array]::IndexOf($Events,$order[$index])) 'Authz observation order is inconsistent with source/context cleanup before probe resume.' }
    $report=Get-OneEvent $Events 'h3s_report' @{phase='processes'}
    Assert-True $report.copied 'Authz child raw report preserved'
    Assert-Lab ($report.actor -ceq 'standard' -and $report.pid -eq $actor.pid -and $report.source_report -ceq 'nonadmin-processes.ndjson' -and [Array]::IndexOf($Events,$check) -lt [Array]::IndexOf($Events,$report)) 'Authz comparison lacks the measured child report/order.'
    $path=Join-Path $NativeEvidence 'nonadmin-processes.ndjson'
    $file=Get-FileEvidence $path 'Authz actual child report' 1048576
    Assert-Lab ($report.bytes -eq $file.bytes -and $report.sha256 -ceq $file.sha256) 'Authz comparison child report changed after protected parent observation.'
    $child=@(Read-LabEvents $path @('file_right','ancestor_right','process_right','service_right','scm_right','scm_connect','scm_thread_token','scm_rpc_eei_record','scm_rpc_eei_summary','file_read','control_write','control_right','service_query','probe_summary'))
    foreach ($row in $child) { Assert-UInt32 $row.pid 'Authz compared child PID';Assert-Lab ($row.actor -ceq 'standard' -and $row.phase -ceq 'processes' -and $row.pid -eq $actor.pid) 'Authz comparison has an unbound child row.' }
    $comparisonChild=@($child | Where-Object { $_.event -cnotin @('scm_rpc_eei_record','scm_rpc_eei_summary') })
    $thread=Get-OneEvent $child 'scm_thread_token'
    $threadState=Assert-ScmThreadToken $thread $actor.pid
    $connection=Get-OneEvent $child 'scm_connect'
    Assert-Fields $connection @('event','actor','phase','pid','object','service_name_sha256','name_hash_valid','open_attempted','mask','outcome','win32_error','passed') 'Authz compared actual SCM connect'
    foreach ($field in @('name_hash_valid','open_attempted')) { Assert-True $connection[$field] "Authz compared SCM.$field" }
    foreach ($field in @('mask','win32_error')) { Assert-UInt32 $connection[$field] "Authz compared SCM.$field" }
    Assert-Lab ($connection.object -ceq 'scm' -and $connection.mask -eq 1 -and $connection.service_name_sha256 -ceq (Get-TextSha256 ('cos_h3b_'+$Nonce) -Utf16LE) -and $connection.passed -is [bool] -and [Array]::IndexOf($comparisonChild,$connection) -eq ([Array]::IndexOf($comparisonChild,$thread)+1)) 'Authz comparison lacks immediate real SCM call context/target binding.'
    if ($connection.win32_error -eq 0) { Assert-Lab ($connection.outcome -ceq 'ALLOWED' -and $connection.passed) 'Actual SCM success is inconsistent.' }
    elseif ($connection.win32_error -eq 5) { Assert-Lab ($connection.outcome -ceq 'DENIED' -and -not $connection.passed) 'Actual SCM denial is inconsistent.' }
    else { Assert-Lab ($connection.outcome -ceq 'ERROR' -and -not $connection.passed) 'Actual SCM infrastructure failure is inconsistent.' }
    $comparison='NOT_COMPARABLE_EFFECTIVE_THREAD_TOKEN'
    if ($threadState -ceq 'CONFIRMED_NO_THREAD_TOKEN') {
        $comparison=if ($connection.outcome -ceq 'ERROR') { 'ACTUAL_CALL_ERROR' } elseif ($check.outcome -ceq $connection.outcome) { 'AUTHZ_AND_ACTUAL_'+$check.outcome+'_OBSERVED' } else { 'AUTHZ_AND_ACTUAL_RESULTS_DIFFER' }
    }
    return [ordered]@{method='AUTHZ_QUERY_ONLY';before_setup=$before;before_processes=$current;descriptor_bytes_unchanged=($before.raw_sha256 -ceq $current.raw_sha256);supported_descriptor=$descriptor;actor=$actor;source_token=$source.record;authz_context=$contextIdentity.record;authentication_id_provenance='SOURCE_TOKEN_STATISTICS';context_multisets_verified=$true;authz_check=$check;legacy_observed_identity_coherent=$true;thread_context=$thread;thread_context_status=$threadState;actual_scm_connect=$connection;raw_child_report=$file;comparison=$comparison;causal_attribution='NOT_ESTABLISHED';promotes_legacy_win32_result=$false}
}

function Get-LegacyScmCharacterization([object[]]$Events, [string]$NativeEvidence, [long]$ControllerPid,
    [string]$Nonce, [string]$InstallRoot) {
    $legacyEvents=@('h3s_scm_descriptor','h3s_scm_descriptor_chunk','h3s_scm_token','h3s_scm_token_group','h3s_scm_token_privilege','h3s_scm_access_check','h3s_scm_access_privilege')
    $result=[ordered]@{method='WIN32_ACCESS_CHECK_TOKEN_DUPLICATE';status='INCOMPLETE_OR_INVALID';schema_valid=$false;result_available=$false;validation_passed=$false;failure=$null;raw_records=@($Events | Where-Object { $_.event -cin $legacyEvents });raw_access_check=$null;observations=$null;promotes_authz_result=$false}
    try {
        $result.observations=Assert-ScmCharacterization $Events $NativeEvidence $ControllerPid $Nonce $InstallRoot
        $result.status='VALIDATED_CHARACTERIZATION_ONLY';$result.schema_valid=$true;$result.result_available=$true;$result.validation_passed=$true
        $result.raw_access_check=$result.observations.access_check
    }
    catch {
        $result.failure=$_.Exception.Message
        # A coherent failed token open remains an observed input failure, never a Win32 AccessCheck result.
        try {
            $access=Get-OneEvent $Events 'h3s_scm_access_check'
            $result.raw_access_check=$access
            Assert-DiagnosticFields $access 'event phase pid descriptor_phase sd_sha256 mask generic_read generic_write generic_execute generic_all held_process_pid process_creation_time process_identity_error source_open_error duplicate_error source_query_valid duplicate_query_valid identity_match groups_match privileges_match check_attempted api_success api_error access_status access_error granted_access privilege_count privilege_control privilege_buffer_bytes privilege_set_bytes privilege_set_valid source_close_error duplicate_close_error diagnostic_only valid'
            $actor=Get-OneEvent $Events 'h3s_token' @{role='standard';phase='processes'}
            foreach ($field in @('pid','held_process_pid','process_identity_error','source_open_error','mask','generic_read','generic_write','generic_execute','generic_all','privilege_buffer_bytes')) { Assert-UInt32 $access[$field] "legacy SCM.$field" }
            Assert-LuidText $access.process_creation_time 'legacy held probe creation time'
            Assert-Hash $access.sd_sha256 'legacy measured descriptor digest'
            Assert-Lab ($access.phase -ceq 'processes' -and $access.pid -eq $actor.pid -and $access.held_process_pid -eq $actor.pid -and $access.process_identity_error -eq 0 -and $access.source_open_error -gt 0 -and $access.descriptor_phase -ceq 'before_processes' -and $access.mask -eq 1) 'Legacy token-open failure lacks the original held-probe binding.'
            Assert-Lab ($access.generic_read -eq 131092 -and $access.generic_write -eq 131106 -and $access.generic_execute -eq 131081 -and $access.generic_all -eq 983103 -and $access.privilege_buffer_bytes -eq 8192) 'Legacy query parameters differ.'
            $descriptor=Get-OneEvent $Events 'h3s_scm_descriptor' @{phase='before_processes'}
            Assert-Lab ($access.sd_sha256 -ceq $descriptor.sd_sha256 -and $descriptor.probe_pid -eq $actor.pid) 'Legacy failed input references another descriptor/probe.'
            foreach ($field in @('source_query_valid','duplicate_query_valid','check_attempted','valid')) { Assert-False $access[$field] "legacy SCM.$field" }
            foreach ($field in @('duplicate_error','identity_match','groups_match','privileges_match','api_success','api_error','access_status','access_error','granted_access','privilege_count','privilege_control','privilege_set_bytes','privilege_set_valid','source_close_error','duplicate_close_error')) { Assert-Lab ($null -eq $access[$field]) "Unattempted legacy operation invented $field." }
            Assert-Lab (@($Events | Where-Object { $_.event -cin @('h3s_scm_token','h3s_scm_token_group','h3s_scm_token_privilege','h3s_scm_access_privilege') }).Count -eq 0) 'Failed source-token open cannot have token or AccessCheck output rows.'
            $result.status='NOT_ATTEMPTED_SOURCE_TOKEN_OPEN_FAILED';$result.schema_valid=$true
        }
        catch { $result.failure+='; legacy failed-input validation: '+$_.Exception.Message }
    }
    return $result
}

function Get-ServiceCustodyCharacterization($Native, [string]$NativeEvidence, $ServiceIdentity,
    [object[]]$LogonObservations, [string]$Nonce, [string]$InstallRoot) {
    $result=[ordered]@{schema='continuityos.h3.service-custody-characterization/v2';active_method='AUTHZ_QUERY_ONLY';status='INCOMPLETE_OR_INVALID';validation_passed=$false;read_only=$true;diagnostic_only=$true;promotes_native_result=$false;production_c0='HOLD';t11='HOLD';t12='HOLD';t40='HOLD';full_r7b1='HOLD';l37='PARKED';source_valid=$false;source_failure=$null;protected_stdout_sha256=$null;native_exit_code=$null;scm=[ordered]@{method='AUTHZ_QUERY_ONLY';status='NOT_OBSERVED';validation_passed=$false;failure=$null;raw_records=@();observations=$null};legacy_win32_access_check=$null;logon_sessions=@()}
    $events=@()
    try {
        Assert-Lab ($null -ne $Native -and $Native.termination_verified -and -not $Native.timed_out -and $Native.stderr -ceq '') 'Protected primary output/confirmed exit is unavailable for characterization.'
        $result.native_exit_code=$Native.exit_code
        $result.protected_stdout_sha256=Get-TextSha256 $Native.stdout
        $events=@(Read-ProtectedEventText $Native.stdout)
        $layout=Get-OneEvent $events 'h3s_layout'
        Assert-Lab ($layout.nonce -ceq $Nonce -and $layout.root_sha256_utf16le -ceq (Get-TextSha256 $InstallRoot -Utf16LE)) 'Characterization source belongs to a different invocation.'
        $result.source_valid=$true
        $result.scm.raw_records=@($events | Where-Object { $_.event -cin @('h3s_scm_descriptor','h3s_scm_descriptor_chunk','h3s_authz_identity','h3s_authz_group','h3s_authz_privilege','h3s_authz_descriptor','h3s_authz_check') })
    }
    catch { $result.source_failure=$_.Exception.Message }
    if ($result.source_valid) {
        try { $result.legacy_win32_access_check=Get-LegacyScmCharacterization $events $NativeEvidence $Native.pid $Nonce $InstallRoot }
        catch { $result.legacy_win32_access_check=[ordered]@{method='WIN32_ACCESS_CHECK_TOKEN_DUPLICATE';status='INCOMPLETE_OR_INVALID';schema_valid=$false;result_available=$false;validation_passed=$false;failure=$_.Exception.Message;promotes_authz_result=$false} }
        try {
            $result.scm.observations=Assert-AuthzScmCharacterization $events $NativeEvidence $Native.pid $Nonce $InstallRoot
            $result.scm.status='VALIDATED_CHARACTERIZATION_ONLY';$result.scm.validation_passed=$true
        }
        catch { $result.scm.status='INCOMPLETE_OR_INVALID';$result.scm.failure=$_.Exception.Message }
    }
    foreach ($phase in @('after_primary','after_recovery')) {
        $item=[ordered]@{phase=$phase;status='MISSING_OR_INVALID';schema_valid=$false;conclusive=$false;failure=$null;observation=$null;session_id_matches_original_token=$null;profile_cleanup_proven=$false}
        try {
            $matching=@($LogonObservations | Where-Object { $_.phase -ceq $phase })
            Assert-Lab ($matching.Count -eq 1) 'Original-service LSA observation phase is missing or duplicated.'
            $observation=$matching[0];$item.observation=$observation
            Assert-Lab ($result.source_valid -and $null -ne $ServiceIdentity -and $ServiceIdentity.logon_identity_status -ceq 'BOUND_ORIGINAL_SERVICE_TOKEN' -and $ServiceIdentity.source_stdout_sha256 -ceq $result.protected_stdout_sha256) 'Original service logon identity lacks protected primary provenance.'
            foreach ($field in @('sid','sid_sha256','authentication_id','service_pid','service_creation_time','source_stdout_sha256')) { Assert-Lab ($observation.identity[$field] -ceq $ServiceIdentity[$field]) "LSA observation rebound original identity: $field" }
            Assert-Lab ($observation.native_exit_confirmed -and $null -ne $observation.process -and $observation.lifecycle.started -and $observation.lifecycle.termination_verified -and $observation.lifecycle.pid -eq $observation.process.pid -and $observation.process.termination_verified -and -not $observation.process.timed_out -and $observation.process.stderr -ceq '') 'LSA observer lifecycle did not complete cleanly.'
            $arguments=@($observation.process.arguments)
            Assert-Lab ($arguments.Count -eq 3 -and $arguments[0] -ceq '--observe-logon-session' -and $arguments[1] -ceq $ServiceIdentity.sid -and $arguments[2] -ceq $ServiceIdentity.authentication_id) 'LSA observer command differs from the exact original service identity.'
            $raw=@(Read-ProtectedEventText $observation.process.stdout @('h3s_logon_session_observation'))
            Assert-Lab ($raw.Count -eq 1) 'LSA observer has missing/duplicate raw records.'
            $item.conclusive=Assert-LogonQueryRecord $raw[0] $ServiceIdentity $observation.process.pid $observation.process.exit_code
            $item.schema_valid=$true;$item.status=$raw[0].observation_status
            if ($null -ne $raw[0].session_id) { $item.session_id_matches_original_token=$raw[0].session_id -eq $ServiceIdentity.session_id }
        }
        catch { $item.failure=$_.Exception.Message }
        $result.logon_sessions+=$item
    }
    $result.validation_passed=$result.source_valid -and $result.scm.validation_passed -and $LogonObservations.Count -eq 2 -and @($result.logon_sessions | Where-Object { -not $_.schema_valid -or -not $_.conclusive }).Count -eq 0
    if ($result.validation_passed) { $result.status='VALIDATED_CHARACTERIZATION_ONLY' }
    return $result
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
    $allowed=@('h3s_error','h3s_layout','h3s_absence','h3s_names_absent','h3s_account','h3s_image_copy','h3s_private_ui','h3s_profile','h3s_profile_metadata','h3s_profile_cleanup','h3s_pipe_security','h3s_service_config','h3s_service_binding','h3s_service_exit','h3s_child_binding','h3s_token','h3s_token_group','h3s_token_privilege','h3s_file','h3s_ancestor','h3s_process','h3s_report','h3s_log','h3s_control','h3s_probe_job_created','h3s_probe_job_membership','h3s_probe_job_retired','h3s_probe_exit','h3s_wrong_pin','h3s_b0','h3s_cleanup','h3s_summary','h3s_scm_descriptor','h3s_scm_descriptor_chunk','h3s_scm_token','h3s_scm_token_group','h3s_scm_token_privilege','h3s_scm_access_check','h3s_scm_access_privilege','h3s_authz_identity','h3s_authz_group','h3s_authz_privilege','h3s_authz_descriptor','h3s_authz_check')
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
        $childEvents=@(Read-LabEvents $path @('file_right','ancestor_right','process_right','service_right','scm_right','scm_connect','scm_thread_token','scm_rpc_eei_record','scm_rpc_eei_summary','file_read','control_write','control_right','service_query','probe_summary'))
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
    diagnostic_pair_execution_budget_seconds=8;logon_diagnostic_process_timeout_seconds=2;profile_diagnostic_process_timeout_seconds=6;profile_diagnostic_operation_timeout_seconds=3;process_termination_confirmation_grace_seconds=5;process_output_drain_budget_seconds=5
    profile_event_process_timeout_seconds=5;profile_event_records_per_channel=256;profile_event_sentinel_records=1;profile_event_xml_byte_cap=32768;profile_event_output_byte_cap=524288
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
$logonDiagnostics=@()
$diagnosticPairs=@()
$characterization=[ordered]@{schema='continuityos.h3.service-custody-characterization/v2';active_method='AUTHZ_QUERY_ONLY';status='NOT_RUN';validation_passed=$false;promotes_native_result=$false}
$profileDiagnosticsVerified=$false
$profileDiagnosticLifecycles=@{after_primary=@{started=$false;pid=0;termination_verified=$false};after_recovery=@{started=$false;pid=0;termination_verified=$false}}
$logonDiagnosticLifecycles=@{after_primary=@{started=$false;pid=0;termination_verified=$false};after_recovery=@{started=$false;pid=0;termination_verified=$false}}
$profileEventLifecycle=@{started=$false;pid=0;termination_verified=$false}
$profileEventObservation=$null
$rpcObservation=$null
$copy=$null
$controllerSid=$null
$identity=$null
$provisioning=@{created=$false;path=$recoveryRoot;directory_file_id='';executable_created=$false;executable_path='';executable_file_id=''}
$primaryLifecycle=@{started=$false;pid=0;termination_verified=$false}
$recoveryLifecycle=@{started=$false;pid=0;termination_verified=$false}
$primaryTimeBounds=@{start_call_before_utc=$null;termination_observed_at_utc=$null;pid=0}
$recoveryTimeBounds=@{start_call_before_utc=$null;termination_observed_at_utc=$null;pid=0}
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
    foreach ($relative in @('native/windows/h3_service_custody/h3_service_custody.h','native/windows/h3_service_custody/h3_service_custody_host.c','native/windows/h3_service_custody/h3_service_custody_service.c','native/windows/h3_service_custody/h3_service_custody_common.c','native/windows/h3_service_custody/h3_service_custody_probe.c','native/windows/h3_service_custody/h3_service_custody_logon.c','native/windows/h3_probe/h3_probe.idl','native/windows/h3_probe/h3_probe_server.c','native/windows/h3_probe/h3_probe_client.c','native/windows/h3_probe/h3_probe_common.c','native/windows/h3_probe/h3_probe_common.h','scripts/windows/Run-H3NativeFeasibility.ps1','scripts/windows/Run-H3ServiceCustodyLab.ps1','.github/workflows/h3-service-custody-lab.yml','docs/H3_SERVICE_CUSTODY_R7B1B_20261129.md')) { $inputs+=Get-FileEvidence (Join-Path $repo $relative) $relative }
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
    $native=Invoke-BoundedProcess -Executable $copy.executable.path -Arguments @('--lab',$installRoot,$nativeEvidence,$server,$verifier) -WorkingDirectory $recoveryRoot -TimeoutSeconds $harnessTimeoutSeconds -Lifecycle $primaryLifecycle -TimeBounds $primaryTimeBounds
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
        }
        catch {
            $receipt['service_profile_identity_failure']=$_.Exception.Message
        }
        try {
            $pair=Invoke-ServiceDiagnosticPair 'after_primary' $serviceProfileIdentity $primaryLifecycle.termination_verified $copy $controllerSid $logonDiagnosticLifecycles.after_primary $profileDiagnosticLifecycles.after_primary
            $diagnosticPairs+=$pair;$logonDiagnostics+=$pair.logon;$profileDiagnostics+=$pair.profile
        }
        catch { $receipt['after_primary_diagnostic_pair_failure']=$_.Exception.Message }
        # A failed read-only diagnostic must never skip the existing owned recovery.
        try {
            Assert-Lab $primaryLifecycle.termination_verified 'Primary termination is unknown; concurrent recovery is prohibited.'
            [void](Assert-ProtectedRecoveryCopy $copy $controllerSid)
            $recoveryAttempted=$true
            $recovery=Invoke-BoundedProcess -Executable $copy.executable.path -Arguments @('--cleanup-owned',(Join-Path $installRoot 'ownership.bin'),$nonce) -WorkingDirectory $recoveryRoot -TimeoutSeconds $recoveryTimeoutSeconds -Lifecycle $recoveryLifecycle -TimeBounds $recoveryTimeBounds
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
                $pair=Invoke-ServiceDiagnosticPair 'after_recovery' $serviceProfileIdentity ($recoveryAttempted -and $recoveryLifecycle.termination_verified) $copy $controllerSid $logonDiagnosticLifecycles.after_recovery $profileDiagnosticLifecycles.after_recovery
                $diagnosticPairs+=$pair;$logonDiagnostics+=$pair.logon;$profileDiagnostics+=$pair.profile
            }
            catch { $receipt['after_recovery_diagnostic_pair_failure']=$_.Exception.Message }
        }
    }
    # This independent read-only observation occurs after owned recovery and the
    # unchanged LSA/CIM pair. Its result never promotes any acceptance gate.
    $eventExitsConfirmed=$nativeAttempted -and $recoveryAttempted -and $primaryLifecycle.termination_verified -and $recoveryLifecycle.termination_verified -and $primaryTimeBounds.pid -eq $primaryLifecycle.pid -and $recoveryTimeBounds.pid -eq $recoveryLifecycle.pid
    $profileEventObservation=Invoke-ServiceProfileEventObservation $serviceProfileIdentity $primaryTimeBounds $recoveryTimeBounds $eventExitsConfirmed $copy $controllerSid $profileEventLifecycle
    try {
        $characterization=Get-ServiceCustodyCharacterization $native $nativeEvidence $serviceProfileIdentity $logonDiagnostics $nonce $installRoot
    }
    catch {
        $characterization=[ordered]@{schema='continuityos.h3.service-custody-characterization/v2';active_method='AUTHZ_QUERY_ONLY';status='INVALID_OR_UNAVAILABLE';validation_passed=$false;diagnostic_failure=$_.Exception.Message;promotes_native_result=$false}
    }
    $rpcObservation=Get-ScmRpcObservation $native $nativeEvidence $nonce $installRoot
    if ($primaryValidated -and $recoveryValidated) {
        try { Assert-ProfileObservations $profileDiagnostics $serviceProfileIdentity;$profileDiagnosticsVerified=$true }
        catch { $receipt['profile_diagnostic_validation_failure']=$_.Exception.Message }
    }
    try {
        $diagnosticsTerminated=@(@($profileDiagnosticLifecycles.Values)+@($logonDiagnosticLifecycles.Values)+@($profileEventLifecycle) | Where-Object { $_.started -and -not $_.termination_verified }).Count -eq 0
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
        Write-Receipt (Join-Path $evidenceRoot 'characterization.json') $characterization
        Write-Receipt (Join-Path $evidenceRoot 'profile-events.json') $profileEventObservation
        Write-Receipt (Join-Path $evidenceRoot 'scm-rpc.json') $rpcObservation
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
    $receipt['primary_time_bounds']=$primaryTimeBounds
    $receipt['recovery_time_bounds']=$recoveryTimeBounds
    $receipt['profile_event_diagnostic']=$profileEventObservation
    $receipt['profile_event_lifecycle']=$profileEventLifecycle
    $receipt['scm_rpc_diagnostic']=$rpcObservation
    $receipt['profile_diagnostics']=$profileDiagnostics
    $receipt['profile_diagnostics_verified']=$profileDiagnosticsVerified
    $receipt['profile_diagnostic_lifecycles']=$profileDiagnosticLifecycles
    $receipt['logon_diagnostics']=$logonDiagnostics
    $receipt['logon_diagnostic_lifecycles']=$logonDiagnosticLifecycles
    $receipt['diagnostic_pairs']=$diagnosticPairs
    $receipt['characterization']=$characterization
    $receipt['helper_provisioning']=$provisioning
    $receipt['finished_at_utc']=[DateTimeOffset]::UtcNow.ToString('o')
    if ($primaryValidated -and $recoveryValidated -and $profileDiagnosticsVerified -and $characterization.validation_passed -and $helperRemoved -and $sourceStable -and $curationComplete) {
        $receipt['status']='PASS_R7B1B_STANDARD_USER_SERVICE_CUSTODY_ONLY'
        $exitCode=0
    }
    else { $receipt['status']='FAILED_OR_BLOCKED';$exitCode=1 }
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $receipt
    $receipt | ConvertTo-Json -Depth 24 | Write-Output
    if ($null -ne $identity) { $identity.Dispose() }
}
exit $exitCode
