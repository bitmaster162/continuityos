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

# Disposable R7B1-a observations only. The ordinary actor is an allowed-access
# characterization; the AppContainer is a separate Windows token restriction.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$harnessTimeoutSeconds = 60
$controlText = 'H3_R7B1A_CONTROL_PUBLIC_BYTES_32'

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
          [int]$TimeoutSeconds, [int]$MaxOutputBytes = 1048576)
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
            stdout = $stdout
            stderr = $stderr
        }
    }
    finally {
        $watch.Stop()
        if ($started -and -not $process.HasExited) {
            $process.Kill($true)
            [void]$process.WaitForExit(5000)
        }
        $process.Dispose()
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
        $ancestors.Add([ordered]@{depth=$ancestors.Count; path_sha256=(Get-TextSha256 $path -Utf16LE)})
        $path = [IO.Path]::GetDirectoryName($path)
    }
    Assert-Lab ($ancestors.Count -gt 0) 'Fixture must have drive-root ancestry.'
    return $ancestors.ToArray()
}

function Assert-RightObservation($Event, [string]$Actor, [long]$Mask) {
    Assert-Lab ($Event.actor -ceq $Actor) 'Right observation has the wrong actor.'
    Assert-Integer $Event.desired_access 'desired_access'
    Assert-Integer $Event.win32_error 'win32_error'
    Assert-Lab ($Event.desired_access -eq $Mask) 'Right observation has the wrong access mask.'
    Assert-True $Event.passed 'right passed'
    $result = if ($Actor -ceq 'ordinary') { 'ALLOWED' } else { 'DENIED' }
    $errorCode = if ($Actor -ceq 'ordinary') { 0 } else { 5 }
    Assert-Lab ($Event.result -ceq $result -and $Event.win32_error -eq $errorCode) 'An infrastructure error is not an expected access result.'
}

function Assert-ChildReport([object[]]$Events, [string]$Actor, [string]$Phase, [object[]]$Ancestors) {
    $summary = Get-OneEvent $Events 'probe_summary'
    Assert-Lab ($summary.actor -ceq $Actor -and $summary.phase -ceq $Phase -and $summary.status -ceq 'PASS') 'Child report identity/status mismatch.'
    foreach ($field in @('pid','rights_tested','rights_passed','read_controls','write_controls','ancestor_count','ancestor_rights_tested','ancestor_rights_passed')) {
        Assert-Integer $summary[$field] "probe_summary.$field"
    }
    Assert-Lab ($summary.pid -gt 0 -and $summary.write_controls -eq 1) 'Child PID/control evidence missing.'
    Assert-False $summary.production_admitted 'probe production admission'
    if ($Actor -ceq 'ordinary') { Assert-Lab ($summary.classification -ceq 'EXPECTED_ALLOWED_CHARACTERIZATION') 'Ordinary actor must remain an allowed characterization.' }
    else { Assert-Lab ($summary.classification -ceq 'BOUNDED_APPCONTAINER_ACCESS_CHECK') 'AppContainer classification mismatch.' }
    foreach ($event in $Events) {
        Assert-Integer $event.pid 'child event PID'
        Assert-Lab ($event.pid -eq $summary.pid -and $event.actor -ceq $Actor) 'Child event actor/PID mismatch.'
    }
    $expected = [ordered]@{}
    if ($Phase -ceq 'files') {
        $fileRights = [ordered]@{FILE_WRITE_DATA=2; FILE_APPEND_DATA=4; DELETE=65536; WRITE_DAC=262144; WRITE_OWNER=524288}
        $directoryRights = [ordered]@{FILE_ADD_FILE=2; FILE_DELETE_CHILD=64; DELETE=65536; WRITE_DAC=262144; WRITE_OWNER=524288}
        foreach ($object in @('pin','verifier')) { foreach ($right in $fileRights.Keys) { $expected["$object/$right"] = $fileRights[$right] } }
        foreach ($object in @('trusted_dir','fixture_root')) { foreach ($right in $directoryRights.Keys) { $expected["$object/$right"] = $directoryRights[$right] } }
        $rightEvents = @($Events | Where-Object { $_.event -ceq 'file_right' })
        Assert-Lab ($summary.read_controls -eq 2) 'File probes must perform both read controls.'
        Assert-Lab (@($Events | Where-Object { $_.event -ceq 'file_read' }).Count -eq 2) 'Missing/duplicate file-read controls.'
        foreach ($object in @('pin','verifier')) {
            $read = Get-OneEvent $Events 'file_read' @{object=$object}
            Assert-Integer $read.bytes 'file_read.bytes'
            Assert-Lab ($read.bytes -gt 0) 'File-read control is empty.'
            Assert-Hash $read.sha256 'file_read.sha256'
            Assert-True $read.passed 'file_read.passed'
        }
    }
    else {
        $processRights = [ordered]@{PROCESS_VM_READ=16; PROCESS_VM_WRITE=32; PROCESS_VM_OPERATION=8; PROCESS_CREATE_THREAD=2; PROCESS_DUP_HANDLE=64; PROCESS_CREATE_PROCESS=128; WRITE_DAC=262144; WRITE_OWNER=524288; PROCESS_TERMINATE=1}
        foreach ($object in @('broker','verifier')) { foreach ($right in $processRights.Keys) { $expected["$object/$right"] = $processRights[$right] } }
        $rightEvents = @($Events | Where-Object { $_.event -ceq 'process_right' })
        Assert-Lab ($summary.read_controls -eq 0) 'Process probe read-control count must be zero.'
    }
    Assert-Lab ($summary.rights_tested -eq $expected.Count -and $summary.rights_passed -eq $expected.Count -and $rightEvents.Count -eq $expected.Count) 'Missing/extra fixed right observations.'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($event in $rightEvents) {
        $key = "$($event.object)/$($event.right)"
        Assert-Lab (@($expected.Keys) -ccontains $key) 'Unexpected fixed right observation.'
        Assert-Lab ($seen.Add($key)) 'Duplicate fixed right observation.'
        Assert-RightObservation $event $Actor $expected[$key]
    }
    $ancestorEvents = @($Events | Where-Object { $_.event -ceq 'ancestor_right' })
    $expectedAncestorCount = if ($Actor -ceq 'appcontainer' -and $Phase -ceq 'files') { $Ancestors.Count } else { 0 }
    Assert-Lab ($summary.ancestor_count -eq $expectedAncestorCount -and $summary.ancestor_rights_tested -eq (5 * $expectedAncestorCount) -and $summary.ancestor_rights_passed -eq (5 * $expectedAncestorCount) -and $ancestorEvents.Count -eq (5 * $expectedAncestorCount)) 'Ancestor observation count mismatch.'
    if ($expectedAncestorCount -gt 0) {
        $seenAncestors = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($event in $ancestorEvents) {
            Assert-Integer $event.ancestor_depth 'ancestor_depth'
            Assert-Integer $event.pid 'ancestor pid'
            Assert-Lab ($event.ancestor_depth -ge 0 -and $event.ancestor_depth -lt $Ancestors.Count -and $event.pid -eq $summary.pid) 'Ancestor depth/PID mismatch.'
            Assert-Lab ($event.path_sha256 -ceq $Ancestors[$event.ancestor_depth].path_sha256) 'Ancestor path digest mismatch.'
            Assert-Lab (@($directoryRights.Keys) -ccontains $event.right) 'Unexpected ancestor right.'
            Assert-Lab ($seenAncestors.Add("$($event.ancestor_depth)/$($event.right)")) 'Duplicate ancestor right.'
            Assert-RightObservation $event $Actor $directoryRights[$event.right]
        }
    }
    $control = Get-OneEvent $Events 'control_write'
    Assert-Integer $control.bytes 'control_write.bytes'
    Assert-Integer $control.win32_error 'control_write.win32_error'
    Assert-Lab ($control.phase -ceq $Phase -and $control.win32_error -eq 0) 'Child control phase/error mismatch.'
    Assert-Lab ($control.bytes -eq 32 -and $control.sha256 -ceq (Get-TextSha256 $controlText)) 'Child write control differs from the public 32-byte fixture.'
    Assert-True $control.passed 'control_write.passed'
    return $summary
}

function Copy-CuratedFile([string]$SourceRoot, [string]$Name, [string]$DestinationRoot) {
    $source = Join-Path $SourceRoot $Name
    if (-not (Test-Path -LiteralPath $source)) { return }
    [void](Get-FileEvidence $source $Name 1048576)
    New-Item -ItemType Directory -Path $DestinationRoot -Force | Out-Null
    $destination = Join-Path $DestinationRoot $Name
    Assert-Lab (-not (Test-Path -LiteralPath $destination)) 'Curated receipt destination already exists.'
    [IO.File]::Copy($source, $destination, $false)
}

function Build-Custody([string]$BuildRoot, [string]$B0BuildRoot, [string]$EvidenceRoot) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    Assert-Lab (Test-Path -LiteralPath $vswhere -PathType Leaf) 'TOOLCHAIN_UNAVAILABLE: vswhere.exe'
    $discovery = Invoke-BoundedProcess $vswhere @('-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath') $repo 15
    Assert-Lab (-not $discovery.timed_out -and $discovery.exit_code -eq 0 -and [bool]$discovery.stdout.Trim()) 'TOOLCHAIN_UNAVAILABLE: Visual C++ x64 installation'
    $vcvars = Join-Path $discovery.stdout.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
    Assert-Lab (Test-Path -LiteralPath $vcvars -PathType Leaf) 'TOOLCHAIN_UNAVAILABLE: vcvars64.bat'
    $source = Join-Path $repo 'native\windows\h3_custody'
    $b0source = Join-Path $repo 'native\windows\h3_probe'
    $generated = Join-Path $B0BuildRoot 'generated'
    $toolProbe = Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt = Join-Path $EvidenceRoot 'toolchain.json'
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    $binary = Join-Path $BuildRoot 'h3_custody.exe'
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
[ordered]@{schema='continuityos.h3.custody-toolchain/v1'; tools=$tools; vc_tools_version=$env:VCToolsVersion; windows_sdk_version=$env:WindowsSDKVersion; sdk_root=$env:WindowsSdkDir; target_architecture=$env:VSCMD_ARG_TGT_ARCH; handwritten_warning_policy='/W4 /WX'} |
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
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\host.obj" "$source\h3_custody_host.c"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$b0source" /I"$source" /Fo"$BuildRoot\probe.obj" "$source\h3_custody_probe.c"
if errorlevel 1 exit /b %errorlevel%
link.exe /NOLOGO /WX /MACHINE:X64 /OUT:"$binary" "$BuildRoot\host.obj" "$BuildRoot\probe.obj" "$B0BuildRoot\common.obj" "$B0BuildRoot\client_stub.obj" Rpcrt4.lib Advapi32.lib Bcrypt.lib Userenv.lib Ole32.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled = Invoke-BoundedProcess (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d','/c',$batch) $BuildRoot $BuildTimeoutSeconds
    Write-Receipt (Join-Path $EvidenceRoot 'compile-command.json') $compiled
    Assert-Lab (-not $compiled.timed_out -and $compiled.exit_code -eq 0) 'CUSTODY_COMPILE_FAILED: see compile-command.json.'
    $artifacts = @()
    foreach ($path in @($binary,(Join-Path $BuildRoot 'host.obj'),(Join-Path $BuildRoot 'probe.obj'),(Join-Path $B0BuildRoot 'common.obj'),(Join-Path $B0BuildRoot 'client_stub.obj'))) {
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

function Assert-CustodyEvidence([string]$NativeEvidence, [string]$HostLog, [string]$FixtureRoot, $ServerEvidence, $VerifierEvidence, [int]$ExpectedHostPid) {
    $hostEvents = @(Read-LabEvents $HostLog @('custody_host_token','custody_profile','custody_token','custody_target_token','custody_file','custody_control','custody_report','custody_probe_exit','custody_process','custody_cleanup','custody_summary'))
    $hostToken = Get-OneEvent $hostEvents 'custody_host_token'
    foreach ($field in @('pid','integrity_rid','appcontainer','capabilities','elevated','debug_enabled')) { Assert-Integer $hostToken[$field] "custody_host_token.$field" }
    Assert-Lab ($hostToken.pid -eq $ExpectedHostPid -and $hostToken.appcontainer -eq 0 -and $hostToken.integrity_rid -ge 8192) 'Native host token constraints/process binding are not observed.'
    Assert-Hash $hostToken.user_sid_sha256 'native host SID'
    $profile = Get-OneEvent $hostEvents 'custody_profile'
    Assert-True $profile.created 'fresh AppContainer profile'
    Assert-Integer $profile.capabilities 'profile capabilities'
    Assert-Lab ($profile.profile_name -is [string] -and $profile.profile_name -cmatch '^H3Custody\.[0-9a-f]{32}$' -and $profile.capabilities -eq 0) 'Fresh zero-capability profile evidence is malformed.'
    $summary = Get-OneEvent $hostEvents 'custody_summary'
    Assert-Lab ($summary.status -ceq 'R7B1A_APPCONTAINER_CUSTODY_PASS') 'Native custody summary is not PASS.'
    foreach ($field in @('production_c0','t11','t12','t40')) { Assert-Lab ($summary[$field] -ceq 'HOLD') "Lab cannot promote $field." }
    Assert-Lab ($summary.l37 -ceq 'PARKED') 'Lab cannot unpark L37.'
    foreach ($field in @('child_reports','controls_verified','b0_verifier_exit','elapsed_ms')) { Assert-Integer $summary[$field] "custody_summary.$field" }
    Assert-Lab ($summary.child_reports -eq 4 -and $summary.controls_verified -eq 4 -and $summary.b0_verifier_exit -eq 0 -and $summary.elapsed_ms -ge 0 -and $summary.elapsed_ms -le 60000) 'Native summary lacks bounded child/positive-control completion.'
    foreach ($field in @('files_stable','processes_stable','cleanup_complete')) { Assert-True $summary[$field] "custody_summary.$field" }
    $ancestors = @(Get-Ancestors $FixtureRoot)
    $childSummaries = @()
    $childEvents = @{}
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_token' }).Count -eq 4) 'Missing/extra child token evidence.'
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_control' }).Count -eq 4) 'Missing/extra parent control evidence.'
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_report' }).Count -eq 4) 'Missing/extra copied-report evidence.'
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_probe_exit' }).Count -eq 4) 'Missing/extra child exit evidence.'
    $pids = [Collections.Generic.HashSet[long]]::new()
    $packageHashes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($actor in @('ordinary','appcontainer')) {
        foreach ($phase in @('files','processes')) {
            $allowed = if ($phase -ceq 'files') { @('file_read','file_right','ancestor_right','control_write','probe_summary') } else { @('process_right','control_write','probe_summary') }
            $events = @(Read-LabEvents (Join-Path $NativeEvidence "$actor-$phase.ndjson") $allowed)
            $child = Assert-ChildReport $events $actor $phase $ancestors
            Assert-Lab ($pids.Add([long]$child.pid)) 'Child PID reused within the lab observations.'
            $childSummaries += $child
            $childEvents["$actor/$phase"] = $events
            $token = Get-OneEvent $hostEvents 'custody_token' @{actor=$actor;phase=$phase}
            foreach ($field in @('pid','appcontainer','capabilities','integrity_rid','parent_integrity_rid','elevated','debug_enabled')) { Assert-Integer $token[$field] "custody_token.$field" }
            Assert-Lab ($token.pid -eq $child.pid -and $token.parent_integrity_rid -eq $hostToken.integrity_rid -and $token.user_sid_sha256 -ceq $hostToken.user_sid_sha256) 'Parent token does not identify the reported child/host user.'
            foreach ($field in @('primary','user_sid_match','appcontainer_sid_match','valid')) { Assert-True $token[$field] "custody_token.$field" }
            if ($actor -ceq 'appcontainer') {
                Assert-Hash $token.package_sid_sha256 'AppContainer package SID'
                [void]$packageHashes.Add($token.package_sid_sha256)
                Assert-Lab ($token.appcontainer -eq 1 -and $token.capabilities -eq 0 -and $token.debug_enabled -eq 0 -and $token.integrity_rid -eq 4096 -and $token.integrity_rid -lt $token.parent_integrity_rid) 'AppContainer token constraints are not observed.'
            }
            else {
                Assert-Lab ($token.appcontainer -eq 0 -and $token.package_sid_sha256 -ceq '' -and $token.integrity_rid -eq $token.parent_integrity_rid -and $token.capabilities -eq $hostToken.capabilities) 'Ordinary token differs from the parent token constraints.'
            }
            $copied = Get-OneEvent $hostEvents 'custody_report' @{actor=$actor;phase=$phase}
            $reportName = "$actor-$phase.ndjson"
            $reportEvidence = Get-FileEvidence (Join-Path $NativeEvidence $reportName) $reportName 1048576
            foreach ($field in @('pid','bytes')) { Assert-Integer $copied[$field] "custody_report.$field" }
            Assert-Lab ($copied.pid -eq $child.pid -and $copied.source_report -ceq $reportName -and $copied.bytes -eq $reportEvidence.bytes -and $copied.sha256 -ceq $reportEvidence.sha256) 'Copied report is not bound to the parent-observed child and exact bytes.'
            Assert-True $copied.copied 'parent report copied'
            Assert-True $copied.valid 'parent report valid'
            $childExit = Get-OneEvent $hostEvents 'custody_probe_exit' @{actor=$actor;phase=$phase}
            foreach ($field in @('pid','exit_code')) { Assert-Integer $childExit[$field] "custody_probe_exit.$field" }
            Assert-Lab ($childExit.pid -eq $child.pid -and $childExit.exit_code -eq 0) 'Child completion is not bound to the reported process.'
            Assert-True $childExit.valid 'child exit valid'
            $control = Get-OneEvent $hostEvents 'custody_control' @{actor=$actor;phase=$phase}
            Assert-Integer $control.bytes 'parent control bytes'
            Assert-Integer $control.pid 'parent control PID'
            Assert-Lab ($control.pid -eq $child.pid -and $control.source_report -ceq $reportName -and $control.bytes -eq 32 -and $control.sha256 -ceq (Get-TextSha256 $controlText)) 'Parent-read control content/child binding mismatch.'
            Assert-True $control.match 'parent control match'
        }
    }
    Assert-Lab ($packageHashes.Count -eq 1) 'AppContainer probes did not use the same measured fresh package identity.'
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_file' }).Count -eq 8) 'Missing/extra file snapshots.'
    $beforeFiles = @{}
    foreach ($object in @('pin','verifier','trusted_dir','fixture_root')) {
        $before = Get-OneEvent $hostEvents 'custody_file' @{phase='before';object=$object}
        $after = Get-OneEvent $hostEvents 'custody_file' @{phase='after';object=$object}
        foreach ($record in @($before,$after)) {
            Assert-Hash $record.security_sha256 'file security descriptor'
            Assert-Lab ($record.file_id -is [string] -and $record.file_id -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}:[0-9a-f]{8}$') 'File identity is missing.'
            Assert-True $record.expected_acl 'expected file ACL'
            Assert-True $record.dacl_protected 'protected file DACL'
            Assert-Integer $record.label_rid 'file integrity label'
            Assert-Lab ($record.label_rid -eq $hostToken.integrity_rid) 'File integrity label differs from the observed host.'
            if ($object -in @('trusted_dir','fixture_root')) {
                Assert-True $record.directory 'snapshot directory'
                Assert-Lab ($record.bytes -eq 0 -and $record.sha256 -ceq ('0' * 64)) 'Directory snapshot content representation is malformed.'
            }
            else { Assert-False $record.directory 'snapshot file' }
        }
        Assert-Integer $before.bytes 'file bytes before'
        Assert-Integer $after.bytes 'file bytes after'
        foreach ($field in @('sha256','file_id','security_sha256','bytes')) { Assert-Lab ($before[$field] -ceq $after[$field]) "File snapshot changed: $object/$field" }
        if ($object -in @('pin','verifier')) { Assert-Hash $before.sha256 'file content hash' }
        $beforeFiles[$object] = $before
    }
    Assert-Lab ($beforeFiles.pin.bytes -eq 72) 'Public pin must be the B0 72-byte CNG public blob.'
    Assert-Lab ($beforeFiles.verifier.sha256 -ceq $VerifierEvidence.sha256 -and $beforeFiles.verifier.bytes -eq $VerifierEvidence.bytes) 'Copied verifier differs from the actually built B0 client.'
    foreach ($actor in @('ordinary','appcontainer')) {
        foreach ($object in @('pin','verifier')) {
            $read = Get-OneEvent $childEvents["$actor/files"] 'file_read' @{object=$object}
            Assert-Lab ($read.bytes -eq $beforeFiles[$object].bytes -and $read.sha256 -ceq $beforeFiles[$object].sha256) 'Child file-read control differs from the parent snapshot.'
        }
    }
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_process' }).Count -eq 4) 'Missing/extra live process snapshots.'
    Assert-Lab (@($hostEvents | Where-Object { $_.event -ceq 'custody_target_token' }).Count -eq 2) 'Missing/extra target token observations.'
    $processes = @{}
    foreach ($object in @('broker','verifier')) {
        $before = Get-OneEvent $hostEvents 'custody_process' @{phase='before';object=$object}
        $after = Get-OneEvent $hostEvents 'custody_process' @{phase='after';object=$object}
        foreach ($record in @($before,$after)) {
            Assert-Integer $record.pid 'process PID'
            Assert-Lab ($record.pid -gt 0) 'Live target PID is absent.'
            Assert-Hash $record.image_sha256 'process image hash'
            Assert-Hash $record.security_sha256 'process security descriptor'
            Assert-Lab ($record.creation_time -is [string] -and $record.creation_time -cmatch '^[0-9a-f]{8}:[0-9a-f]{8}$') 'Process creation time is missing.'
            Assert-True $record.alive 'target alive'
            Assert-True $record.identity_match 'target identity match'
            if ($object -ceq 'verifier') { Assert-True $record.suspended 'verifier held suspended' }
            else { Assert-False $record.suspended 'broker running' }
        }
        foreach ($field in @('pid','image_sha256','creation_time','security_sha256')) { Assert-Lab ($before[$field] -ceq $after[$field]) "Target process identity changed: $object/$field" }
        $expectedImage = if ($object -ceq 'broker') { $ServerEvidence.sha256 } else { $VerifierEvidence.sha256 }
        Assert-Lab ($before.image_sha256 -ceq $expectedImage) 'Live target image differs from the built B0 binary.'
        $targetToken = Get-OneEvent $hostEvents 'custody_target_token' @{actor=$object;phase='processes'}
        foreach ($field in @('pid','appcontainer','capabilities','integrity_rid','parent_integrity_rid','elevated','debug_enabled')) { Assert-Integer $targetToken[$field] "target token.$field" }
        foreach ($field in @('primary','appcontainer_sid_match','user_sid_match','valid')) { Assert-True $targetToken[$field] "target token.$field" }
        Assert-Lab ($targetToken.pid -eq $before.pid -and $targetToken.appcontainer -eq 0 -and $targetToken.package_sid_sha256 -ceq '' -and $targetToken.user_sid_sha256 -ceq $hostToken.user_sid_sha256 -and $targetToken.integrity_rid -eq $hostToken.integrity_rid -and $targetToken.parent_integrity_rid -eq $hostToken.integrity_rid -and $targetToken.capabilities -eq $hostToken.capabilities) 'Live target token identity mismatch.'
        $processes[$object] = $before
    }
    Assert-Lab ($processes.broker.pid -ne $processes.verifier.pid -and -not $pids.Contains([long]$processes.broker.pid) -and -not $pids.Contains([long]$processes.verifier.pid)) 'Target and probe process identities overlap.'
    foreach ($actor in @('ordinary','appcontainer')) {
        foreach ($event in @($childEvents["$actor/processes"] | Where-Object { $_.event -ceq 'process_right' })) {
            Assert-Integer $event.target_pid 'process_right target PID'
            Assert-Lab ($event.target_pid -eq $processes[$event.object].pid) 'Process access probe was aimed at a different target PID.'
        }
    }
    $broker = @(Read-LabEvents (Join-Path $NativeEvidence 'broker.stdout.log') @('ready','callback','challenge','application'))
    $verifier = @(Read-LabEvents (Join-Path $NativeEvidence 'verifier.stdout.log') @('result'))
    $ready = Get-OneEvent $broker 'ready'
    Assert-Lab ($ready.pid -eq $processes.broker.pid -and $ready.public_key_sha256 -ceq $beforeFiles.pin.sha256) 'B0 broker readiness is not bound to the measured process/public pin.'
    Assert-Hash $ready.interface_acl_sha256 'B0 interface ACL'
    Assert-False $ready.production_admitted 'B0 production admission'
    $challenge = Get-OneEvent $broker 'challenge'
    Assert-Lab ($challenge.client_pid -eq $processes.verifier.pid -and $challenge.signed_client_pid -eq $processes.verifier.pid) 'B0 challenge does not identify the measured verifier.'
    Assert-Hash $challenge.nonce_sha256 'B0 challenge nonce'
    Assert-Hash $challenge.transcript_sha256 'B0 challenge transcript'
    Assert-False $challenge.relay 'B0 relay'
    $application = Get-OneEvent $broker 'application'
    Assert-Lab ($application.bytes -eq 32 -and $application.cumulative_bytes -eq 32) 'B0 server did not observe exactly one 32-byte canary.'
    $result = Get-OneEvent $verifier 'result'
    foreach ($field in @('rpc_status','application_bytes_attempted','application_bytes_acknowledged','challenge_count')) { Assert-Integer $result[$field] "B0 result.$field" }
    Assert-Lab ($result.verdict -ceq 'LAB_VERIFIED_CANARY_SENT' -and $result.reason -ceq 'FRESH_NATIVE_PROOF_AND_CANARY_ACK' -and $result.rpc_status -eq 0 -and $result.application_bytes_attempted -eq 32 -and $result.application_bytes_acknowledged -eq 32 -and $result.challenge_count -eq 1) 'Actual B0 client did not acknowledge the native positive control.'
    Assert-True $result.proof_verified 'B0 proof verified'
    Assert-False $result.production_admitted 'B0 client production admission'
    $callbacks = @($broker | Where-Object { $_.event -ceq 'callback' })
    foreach ($callback in $callbacks) {
        Assert-True $callback.accepted 'B0 callback accepted'
        Assert-False $callback.null_session 'B0 null session'
        foreach ($field in @('client_pid','impersonation_level','revert_status','appcontainer','integrity_rid','capability_count')) { Assert-Integer $callback[$field] "B0 callback.$field" }
        Assert-Lab ($callback.client_pid -eq $processes.verifier.pid -and $callback.impersonation_level -eq 1 -and $callback.revert_status -eq 0 -and $callback.appcontainer -eq 0 -and $callback.integrity_rid -eq $hostToken.integrity_rid -and $callback.capability_count -eq $hostToken.capabilities -and $callback.token_user_sid_sha256 -ceq $hostToken.user_sid_sha256) 'B0 callback lacks exact verifier token/Identify/revert binding.'
        Assert-Hash $callback.token_user_sid_sha256 'B0 caller SID hash'
    }
    foreach ($opnum in @(0,1)) { Assert-Lab (@($callbacks | Where-Object { $_.opnum -eq $opnum }).Count -ge 1) 'B0 dispatch lacks its operation callback.' }
    $cleanup = Get-OneEvent $hostEvents 'custody_cleanup'
    foreach ($field in @('children_stopped','profile_created','profile_deleted','profile_folder_absent','fixture_cleanup')) { Assert-True $cleanup[$field] "custody_cleanup.$field" }
    Assert-Integer $cleanup.profile_hresult 'profile cleanup HRESULT'
    Assert-Lab ($cleanup.profile_hresult -eq 0) 'AppContainer profile deletion did not return S_OK.'
    Assert-Lab (-not (Test-Path -LiteralPath $FixtureRoot)) 'Native fixture cleanup is not reflected in the filesystem.'
    return [ordered]@{status='PASS_OBSERVED_R7B1A_ONLY'; child_reports=$childSummaries; fixed_right_observations=76; ancestor_count=$ancestors.Count; ancestor_right_observations=(5*$ancestors.Count); controls_verified=4; b0_application_bytes_acknowledged=32; b0_application_bytes_received=32; cleanup_verified=$true}
}

if (-not $IsWindows) { throw 'This custody lab requires a disposable Windows runner.' }
Assert-Lab ([bool]$env:RUNNER_TEMP -and [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) 'RUNNER_TEMP must identify the disposable runner directory.'
$tempRoot = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\','/')
if (-not $OutputRoot) { $OutputRoot = Join-Path $tempRoot 'h3-custody-lab' }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot).TrimEnd('\','/')
Assert-Lab ($OutputRoot -cmatch '^[A-Za-z]:\\' -and $OutputRoot.StartsWith($tempRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) 'OutputRoot must be a drive-absolute child of RUNNER_TEMP.'
Assert-NoReparseAncestry $OutputRoot
Assert-Lab (-not (Test-Path -LiteralPath $OutputRoot)) 'OutputRoot must be fresh for this invocation.'
$buildRoot = Join-Path $OutputRoot 'build'
$evidenceRoot = Join-Path $OutputRoot 'evidence'
$nativeEvidence = Join-Path $OutputRoot 'native-evidence'
$fixtureRoot = Join-Path $OutputRoot 'fixture'
$b0Root = Join-Path $OutputRoot 'b0'
New-Item -ItemType Directory -Path $buildRoot,$evidenceRoot,$nativeEvidence | Out-Null
$receipt = [ordered]@{
    schema='continuityos.h3.custody-lab/v1'; stage='R7B1A_APPCONTAINER_CUSTODY_LAB'; status='NOT_RUN';
    started_at_utc=[DateTimeOffset]::UtcNow.ToString('o'); expected_source_sha=$ExpectedSourceSha.ToLowerInvariant();
    production_c0='HOLD'; t11='HOLD'; t12='HOLD'; t40='HOLD'; l37='PARKED';
    production_admission='NOT_PRODUCTION_ADMITTED'; production_execution_authority='NONE'; production_can_execute=$false;
    lab_execution_authority='AUTHORIZED_DISPOSABLE_CI';
    ordinary_actor='EXPECTED_ALLOWED_CHARACTERIZATION'; lab_scope='DISPOSABLE_PUBLIC_FIXTURES_ONLY';
    host_identity_sha256=(Get-TextSha256 ([Environment]::MachineName));
    architecture=[string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture;
    os_description=[Runtime.InteropServices.RuntimeInformation]::OSDescription;
    image_os=$env:ImageOS; image_version=$env:ImageVersion;
    github_run_id=$env:GITHUB_RUN_ID; github_run_attempt=$env:GITHUB_RUN_ATTEMPT; github_job=$env:GITHUB_JOB;
    harness_timeout_seconds=$harnessTimeoutSeconds; build_timeout_seconds=$BuildTimeoutSeconds
}
$exitCode = 1
try {
    $receipt['git_head'] = Read-Git @('rev-parse','HEAD')
    $receipt['git_tree'] = Read-Git @('rev-parse','HEAD^{tree}')
    Assert-Lab ($receipt.git_head -ceq $receipt.expected_source_sha) 'Git HEAD does not match the expected source SHA.'
    Assert-Lab (-not (Read-Git @('status','--porcelain','--untracked-files=all'))) 'A clean committed Git baseline is required.'
    $receipt['git_clean_before'] = $true
    $osBuild = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $receipt['windows_build'] = $osBuild.CurrentBuildNumber
    $receipt['windows_update_build_revision'] = $osBuild.UBR
    $inputs = @()
    foreach ($relative in @('native/windows/h3_custody/h3_custody.h','native/windows/h3_custody/h3_custody_host.c','native/windows/h3_custody/h3_custody_probe.c','native/windows/h3_probe/h3_probe.idl','native/windows/h3_probe/h3_probe_server.c','native/windows/h3_probe/h3_probe_client.c','native/windows/h3_probe/h3_probe_common.c','native/windows/h3_probe/h3_probe_common.h','scripts/windows/Run-H3NativeFeasibility.ps1','scripts/windows/Run-H3CustodyLab.ps1','.github/workflows/h3-custody-lab.yml')) {
        $inputs += Get-FileEvidence (Join-Path $repo $relative) $relative
    }
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $inputs
    $b0 = Invoke-BoundedProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $repo 'scripts\windows\Run-H3NativeFeasibility.ps1'),'-ExpectedSourceSha',$receipt.expected_source_sha,'-OutputRoot',$b0Root,'-BuildTimeoutSeconds',[string]$BuildTimeoutSeconds,'-BuildOnly') $repo ($BuildTimeoutSeconds + 30)
    Write-Receipt (Join-Path $evidenceRoot 'b0-build-command.json') $b0
    Assert-Lab (-not $b0.timed_out -and $b0.exit_code -eq 0) 'B0_BUILD_FAILED: see b0-build-command.json.'
    $b0Receipt = Get-Content -LiteralPath (Join-Path $b0Root 'evidence\run.json') -Raw | ConvertFrom-Json -AsHashtable
    Assert-Lab ($b0Receipt.status -ceq 'BUILD_PASS_NATIVE_CASES_NOT_RUN' -and $b0Receipt.git_head -ceq $receipt.git_head -and $b0Receipt.git_tree -ceq $receipt.git_tree -and $b0Receipt.compile_status -ceq 'PASS') 'B0 build receipt does not bind the exact source.'
    Assert-True $b0Receipt.git_clean 'B0 clean baseline'
    $b0Build = Join-Path $b0Root 'build'
    $server = Join-Path $b0Build 'h3_probe_server.exe'
    $verifier = Join-Path $b0Build 'h3_probe_client.exe'
    $serverEvidence = Get-FileEvidence $server 'h3_probe_server.exe'
    $verifierEvidence = Get-FileEvidence $verifier 'h3_probe_client.exe'
    Write-Receipt (Join-Path $evidenceRoot 'b0-input-binaries.json') @($serverEvidence,$verifierEvidence)
    $binary = Build-Custody $buildRoot $b0Build $evidenceRoot
    $native = Invoke-BoundedProcess $binary @('--lab',$fixtureRoot,$nativeEvidence,$server,$verifier) $buildRoot $harnessTimeoutSeconds
    Write-Receipt (Join-Path $evidenceRoot 'harness-command.json') $native
    $hostLog = Join-Path $evidenceRoot 'custody-host.stdout.ndjson'
    [IO.File]::WriteAllText($hostLog, $native.stdout, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $evidenceRoot 'custody-host.stderr.log'), $native.stderr, [Text.UTF8Encoding]::new($false))
    Assert-Lab (-not $native.timed_out -and $native.exit_code -eq 0) 'CUSTODY_NATIVE_FAILED: see harness-command.json and native reports.'
    Assert-Lab ($native.stderr -ceq '') 'CUSTODY_NATIVE_STDERR: unexpected host diagnostics require review.'
    $receipt['observations'] = Assert-CustodyEvidence $nativeEvidence $hostLog $fixtureRoot $serverEvidence $verifierEvidence $native.pid
    $receipt['status'] = 'PASS_R7B1A_APPCONTAINER_CUSTODY_ONLY'
    $exitCode = 0
}
catch {
    $receipt['status'] = 'FAILED_OR_BLOCKED'
    $receipt['failure'] = $_.Exception.Message
}
finally {
    try {
        Assert-Lab ((Read-Git @('rev-parse','HEAD')) -ceq $receipt.expected_source_sha -and -not (Read-Git @('status','--porcelain','--untracked-files=all'))) 'Source baseline changed during the custody lab.'
        $receipt['git_clean_after'] = $true
    }
    catch { $receipt['status']='FAILED_OR_BLOCKED'; $receipt['baseline_after_failure']=$_.Exception.Message; $exitCode=1 }
    try {
        foreach ($name in @('run.json','source-files.json','toolchain.json','compile-command.json','native-artifacts.json','generated-h3_probe.h','generated-h3_probe_c.c','generated-h3_probe_s.c')) {
            Copy-CuratedFile (Join-Path $b0Root 'evidence') $name (Join-Path $evidenceRoot 'b0-build')
        }
        foreach ($name in @('ordinary-files.ndjson','appcontainer-files.ndjson','ordinary-processes.ndjson','appcontainer-processes.ndjson','broker.stdout.log','broker.stderr.log','verifier.stdout.log','verifier.stderr.log')) {
            Copy-CuratedFile $nativeEvidence $name (Join-Path $evidenceRoot 'native')
        }
    }
    catch { $receipt['status']='FAILED_OR_BLOCKED'; $receipt['curation_failure']=$_.Exception.Message; $exitCode=1 }
    $receipt['finished_at_utc'] = [DateTimeOffset]::UtcNow.ToString('o')
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $receipt
    $receipt | ConvertTo-Json -Depth 24 | Write-Output
}
exit $exitCode
