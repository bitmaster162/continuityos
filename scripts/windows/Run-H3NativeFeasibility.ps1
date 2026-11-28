#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string]$ExpectedSourceSha,
    [string]$OutputRoot = '',
    [ValidateRange(1, 180)]
    [int]$BuildTimeoutSeconds = 120,
    [ValidateRange(1, 30)]
    [int]$CaseTimeoutSeconds = 20,
    [switch]$BuildOnly
)

# Disposable native feasibility only. No owner DB, installed runtime, service,
# account, ACL, TPM, grant or production admission is managed by this script.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

function Get-TextSha256([string]$Text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Write-Receipt([string]$Path, $Value) {
    $Value | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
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
        if (-not $process.Start()) { throw 'process failed to start' }
        $started = $true
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) {
            $process.Kill($true)
            if (-not $process.WaitForExit(5000)) { throw 'process termination unverified' }
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdoutTask, $stderrTask), 5000)) {
            throw 'process output did not close within the evidence deadline'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $outputBytes = [Text.Encoding]::UTF8.GetByteCount($stdout) + [Text.Encoding]::UTF8.GetByteCount($stderr)
        if ($outputBytes -gt $MaxOutputBytes) { throw 'process output exceeded the evidence budget' }
        return [ordered]@{
            executable = [IO.Path]::GetFileName($Executable)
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
    $result = Invoke-BoundedProcess -Executable 'git.exe' -Arguments $Arguments -WorkingDirectory $repo -TimeoutSeconds 15
    if ($result.timed_out -or $result.exit_code -ne 0) { throw 'Git baseline could not be verified' }
    return $result.stdout.Trim()
}

function Get-FileEvidence([string]$Path, [string]$Name) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "not an ordinary evidence file: $Name"
    }
    return [ordered]@{
        name = $Name
        bytes = $item.Length
        sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

function Build-NativeProbe([string]$BuildRoot, [string]$EvidenceRoot) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'TOOLCHAIN_UNAVAILABLE: vswhere.exe' }
    $discovery = Invoke-BoundedProcess -Executable $vswhere -Arguments @(
        '-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
        '-property', 'installationPath'
    ) -WorkingDirectory $repo -TimeoutSeconds 15
    if ($discovery.timed_out -or $discovery.exit_code -ne 0 -or -not $discovery.stdout.Trim()) {
        throw 'TOOLCHAIN_UNAVAILABLE: Visual C++ x64 installation'
    }
    $vcvars = Join-Path $discovery.stdout.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) { throw 'TOOLCHAIN_UNAVAILABLE: vcvars64.bat' }
    $generated = Join-Path $BuildRoot 'generated'
    New-Item -ItemType Directory -Path $generated -Force | Out-Null
    $source = Join-Path $repo 'native\windows\h3_probe'
    $idl = Join-Path $source 'h3_probe.idl'
    $serverSource = Join-Path $source 'h3_probe_server.c'
    $clientSource = Join-Path $source 'h3_probe_client.c'
    $commonSource = Join-Path $source 'h3_probe_common.c'
    $server = Join-Path $BuildRoot 'h3_probe_server.exe'
    $client = Join-Path $BuildRoot 'h3_probe_client.exe'
    $toolProbe = Join-Path $BuildRoot 'capture-toolchain.ps1'
    $toolReceipt = Join-Path $EvidenceRoot 'toolchain.json'
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    foreach ($path in @($vcvars, $BuildRoot, $generated, $source, $toolProbe, $toolReceipt, $pwsh)) {
        if ($path -match '[%"!\r\n]') { throw 'unsupported batch metacharacter in build path' }
    }
    @'
param([string]$Output)
$ErrorActionPreference = 'Stop'
$tools = @()
foreach ($name in @('cl.exe', 'midl.exe', 'link.exe')) {
    $path = (Get-Command $name -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $item = Get-Item -LiteralPath $path
    $tools += [ordered]@{ name=$name; path=$path; file_version=$item.VersionInfo.FileVersion;
        sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
}
[ordered]@{ schema='continuityos.h3.native-toolchain/v1'; tools=$tools;
    vc_tools_version=$env:VCToolsVersion; windows_sdk_version=$env:WindowsSDKVersion;
    sdk_root=$env:WindowsSdkDir; target_architecture=$env:VSCMD_ARG_TGT_ARCH;
    handwritten_warning_policy='/W4 /WX'; generated_stub_warning_policy='/W3 (diagnostics retained)' } |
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
midl.exe /nologo /env x64 /robust /app_config /prefix client Rpc_ server Impl_ /out "$generated" /h h3_probe.h "$idl"
if errorlevel 1 exit /b %errorlevel%
copy /b "$generated\h3_probe.h" "$EvidenceRoot\generated-h3_probe.h" >nul
if errorlevel 1 exit /b %errorlevel%
copy /b "$generated\h3_probe_c.c" "$EvidenceRoot\generated-h3_probe_c.c" >nul
if errorlevel 1 exit /b %errorlevel%
copy /b "$generated\h3_probe_s.c" "$EvidenceRoot\generated-h3_probe_s.c" >nul
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$source" /Fo"$BuildRoot\server.obj" "$serverSource"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$source" /Fo"$BuildRoot\client.obj" "$clientSource"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W4 /WX /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /I"$source" /Fo"$BuildRoot\common.obj" "$commonSource"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W3 /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /Fo"$BuildRoot\server_stub.obj" "$generated\h3_probe_s.c"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /W3 /O2 /TC /D_WIN32_WINNT=0x0A00 /c /I"$generated" /Fo"$BuildRoot\client_stub.obj" "$generated\h3_probe_c.c"
if errorlevel 1 exit /b %errorlevel%
link.exe /NOLOGO /WX /MACHINE:X64 /OUT:"$server" "$BuildRoot\server.obj" "$BuildRoot\common.obj" "$BuildRoot\server_stub.obj" "$BuildRoot\client_stub.obj" Rpcrt4.lib Advapi32.lib Bcrypt.lib
if errorlevel 1 exit /b %errorlevel%
link.exe /NOLOGO /WX /MACHINE:X64 /OUT:"$client" "$BuildRoot\client.obj" "$BuildRoot\common.obj" "$BuildRoot\client_stub.obj" Rpcrt4.lib Advapi32.lib Bcrypt.lib
exit /b %errorlevel%
"@ | Set-Content -LiteralPath $batch -Encoding ascii
    $compiled = Invoke-BoundedProcess -Executable (Join-Path $env:SystemRoot 'System32\cmd.exe') `
        -Arguments @('/d', '/c', $batch) -WorkingDirectory $BuildRoot -TimeoutSeconds $BuildTimeoutSeconds
    Write-Receipt (Join-Path $EvidenceRoot 'compile-command.json') $compiled
    if ($compiled.timed_out -or $compiled.exit_code -ne 0) { throw 'NATIVE_COMPILE_FAILED: see compile-command.json' }
    $artifacts = @()
    foreach ($path in @($server, $client, (Join-Path $generated 'h3_probe.h'),
                        (Join-Path $generated 'h3_probe_c.c'), (Join-Path $generated 'h3_probe_s.c'))) {
        $name = [IO.Path]::GetFileName($path)
        $item = Get-FileEvidence $path $name
        if ($path.EndsWith('.exe')) {
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            $item['authenticode_status'] = [string]$signature.Status
            $item['artifact_use'] = 'UNSIGNED_LAB_BINARY_NOT_PRODUCTION_ADMITTED'
        }
        $artifacts += $item
    }
    Write-Receipt (Join-Path $EvidenceRoot 'native-artifacts.json') $artifacts
    return @{ server=$server; client=$client }
}

function Start-LabProcess([string]$Executable, [string[]]$Arguments, [string]$Name,
                          [string]$CaseRoot, [Collections.Generic.List[object]]$Processes) {
    $stdoutPath = Join-Path $CaseRoot ($Name + '.stdout.ndjson')
    $stderrPath = Join-Path $CaseRoot ($Name + '.stderr.txt')
    $stdoutStream = [IO.FileStream]::new($stdoutPath, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, 1, [IO.FileOptions]::Asynchronous)
    $stderrStream = [IO.FileStream]::new($stderrPath, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, 1, [IO.FileOptions]::Asynchronous)
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.WorkingDirectory = $buildRoot
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw 'native process failed to start' }
    }
    catch {
        $stdoutStream.Dispose()
        $stderrStream.Dispose()
        $process.Dispose()
        throw
    }
    $entry = @{
        name=$Name; process=$process; pid=$process.Id; closed=$false;
        stdout_path=$stdoutPath; stderr_path=$stderrPath;
        stdout_stream=$stdoutStream; stderr_stream=$stderrStream;
        stdout_task=$process.StandardOutput.BaseStream.CopyToAsync($stdoutStream);
        stderr_task=$process.StandardError.BaseStream.CopyToAsync($stderrStream);
        watch=[Diagnostics.Stopwatch]::StartNew(); exit_code=$null
    }
    $Processes.Add($entry)
    return $entry
}

function Stop-LabProcess($Entry) {
    if ($Entry.closed) { return }
    try {
        # Exact handles created by this invocation only; no process-name killing.
        if (-not $Entry.process.HasExited) { $Entry.process.Kill() }
        if (-not $Entry.process.WaitForExit(5000)) { throw 'native process termination unverified' }
        $Entry.exit_code = $Entry.process.ExitCode
        if (-not [Threading.Tasks.Task]::WaitAll(
            [Threading.Tasks.Task[]]@($Entry.stdout_task, $Entry.stderr_task), 5000)) {
            throw 'native output did not close within the evidence deadline'
        }
    }
    finally {
        $Entry.watch.Stop()
        $Entry.stdout_stream.Dispose()
        $Entry.stderr_stream.Dispose()
        $Entry.process.Dispose()
        $Entry.closed = $true
    }
}

function Read-LabText([string]$Path) {
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

function Get-LabEvents($Entry, [switch]$Complete) {
    $lines = (Read-LabText $Entry.stdout_path).Split("`n")
    $count = if ($Complete) { $lines.Count } else { [Math]::Max(0, $lines.Count - 1) }
    for ($index = 0; $index -lt $count; $index++) {
        $line = $lines[$index].Trim()
        if ($line) {
            $event = $line | ConvertFrom-Json -ErrorAction Stop
            if (-not ($event.event -is [string])) { throw 'native event has no event name' }
            Write-Output $event
        }
    }
}

function Assert-LabOutputBudget($Entry) {
    $bytes = (Get-Item -LiteralPath $Entry.stdout_path).Length + (Get-Item -LiteralPath $Entry.stderr_path).Length
    if ($bytes -gt 262144) { throw 'native output exceeded the 256-KiB case-process evidence budget' }
}

function Wait-LabEvent($Entry, [string]$EventName) {
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds($CaseTimeoutSeconds)
    while ([DateTimeOffset]::UtcNow -lt $deadline) {
        Assert-LabOutputBudget $Entry
        if ($Entry.process.HasExited) { throw "native process exited before $EventName" }
        $event = @(Get-LabEvents $Entry | Where-Object { $_.event -eq $EventName } | Select-Object -Last 1)
        if ($event.Count -eq 1) { return $event[0] }
        Start-Sleep -Milliseconds 50
    }
    throw "native event timed out: $EventName"
}

function Wait-LabCompletion($Entry) {
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds($CaseTimeoutSeconds)
    while (-not $Entry.process.HasExited) {
        Assert-LabOutputBudget $Entry
        if ([DateTimeOffset]::UtcNow -ge $deadline) { throw 'native client timed out' }
        Start-Sleep -Milliseconds 50
    }
    Stop-LabProcess $Entry
    Assert-LabOutputBudget $Entry
    $result = @(Get-LabEvents $Entry -Complete | Where-Object { $_.event -eq 'result' })
    if ($result.Count -ne 1) { throw 'native client must emit exactly one result event' }
    return $result[0]
}

function Start-LabServer($Executables, [string]$Endpoint, [string]$Pin, [string]$Mode,
                         [string]$Name, [string]$CaseRoot, $Processes, [string]$Upstream = '') {
    $arguments = @('--lab', $Endpoint, $Pin, $Mode)
    if ($Upstream) { $arguments += $Upstream }
    $entry = Start-LabProcess $Executables.server $arguments $Name $CaseRoot $Processes
    $ready = Wait-LabEvent $entry 'ready'
    if ($ready.pid -ne $entry.pid -or $ready.public_key_sha256 -notmatch '^[0-9a-f]{64}$' -or
        $ready.interface_acl_sha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'server ready evidence lacks exact process/public-key/interface-ACL binding'
    }
    $pinEvidence = Get-FileEvidence $Pin ($Name + '-public-pin.bin')
    if ($pinEvidence.bytes -ne 72 -or $pinEvidence.sha256 -ne $ready.public_key_sha256) {
        throw 'server public pin does not match its exact 72-byte public-blob receipt'
    }
    $entry['ready'] = $ready
    $entry['pin_evidence'] = $pinEvidence
    return $entry
}

function Get-CaseExpectation([string]$Name) {
    $reasons = @{
        positive=@('FRESH_NATIVE_PROOF_AND_CANARY_ACK')
        same_user_impostor=@('SIGNATURE_INVALID')
        stale_nonce=@('CHALLENGE_MISMATCH')
        wrong_epoch=@('EPOCH_MISMATCH')
        wrong_installation=@('INSTALLATION_MISMATCH')
        wrong_session=@('SESSION_MISMATCH')
        bad_signature=@('SIGNATURE_INVALID')
        wrong_sid=@('RPC_BINDING_FAILED', 'RPC_CHALLENGE_FAILED')
        ssp_only=@('INDEPENDENT_PROOF_REQUIRED')
        relay=@('CALLER_PID_MISMATCH')
        cross_binding=@('CHALLENGE_MISMATCH')
        reconnect=@('SIGNATURE_INVALID')
        restart_retained_binding=@('RPC_CHALLENGE_FAILED')
    }
    if (-not $reasons.ContainsKey($Name)) { throw 'case has no independently specified expectation' }
    return @{
        reasons=$reasons[$Name]
        challenge_counts=[int[]]$(if ($Name -eq 'wrong_sid') { @(0, 1) }
            elseif ($Name -in @('cross_binding', 'restart_retained_binding')) { @(2) } else { @(1) })
        rpc_success=$Name -notin @('wrong_sid', 'restart_retained_binding')
        # Initial documented status classes, not observations or a fallback.
        # Unexpected statuses remain FAIL until the actual native evidence is reviewed.
        rpc_statuses=[long[]]$(if ($Name -eq 'wrong_sid') { @(5, 1825) }
            elseif ($Name -eq 'restart_retained_binding') { @(1722, 1726, 1727) } else { @(0) })
    }
}

function Assert-ClientResult($Entry, $Result, [string]$CaseName) {
    $Positive = $CaseName -eq 'positive'
    $expectation = Get-CaseExpectation $CaseName
    $expectedCode = if ($Positive) { 0 } else { 10 }
    $expectedVerdict = if ($Positive) { 'LAB_VERIFIED_CANARY_SENT' } else { 'HOLD' }
    $expectedBytes = if ($Positive) { 32 } else { 0 }
    if ($Entry.exit_code -ne $expectedCode -or $Result.verdict -ne $expectedVerdict) {
        throw "client verdict/exit mismatch: expected $expectedVerdict/$expectedCode"
    }
    foreach ($field in @('application_bytes_attempted', 'application_bytes_acknowledged', 'challenge_count', 'rpc_status')) {
        if ($Result.$field -isnot [long] -and $Result.$field -isnot [int]) {
            throw "native numeric evidence has invalid type: $field"
        }
    }
    if ($Result.application_bytes_attempted -ne $expectedBytes -or
        $Result.application_bytes_acknowledged -ne $expectedBytes) {
        throw "client application-byte evidence differs from $expectedBytes"
    }
    if ($Result.proof_verified -isnot [bool] -or $Result.proof_verified -ne $Positive) {
        throw 'native proof/challenge evidence is malformed'
    }
    if ($Result.reason -notin $expectation.reasons -or $Result.challenge_count -notin $expectation.challenge_counts) {
        throw 'native denial/success did not reach the case-specific verification stage'
    }
    if (($Result.rpc_status -eq 0) -ne $expectation.rpc_success) {
        throw 'native RPC status does not support the expected verification stage'
    }
    if ($Result.rpc_status -notin $expectation.rpc_statuses) {
        throw 'unexpected native RPC status; infrastructure failure is not an expected security denial'
    }
    if ($CaseName -eq 'wrong_sid' -and
        (($Result.reason -eq 'RPC_BINDING_FAILED' -and $Result.challenge_count -ne 0) -or
         ($Result.reason -eq 'RPC_CHALLENGE_FAILED' -and $Result.challenge_count -ne 1))) {
        throw 'wrong-SID failure stage and challenge count disagree'
    }
}

function Invoke-LabCase($Executables, [string]$Name, [string]$EvidenceRoot, [string]$BuildRoot) {
    $caseRoot = Join-Path (Join-Path $EvidenceRoot 'cases') $Name
    $fixtureRoot = Join-Path (Join-Path $BuildRoot 'cases') $Name
    New-Item -ItemType Directory -Path $caseRoot, $fixtureRoot -Force | Out-Null
    $processes = [Collections.Generic.List[object]]::new()
    $servers = @{}
    $expectedServerBytes = @{}
    $expectedServerChallenges = @{}
    $positive = $Name -eq 'positive'
    $caseExpectation = Get-CaseExpectation $Name
    $record = [ordered]@{
        name=$Name; status='NOT_RUN'; expected_client_verdict=$(if ($positive) { 'LAB_VERIFIED_CANARY_SENT' } else { 'HOLD' });
        expected_application_bytes=$(if ($positive) { 32 } else { 0 });
        expected_reasons=$caseExpectation.reasons; expected_challenge_counts=$caseExpectation.challenge_counts;
        expected_rpc_success=$caseExpectation.rpc_success;
        expected_rpc_statuses=$caseExpectation.rpc_statuses;
        native_result=$null; server_application_bytes=@{}; cleanup_verified=$false
    }
    try {
        $endpointA = 'cos_h3_lab_' + [Guid]::NewGuid().ToString('N')
        $endpointB = 'cos_h3_lab_' + [Guid]::NewGuid().ToString('N')
        $pinA = Join-Path $fixtureRoot 'public-a.bin'
        $pinB = Join-Path $fixtureRoot 'public-b.bin'
        $modeA = if ($Name -in @('stale_nonce', 'wrong_epoch', 'wrong_installation', 'wrong_session', 'bad_signature')) { $Name } else { 'good' }
        $servers['A'] = Start-LabServer $Executables $endpointA $pinA $modeA 'server-a' $caseRoot $processes
        $expectedServerBytes['A'] = if ($positive) { 32 } else { 0 }
        $expectedServerChallenges['A'] = if ($Name -in @('same_user_impostor', 'wrong_sid')) { 0 }
            elseif ($Name -eq 'cross_binding') { 2 } else { 1 }
        $clientEndpoint = $endpointA
        $clientMode = if ($Name -in @('wrong_sid', 'ssp_only', 'cross_binding')) { $Name } else { 'verify' }

        if ($Name -eq 'same_user_impostor' -or $Name -eq 'relay') {
            $modeB = if ($Name -eq 'relay') { 'relay' } else { 'good' }
            $upstream = if ($Name -eq 'relay') { $endpointA } else { '' }
            $servers['B'] = Start-LabServer $Executables $endpointB $pinB $modeB 'server-b' $caseRoot $processes $upstream
            $expectedServerBytes['B'] = 0
            $expectedServerChallenges['B'] = 1
            $clientEndpoint = $endpointB
        }
        elseif ($Name -eq 'reconnect') {
            $priming = Start-LabProcess $Executables.client @('--lab', $endpointA, $pinA, 'verify') 'priming-client' $caseRoot $processes
            $primingResult = Wait-LabCompletion $priming
            Assert-ClientResult $priming $primingResult 'positive'
            $record['prior_connection_result'] = $primingResult
            $expectedServerBytes['A'] = 32
            Stop-LabProcess $servers['A']
            $servers['B'] = Start-LabServer $Executables $endpointA $pinB 'good' 'server-b' $caseRoot $processes
            $expectedServerBytes['B'] = 0
            $expectedServerChallenges['B'] = 1
        }

        if ($Name -eq 'restart_retained_binding') {
            $pause = Join-Path $fixtureRoot 'restart-pause'
            $client = Start-LabProcess $Executables.client @('--lab', $endpointA, $pinA, 'pause_restart', $pause) 'client' $caseRoot $processes
            $proofReady = Wait-LabEvent $client 'proof_ready'
            if (-not (Test-Path -LiteralPath ($pause + '.ready') -PathType Leaf)) {
                throw 'client proof_ready lacks its bounded restart synchronization file'
            }
            $record['proof_ready'] = $proofReady
            if ($proofReady.application_bytes_attempted -ne 0) { throw 'restart proof_ready already attempted an application frame' }
            Stop-LabProcess $servers['A']
            $servers['B'] = Start-LabServer $Executables $endpointA $pinB 'good' 'server-b' $caseRoot $processes
            $expectedServerBytes['B'] = 0
            $expectedServerChallenges['B'] = 0
            New-Item -ItemType File -Path ($pause + '.continue') | Out-Null
        }
        else {
            $client = Start-LabProcess $Executables.client @('--lab', $clientEndpoint, $pinA, $clientMode) 'client' $caseRoot $processes
        }
        $result = Wait-LabCompletion $client
        $record['native_result'] = $result
        $record['client_exit_code'] = $client.exit_code
        Assert-ClientResult $client $result $Name
        $record['status'] = 'CLIENT_EXPECTATION_MET_SERVER_CHECK_PENDING'
    }
    catch {
        $record['status'] = 'FAIL'
        $record['failure'] = $_.Exception.Message
    }
    finally {
        $cleanupErrors = @()
        for ($index = $processes.Count - 1; $index -ge 0; $index--) {
            try { Stop-LabProcess $processes[$index] }
            catch { $cleanupErrors += $_.Exception.Message }
        }
        $record['cleanup_verified'] = $cleanupErrors.Count -eq 0
        if ($cleanupErrors.Count -gt 0) {
            $record['status'] = 'FAIL'
            $record['cleanup_errors'] = $cleanupErrors
        }
    }
    try {
        $serverEvidence = @{}
        $serverEvents = @{}
        foreach ($serverLabel in $servers.Keys) {
            $server = $servers[$serverLabel]
            Assert-LabOutputBudget $server
            $events = @(Get-LabEvents $server -Complete)
            $serverEvents[$serverLabel] = $events
            $challenges = @($events | Where-Object { $_.event -eq 'challenge' })
            if ($challenges.Count -ne $expectedServerChallenges[$serverLabel]) {
                throw "server $serverLabel did not observe the required native challenge count"
            }
            $expectedCallerPid = if ($Name -eq 'relay' -and $serverLabel -eq 'A') { $servers['B'].pid }
                elseif ($Name -eq 'reconnect' -and $serverLabel -eq 'A') { $priming.pid } else { $client.pid }
            foreach ($challengeEvent in $challenges) {
                if ($challengeEvent.client_pid -ne $expectedCallerPid -or
                    $challengeEvent.nonce_sha256 -notmatch '^[0-9a-f]{64}$' -or
                    $challengeEvent.transcript_sha256 -notmatch '^[0-9a-f]{64}$') {
                    throw 'server challenge lacks the exact caller PID and bounded transcript evidence'
                }
            }
            $acceptedCallbacks = @($events | Where-Object { $_.event -eq 'callback' -and $_.accepted -eq $true })
            foreach ($callback in $acceptedCallbacks) {
                if ($callback.accepted -isnot [bool] -or $callback.impersonation_level -ne 1 -or
                    $callback.revert_status -ne 0 -or $callback.null_session -ne $false -or
                    $callback.token_user_sid_sha256 -notmatch '^[0-9a-f]{64}$' -or
                    $callback.client_pid -ne $expectedCallerPid) {
                    throw 'accepted callback lacks current caller token/Identify/revert evidence'
                }
            }
            if ($challenges.Count -gt 0 -and
                @($acceptedCallbacks | Where-Object { $_.opnum -eq 0 }).Count -lt $challenges.Count) {
                throw 'native Challenge dispatch lacks its accepted operation-0 callback evidence'
            }
            $bytes = 0
            foreach ($application in @($events | Where-Object { $_.event -eq 'application' })) {
                if ($application.bytes -ne 32) { throw 'server observed an unexpected application frame size' }
                $bytes += $application.bytes
                if ($application.cumulative_bytes -ne $bytes) { throw 'server cumulative byte count is inconsistent' }
            }
            $record.server_application_bytes[$serverLabel] = $bytes
            if ($bytes -ne $expectedServerBytes[$serverLabel]) { throw "server $serverLabel application bytes differ from the case expectation" }
            if ($bytes -gt 0 -and @($acceptedCallbacks | Where-Object { $_.opnum -eq 1 }).Count -lt 1) {
                throw 'canary dispatch lacks its accepted operation-1 callback evidence'
            }
            $serverEvidence[$serverLabel] = @{ ready=$server.ready; public_pin=$server.pin_evidence;
                challenge_events=$challenges.Count; accepted_callbacks=$acceptedCallbacks.Count;
                expected_challenge_events=$expectedServerChallenges[$serverLabel] }
        }
        if ($Name -eq 'relay') {
            $upstream = @($serverEvents['A'] | Where-Object { $_.event -eq 'challenge' })[0]
            $front = @($serverEvents['B'] | Where-Object { $_.event -eq 'challenge' })[0]
            if ($upstream.client_pid -ne $servers['B'].pid -or
                $upstream.signed_client_pid -ne $servers['B'].pid -or
                $front.client_pid -ne $client.pid -or $front.signed_client_pid -ne $servers['B'].pid -or
                $front.signed_client_pid -eq $client.pid -or $upstream.relay -ne $false -or $front.relay -ne $true -or
                $upstream.nonce_sha256 -ne $front.nonce_sha256 -or
                $upstream.transcript_sha256 -ne $front.transcript_sha256) {
                throw 'relay did not transfer the genuine upstream proof with the observed PID mismatch'
            }
        }
        if ($Name -eq 'cross_binding') {
            $crossChallenges = @($serverEvents['A'] | Where-Object { $_.event -eq 'challenge' })
            if ($crossChallenges[0].nonce_sha256 -eq $crossChallenges[1].nonce_sha256 -or
                $crossChallenges[0].signed_client_pid -ne $client.pid -or
                $crossChallenges[1].signed_client_pid -ne $client.pid) {
                throw 'cross-binding case lacks distinct native challenges in the same client process'
            }
        }
        $record['servers'] = $serverEvidence
        $record['expected_server_application_bytes'] = $expectedServerBytes
        if ($record.status -eq 'CLIENT_EXPECTATION_MET_SERVER_CHECK_PENDING' -and $record.cleanup_verified) {
            $record['status'] = 'PASS_NATIVE_FEASIBILITY_CASE'
        }
    }
    catch {
        $record['status'] = 'FAIL'
        $record['server_evidence_failure'] = $_.Exception.Message
    }
    Write-Receipt (Join-Path $caseRoot 'result.json') $record
    return $record
}

if (-not $IsWindows) { throw 'This feasibility script requires an isolated Windows runner.' }
if (-not $env:RUNNER_TEMP -or -not [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) {
    throw 'RUNNER_TEMP must identify the disposable runner temporary directory.'
}
$tempRoot = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\', '/')
if (-not $OutputRoot) { $OutputRoot = Join-Path $tempRoot 'h3-native-feasibility' }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
if (-not $OutputRoot.StartsWith($tempRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputRoot must be strictly inside RUNNER_TEMP.'
}
$ancestor = $OutputRoot
while ($ancestor.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
    if ((Test-Path -LiteralPath $ancestor) -and
        ((Get-Item -LiteralPath $ancestor).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Runner output ancestry must not contain a reparse point.'
    }
    if ($ancestor -eq $tempRoot) { break }
    $ancestor = [IO.Path]::GetDirectoryName($ancestor)
}
$buildRoot = Join-Path $OutputRoot 'build'
$evidenceRoot = Join-Path $OutputRoot 'evidence'
if (Test-Path -LiteralPath $buildRoot) { throw 'Build directory already exists; use a fresh disposable run.' }
New-Item -ItemType Directory -Path $buildRoot, $evidenceRoot -Force | Out-Null
$receipt = [ordered]@{
    schema = 'continuityos.h3.native-feasibility/v1'
    stage = 'R7B0_NATIVE_FEASIBILITY'
    started_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    status = 'NOT_RUN'
    production_c0 = 'UNVERIFIED_HOLD'
    production_t11 = 'UNEXECUTED'
    production_t12 = 'UNEXECUTED'
    production_admission = 'NOT_PRODUCTION_ADMITTED'
    lab_scope = 'PUBLIC_CANARY_ONLY_DISPOSABLE_RUNNER'
    owner_pin_provenance = 'EPHEMERAL_LAB_KEY_NOT_OWNER_AUTHENTICATED'
    verifier_pin_os_isolation = 'NOT_QUALIFIED'
    execution_authority = 'NONE'
    can_execute = $false
    host_identity_sha256 = Get-TextSha256 ([Environment]::MachineName)
    architecture = [string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    os_description = [Runtime.InteropServices.RuntimeInformation]::OSDescription
    image_os = $env:ImageOS
    image_version = $env:ImageVersion
    github_run_id = $env:GITHUB_RUN_ID
    github_run_attempt = $env:GITHUB_RUN_ATTEMPT
    github_job = $env:GITHUB_JOB
    run_attempt_url = if ($env:GITHUB_SERVER_URL -and $env:GITHUB_REPOSITORY -and $env:GITHUB_RUN_ID) {
        "$env:GITHUB_SERVER_URL/$env:GITHUB_REPOSITORY/actions/runs/$env:GITHUB_RUN_ID/attempts/$env:GITHUB_RUN_ATTEMPT"
    } else { $null }
    job_url = $null
    job_url_status = 'NUMERIC_JOB_URL_REQUIRES_ACTIONS_READBACK'
    build_timeout_seconds = $BuildTimeoutSeconds
    case_timeout_seconds = $CaseTimeoutSeconds
}
$exitCode = 1
try {
    $receipt['git_head'] = Read-Git @('rev-parse', 'HEAD')
    $receipt['git_tree'] = Read-Git @('rev-parse', 'HEAD^{tree}')
    if ($receipt.git_head -ne $ExpectedSourceSha.ToLowerInvariant()) { throw 'Git HEAD does not match the expected source SHA.' }
    if (Read-Git @('status', '--porcelain', '--untracked-files=all')) { throw 'A clean committed Git baseline is required.' }
    $receipt['git_clean'] = $true
    $inputs = @()
    foreach ($relative in @('native/windows/h3_probe/h3_probe.idl', 'native/windows/h3_probe/h3_probe_server.c',
                            'native/windows/h3_probe/h3_probe_client.c', 'native/windows/h3_probe/h3_probe_common.c',
                            'native/windows/h3_probe/h3_probe_common.h', 'scripts/windows/Run-H3NativeFeasibility.ps1',
                            '.github/workflows/h3-native-feasibility.yml')) {
        $inputs += Get-FileEvidence (Join-Path $repo $relative) $relative
    }
    Write-Receipt (Join-Path $evidenceRoot 'source-files.json') $inputs
    $osBuild = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $receipt['windows_build'] = $osBuild.CurrentBuildNumber
    $receipt['windows_update_build_revision'] = $osBuild.UBR
    $executables = Build-NativeProbe $buildRoot $evidenceRoot
    $receipt['compile_status'] = 'PASS'
    if ($BuildOnly) {
        $receipt['status'] = 'BUILD_PASS_NATIVE_CASES_NOT_RUN'
    }
    else {
        $cases = @()
        foreach ($caseName in @('positive', 'same_user_impostor', 'stale_nonce', 'wrong_epoch',
            'wrong_installation', 'wrong_session', 'bad_signature', 'wrong_sid', 'ssp_only',
            'relay', 'cross_binding', 'reconnect', 'restart_retained_binding')) {
            $cases += Invoke-LabCase $executables $caseName $evidenceRoot $buildRoot
            if (-not $cases[-1].cleanup_verified) {
                Write-Receipt (Join-Path $evidenceRoot 'cases.json') $cases
                throw 'NATIVE_CLEANUP_UNVERIFIED: stopped without starting another case'
            }
        }
        Write-Receipt (Join-Path $evidenceRoot 'cases.json') $cases
        $receipt['cases_executed'] = $cases.Count
        $receipt['cases_passed'] = @($cases | Where-Object { $_.status -eq 'PASS_NATIVE_FEASIBILITY_CASE' }).Count
        if ($receipt.cases_executed -ne 13 -or $receipt.cases_passed -ne 13) {
            throw 'NATIVE_CASE_EXPECTATIONS_FAILED: see cases.json and per-case evidence'
        }
        $receipt['status'] = 'PASS_NATIVE_FEASIBILITY_ONLY'
    }
    if ((Read-Git @('rev-parse', 'HEAD')) -ne $receipt.git_head -or
        (Read-Git @('status', '--porcelain', '--untracked-files=all'))) {
        throw 'Source baseline changed during native feasibility.'
    }
    $exitCode = 0
}
catch {
    $receipt['status'] = 'FAILED_OR_BLOCKED'
    $receipt['failure'] = $_.Exception.Message
}
finally {
    $receipt['finished_at_utc'] = [DateTimeOffset]::UtcNow.ToString('o')
    Write-Receipt (Join-Path $evidenceRoot 'run.json') $receipt
    $receipt | ConvertTo-Json -Depth 20 | Write-Output
}
exit $exitCode
