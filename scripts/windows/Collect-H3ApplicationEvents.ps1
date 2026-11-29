#requires -Version 7.5
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$InputPath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSourceSha,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedImageSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]+$')][string]$ExpectedRunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$limits=[ordered]@{
    max_events=64;max_render_bytes=65536;max_xml_bytes=65536;max_total_xml_bytes=262144
    max_capture_bytes=65536;lag_seconds=10;query_deadline_seconds=10
    collector_deadline_seconds=30;evt_next_timeout_ms=250;max_window_seconds=300
}
function Assert-EventInput([bool]$Condition,[string]$Reason) {
    if(-not $Condition){throw [InvalidOperationException]::new($Reason)}
}
function Assert-EventAncestry([string]$Path) {
    $current=[IO.Path]::GetFullPath($Path)
    while($current){
        if(Test-Path -LiteralPath $current){
            Assert-EventInput (-not ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'REPARSE_ANCESTRY'
        }
        $current=[IO.Path]::GetDirectoryName($current)
    }
}
function Initialize-EventReader {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public sealed class H3ApplicationEventFile {
    public int Ordinal;
    public string File;
    public int Bytes;
    public string Sha256;
}
public sealed class H3ApplicationEventRead {
    public string Status;
    public string ErrorStage;
    public string Reason;
    public uint? Win32Error;
    public bool NoMoreItems;
    public bool QueryComplete;
    public string QueryStartedAtUtc;
    public int TotalXmlBytes;
    public readonly List<uint> CloseErrors=new List<uint>();
    public readonly List<H3ApplicationEventFile> Records=new List<H3ApplicationEventFile>();
    public void Fail(string status,string stage,string reason,uint? code) {
        QueryComplete=false;
        if(Status==null) { Status=status; ErrorStage=stage; Reason=reason; Win32Error=code; }
    }
}
public static class H3ApplicationEventReader {
    private const uint NoMoreItems=259, InsufficientBuffer=122, Timeout=1460;
    private const int MaxEvents=64, MaxRenderBytes=65536, MaxXmlBytes=65536, MaxTotalXmlBytes=262144;
    private const int QueryMilliseconds=10000;
    private const uint NextTimeoutMilliseconds=250;
    [DllImport("wevtapi.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr EvtQuery(IntPtr session,string path,string query,uint flags);
    [DllImport("wevtapi.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(IntPtr resultSet,uint eventsSize,
        [Out,MarshalAs(UnmanagedType.LPArray,SizeParamIndex=1)] IntPtr[] events,
        uint timeout,uint flags,out uint returned);
    [DllImport("wevtapi.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(IntPtr context,IntPtr fragment,uint flags,
        uint bufferSize,IntPtr buffer,out uint bufferUsed,out uint propertyCount);
    [DllImport("wevtapi.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtClose(IntPtr handle);
    private static uint LastError() { return unchecked((uint)Marshal.GetLastWin32Error()); }
    private static bool WithinDeadline(Stopwatch clock,H3ApplicationEventRead result) {
        if(clock.ElapsedMilliseconds<QueryMilliseconds) return true;
        result.Fail("TIMEOUT","deadline","QUERY_DEADLINE_EXCEEDED",null);
        return false;
    }
    private static void Close(IntPtr handle,H3ApplicationEventRead result,string stage) {
        if(handle==IntPtr.Zero) return;
        try {
            if(!EvtClose(handle)) {
                uint code=LastError();
                result.CloseErrors.Add(code);
                result.Fail("CLOSE_ERROR",stage,"EVT_CLOSE_FAILED",code);
            }
        } catch(Exception) {
            result.Fail("CLOSE_ERROR",stage,"MANAGED_CLOSE_EXCEPTION",null);
        }
    }
    private static byte[] Render(IntPtr handle,H3ApplicationEventRead result) {
        uint required=0,properties=0;
        bool first=EvtRender(IntPtr.Zero,handle,1,0,IntPtr.Zero,out required,out properties);
        uint firstError=first?0:LastError();
        if(first || firstError!=InsufficientBuffer) {
            result.Fail("RENDER_ERROR","EvtRender.size","INVALID_RENDER_SIZE_RESPONSE",first?(uint?)null:firstError);
            return null;
        }
        if(required<2 || (required&1)!=0) {
            result.Fail("RENDER_ERROR","EvtRender.size","INVALID_UTF16_RENDER_SIZE",null);
            return null;
        }
        if(required>MaxRenderBytes) {
            result.Fail("LIMIT_REACHED","EvtRender.size","RENDER_BYTE_LIMIT",null);
            return null;
        }
        IntPtr buffer=Marshal.AllocHGlobal(checked((int)required));
        try {
            uint used=0;
            if(!EvtRender(IntPtr.Zero,handle,1,required,buffer,out used,out properties)) {
                uint code=LastError();
                result.Fail("RENDER_ERROR","EvtRender.xml","EVT_RENDER_FAILED",code);
                return null;
            }
            if(used<2 || used>required || (used&1)!=0) {
                result.Fail("RENDER_ERROR","EvtRender.xml","INVALID_RENDERED_LENGTH",null);
                return null;
            }
            byte[] utf16=new byte[checked((int)used)];
            Marshal.Copy(buffer,utf16,0,utf16.Length);
            if(utf16[utf16.Length-1]!=0 || utf16[utf16.Length-2]!=0) {
                result.Fail("RENDER_ERROR","EvtRender.xml","MISSING_UTF16_TERMINATOR",null);
                return null;
            }
            // Decode only the checked buffer length; never scan beyond it for a NUL.
            string xml=new UnicodeEncoding(false,false,true).GetString(utf16,0,utf16.Length-2);
            if(xml.IndexOf('\0')>=0) {
                result.Fail("RENDER_ERROR","EvtRender.xml","EMBEDDED_NUL",null);
                return null;
            }
            byte[] bytes=new UTF8Encoding(false,true).GetBytes(xml);
            if(bytes.Length==0) {
                result.Fail("RENDER_ERROR","EvtRender.utf8","EMPTY_XML",null);
                return null;
            }
            if(bytes.Length>MaxXmlBytes) {
                result.Fail("LIMIT_REACHED","EvtRender.utf8","XML_BYTE_LIMIT",null);
                return null;
            }
            return bytes;
        } catch(DecoderFallbackException) {
            result.Fail("RENDER_ERROR","EvtRender.utf16","INVALID_UTF16",null);
            return null;
        } catch(EncoderFallbackException) {
            result.Fail("RENDER_ERROR","EvtRender.utf8","INVALID_UTF8_CONVERSION",null);
            return null;
        } finally { Marshal.FreeHGlobal(buffer); }
    }
    public static H3ApplicationEventRead Read(string outputDirectory,DateTimeOffset start,DateTimeOffset end) {
        var result=new H3ApplicationEventRead();
        var clock=Stopwatch.StartNew();
        IntPtr query=IntPtr.Zero;
        string stage="EvtQuery";
        try {
            string from=start.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ",CultureInfo.InvariantCulture);
            string until=end.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ",CultureInfo.InvariantCulture);
            string expression="*[System[((Provider[@Name='Application Error'] and EventID=1000) or "+
                "(Provider[@Name='Windows Error Reporting'] and EventID=1001)) and "+
                "TimeCreated[@SystemTime >= '"+from+"' and @SystemTime <= '"+until+"']]]";
            result.QueryStartedAtUtc=DateTimeOffset.UtcNow.ToString("o",CultureInfo.InvariantCulture);
            // Local Application channel, forward direction; never tolerate malformed queries.
            query=EvtQuery(IntPtr.Zero,"Application",expression,0x1|0x100);
            if(query==IntPtr.Zero) {
                uint code=LastError();
                result.Fail(code==5?"ACCESS_DENIED":code==15007?"CHANNEL_UNAVAILABLE":"QUERY_ERROR",
                    stage,"EVT_QUERY_FAILED",code);
            }
            while(query!=IntPtr.Zero && result.Status==null && WithinDeadline(clock,result)) {
                IntPtr eventHandle=IntPtr.Zero;
                try {
                    stage="EvtNext";
                    var handles=new IntPtr[1];
                    uint returned=0;
                    uint wait=(uint)Math.Min(NextTimeoutMilliseconds,Math.Max(1,QueryMilliseconds-clock.ElapsedMilliseconds));
                    bool got=EvtNext(query,1,handles,wait,0,out returned);
                    uint code=got?0:LastError();
                    eventHandle=handles[0];
                    if(!got) {
                        if(code==NoMoreItems && returned==0 && eventHandle==IntPtr.Zero) result.NoMoreItems=true;
                        else result.Fail(code==Timeout?"TIMEOUT":code==5?"ACCESS_DENIED":"QUERY_ERROR",
                            stage,"EVT_NEXT_FAILED",code);
                        break;
                    }
                    if(returned!=1 || eventHandle==IntPtr.Zero) {
                        result.Fail("QUERY_ERROR",stage,"INVALID_EVENT_HANDLE_COUNT",null);
                        break;
                    }
                    // One shared cap for both providers. Close the 65th handle without rendering it.
                    if(result.Records.Count==MaxEvents) {
                        result.Fail("LIMIT_REACHED",stage,"EVENT_LIMIT_SENTINEL_OBSERVED",null);
                        break;
                    }
                    if(!WithinDeadline(clock,result)) break;
                    stage="EvtRender";
                    byte[] xml=Render(eventHandle,result);
                    if(xml==null || !WithinDeadline(clock,result)) break;
                    if(xml.Length>MaxTotalXmlBytes-result.TotalXmlBytes) {
                        result.Fail("LIMIT_REACHED","xml.write","TOTAL_XML_BYTE_LIMIT",null);
                        break;
                    }
                    stage="xml.write";
                    int ordinal=result.Records.Count+1;
                    string name=ordinal.ToString("D3",CultureInfo.InvariantCulture)+".xml";
                    string path=Path.Combine(outputDirectory,name);
                    try {
                        using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)) {
                            file.Write(xml,0,xml.Length);
                            file.Flush();
                        }
                    } catch(Exception) {
                        result.Fail("WRITE_ERROR",stage,"XML_WRITE_FAILED",null);
                        break;
                    }
                    string hash;
                    using(var sha=SHA256.Create()) hash=BitConverter.ToString(sha.ComputeHash(xml)).Replace("-","").ToLowerInvariant();
                    result.Records.Add(new H3ApplicationEventFile { Ordinal=ordinal, File=name, Bytes=xml.Length, Sha256=hash });
                    result.TotalXmlBytes+=xml.Length;
                    if(!WithinDeadline(clock,result)) break;
                } finally { Close(eventHandle,result,"EvtClose.event"); }
            }
        } catch(Exception) {
            result.Fail(stage=="EvtRender"?"RENDER_ERROR":stage=="xml.write"?"WRITE_ERROR":"QUERY_ERROR",
                stage,"MANAGED_COLLECTOR_EXCEPTION",null);
        } finally {
            Close(query,result,"EvtClose.query");
            WithinDeadline(clock,result);
            if(result.Status==null && result.NoMoreItems && result.CloseErrors.Count==0) {
                result.Status="COMPLETE";
                result.QueryComplete=true;
            } else if(result.Status==null) result.Fail("QUERY_ERROR","completion","NO_EXHAUSTION_OBSERVED",null);
            clock.Stop();
        }
        return result;
    }
}
'@
}

# Standalone entry must retain the same disposable-host boundary as its caller.
Assert-EventInput ($IsWindows -and [IntPtr]::Size -eq 8 -and $env:RUNNER_OS -ceq 'Windows' -and $env:RUNNER_ARCH -ceq 'X64') 'WINDOWS_X64_REQUIRED'
Assert-EventInput ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and $env:ImageOS -ceq 'win22') 'HOSTED_WIN22_REQUIRED'
Assert-EventInput ($env:GITHUB_RUN_ID -ceq $ExpectedRunId -and $env:GITHUB_RUN_ATTEMPT -ceq '1') 'RUN_BINDING_REQUIRED'
Assert-EventInput ([bool]$env:RUNNER_TEMP -and [IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) 'RUNNER_TEMP_REQUIRED'
$temporary=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
Assert-EventInput ([IO.Path]::IsPathFullyQualified($InputPath) -and [IO.Path]::IsPathFullyQualified($OutputDirectory)) 'ABSOLUTE_PATHS_REQUIRED'
$InputPath=[IO.Path]::GetFullPath($InputPath)
$OutputDirectory=[IO.Path]::GetFullPath($OutputDirectory).TrimEnd([IO.Path]::DirectorySeparatorChar)
Assert-EventInput ($InputPath.StartsWith($temporary+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'INPUT_OUTSIDE_RUNNER_TEMP'
Assert-EventInput ($OutputDirectory.StartsWith($temporary+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'OUTPUT_OUTSIDE_RUNNER_TEMP'
Assert-EventInput ([IO.Path]::GetFileName($InputPath) -ceq 'actors.json') 'INPUT_NAME_DIFFERS'
Assert-EventInput ([string]::Equals($OutputDirectory,(Join-Path ([IO.Path]::GetDirectoryName($InputPath)) 'application-events'),[StringComparison]::OrdinalIgnoreCase)) 'OUTPUT_BINDING_DIFFERS'
Assert-EventAncestry $InputPath
Assert-EventAncestry $OutputDirectory
Assert-EventInput (Test-Path -LiteralPath $InputPath -PathType Leaf) 'INPUT_MISSING'
Assert-EventInput (Test-Path -LiteralPath $OutputDirectory -PathType Container) 'OUTPUT_MISSING'
$entries=[IO.Directory]::EnumerateFileSystemEntries($OutputDirectory).GetEnumerator()
try {Assert-EventInput (-not $entries.MoveNext()) 'OUTPUT_NOT_EMPTY'} finally {$entries.Dispose()}
$wall=[Diagnostics.Stopwatch]::StartNew()
$index=[ordered]@{
    schema='continuityos.h3.application-event-collection/v1';actors_sha256=$null
    source_sha=$ExpectedSourceSha;image_sha256=$ExpectedImageSha256;run_id=$ExpectedRunId;query=$null
    status='QUERY_ERROR';query_complete=$false;no_more_items=$false
    started_at_utc=[DateTimeOffset]::UtcNow.ToString('o');query_started_at_utc=$null;finished_at_utc=$null
    win32_error=$null;error_stage=$null;reason=$null;close_errors=@();elapsed_milliseconds=0
    records=@();total_xml_bytes=0;limits=$limits
}
$stage='input'
try {
    $stream=[IO.File]::Open($InputPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $bounded=[byte[]]::new(65537);$length=0
        while($length -lt $bounded.Length){
            $got=$stream.Read($bounded,$length,$bounded.Length-$length)
            if($got -eq 0){break}
            $length+=$got
        }
    } finally {$stream.Dispose()}
    Assert-EventInput ($length -gt 0 -and $length -le 65536) 'ACTORS_BYTE_LIMIT'
    $actorBytes=[byte[]]::new($length);[Array]::Copy($bounded,$actorBytes,$length)
    $index.actors_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($actorBytes)).ToLowerInvariant()
    $plan=ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($actorBytes)) -AsHashtable -DateKind String -Depth 32
    Assert-EventInput ($plan.schema -ceq 'continuityos.h3.application-event-actors/v1' -and $plan.status -cin @('READY','PARTIAL') -and $plan.may_collect -is [bool] -and $plan.may_collect) 'ACTORS_INELIGIBLE'
    Assert-EventInput ($plan.source_sha -ceq $ExpectedSourceSha -and $plan.image_sha256 -ceq $ExpectedImageSha256 -and $plan.run_id -ceq $ExpectedRunId) 'ACTORS_BINDING_DIFFERS'
    Assert-EventInput ($plan.limits.Count -eq $limits.Count) 'LIMITS_DIFFER'
    foreach($key in $limits.Keys){
        Assert-EventInput ($plan.limits.Contains($key) -and ($plan.limits[$key] -is [long] -or $plan.limits[$key] -is [int]) -and $plan.limits[$key] -eq $limits[$key]) 'LIMITS_DIFFER'
    }
    $query=$plan.query
    Assert-EventInput ((($query.Keys | Sort-Object) -join ',') -ceq 'channel,providers,window_end_utc,window_start_utc') 'QUERY_FIELDS_DIFFER'
    Assert-EventInput ($query.channel -ceq 'Application' -and @($query.providers).Count -eq 2) 'QUERY_SCOPE_DIFFERS'
    $names=@('Application Error','Windows Error Reporting');$ids=@(1000,1001)
    for($i=0;$i -lt 2;$i++){
        $provider=$query.providers[$i]
        Assert-EventInput ((($provider.Keys | Sort-Object) -join ',') -ceq 'event_id,name') 'PROVIDER_FIELDS_DIFFER'
        Assert-EventInput ($provider.name -ceq $names[$i] -and ($provider.event_id -is [long] -or $provider.event_id -is [int]) -and $provider.event_id -eq $ids[$i]) 'PROVIDER_DIFFERS'
    }
    Assert-EventInput ($query.window_start_utc -is [string] -and $query.window_end_utc -is [string]) 'QUERY_WINDOW_STRINGS_REQUIRED'
    $style=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $from=[DateTimeOffset]::ParseExact($query.window_start_utc,'yyyy-MM-ddTHH:mm:ss.fffffffZ',[Globalization.CultureInfo]::InvariantCulture,$style)
    $until=[DateTimeOffset]::ParseExact($query.window_end_utc,'yyyy-MM-ddTHH:mm:ss.fffffffZ',[Globalization.CultureInfo]::InvariantCulture,$style)
    Assert-EventInput ($from -le $until -and ($until-$from).TotalSeconds -le $limits.max_window_seconds) 'QUERY_WINDOW_DIFFERS'
    $index.query=$query
    $stage='compile'
    Initialize-EventReader
    $stage='lag'
    $remaining=($until-[DateTimeOffset]::UtcNow).TotalMilliseconds
    Assert-EventInput ($remaining -le $limits.lag_seconds*1000) 'QUERY_END_TOO_FAR_IN_FUTURE'
    if($remaining -gt 0){Start-Sleep -Milliseconds ([int][Math]::Ceiling($remaining))}
    Assert-EventInput ([DateTimeOffset]::UtcNow -ge $until) 'DECLARED_WINDOW_NOT_CLOSED'
    $stage='query'
    $observed=[H3ApplicationEventReader]::Read($OutputDirectory,$from,$until)
    $index.status=$observed.Status;$index.query_complete=$observed.QueryComplete;$index.no_more_items=$observed.NoMoreItems
    $index.query_started_at_utc=$observed.QueryStartedAtUtc
    $index.win32_error=$observed.Win32Error;$index.error_stage=$observed.ErrorStage;$index.reason=$observed.Reason
    $index.close_errors=@($observed.CloseErrors.ToArray());$index.total_xml_bytes=$observed.TotalXmlBytes
    $index.records=@($observed.Records | ForEach-Object {[ordered]@{ordinal=$_.Ordinal;file=$_.File;bytes=$_.Bytes;sha256=$_.Sha256}})
    Assert-EventAncestry $InputPath
    Assert-EventInput ((Get-FileHash -LiteralPath $InputPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $index.actors_sha256) 'ACTORS_CHANGED'
} catch {
    if($index.status -ceq 'COMPLETE' -or $null -eq $index.reason){
        $index.status='QUERY_ERROR';$index.error_stage=$stage
        $index.reason=if($_.Exception.Message -cmatch '^[A-Z_]{1,64}$'){$_.Exception.Message}else{$_.Exception.GetType().FullName}
    }
    $index.query_complete=$false
} finally {
    $wall.Stop()
    $index.elapsed_milliseconds=$wall.ElapsedMilliseconds
    if($wall.ElapsedMilliseconds -ge $limits.collector_deadline_seconds*1000){
        if($index.status -ceq 'COMPLETE'){
            $index.status='TIMEOUT';$index.error_stage='deadline';$index.reason='COLLECTOR_DEADLINE_EXCEEDED'
        }
        $index.query_complete=$false
    }
    $index.finished_at_utc=[DateTimeOffset]::UtcNow.ToString('o')
    $index | ConvertTo-Json -Depth 24 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'index.json') -Encoding utf8NoBOM
}
[ordered]@{status=$index.status;query_complete=$index.query_complete;records=$index.records.Count;total_xml_bytes=$index.total_xml_bytes} | ConvertTo-Json -Compress
if($index.status -cne 'COMPLETE' -or -not $index.query_complete){exit 1}
exit 0
