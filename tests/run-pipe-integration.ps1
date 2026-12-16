# Windows CI pipe integration test (see docs/ci-integration-test.md).
# Registers the real service (SYSTEM, Session 0), then connects
# through the same PipeServerGuard + PipeLineClient code the UI
# uses, from a restricted (non-elevated) token via runas
# /trustlevel, and asserts PING / VERIFY_MASTER replies.
#
# Quoting rules learned from CI run #38: never pass a pipe request
# through a shell command line. Requests contain '|' which cmd.exe
# treats as a pipe operator, and nested quotes through runas get
# mangled. Instead the cases live in a tab-separated file the
# client reads itself, the client is staged under a space-free
# path, and the verdict comes back through a result file (runas
# does not reliably wait for or report the child's exit code).
$ErrorActionPreference = 'Stop'

# Semantic hardened-DACL check. Never compare sdshow output to
# the SDDL we set: Windows normalizes it on readback (CI run
# #43: GA expanded to explicit rights, O:SYG:SY omitted, audit
# SACL appended), so exact-string matching false-fails a DACL
# that is actually applied. Parse the DACL ACEs instead:
# Allow-only hardened DACL (deny ACEs match group SIDs in the
# LocalSystem token and block the service's own TAMPER_RELAX --
# CI run #47, error 5):
#   allow SY: present
#   allow BA: present, but none of WP SD DC WD WO (nor GA)
#   no other allow ACE grants WP/SD/DC/WD/WO/GA
#   no deny ACE carries WP/SD/WD/WO
function Test-HardenedDacl([string]$SdShow) {
    $daclStart = $SdShow.IndexOf('D:')
    if ($daclStart -lt 0) { return $false }
    $dacl = $SdShow.Substring($daclStart + 2)
    $saclStart = $dacl.IndexOf('S:(')
    if ($saclStart -ge 0) { $dacl = $dacl.Substring(0, $saclStart) }

    # Aggregate rights per "<type>:<account>"; an account may
    # legitimately appear in more than one ACE after Windows
    # normalization.
    $rightsByAce = @{}
    foreach ($match in [regex]::Matches($dacl, '\(([^)]*)\)')) {
        $fields = $match.Groups[1].Value -split ';'
        if ($fields.Count -lt 6) { continue }
        $key = "$($fields[0]):$($fields[5])"
        if (-not $rightsByAce.ContainsKey($key)) { $rightsByAce[$key] = @() }
        $rights = $fields[2]
        for ($i = 0; $i + 1 -lt $rights.Length; $i += 2) {
            $rightsByAce[$key] += $rights.Substring($i, 2)
        }
    }

    function Has-None([string]$Key, [string[]]$Codes) {
        if (-not $rightsByAce.ContainsKey($Key)) { return $false }
        foreach ($code in $Codes) {
            if ($rightsByAce[$Key] -contains $code) { return $false }
        }
        return $true
    }

    if (-not $rightsByAce.ContainsKey('A:SY')) { return $false }
    if (-not (Has-None 'A:BA' @('WP', 'SD', 'DC', 'WD', 'WO', 'GA'))) {
        return $false
    }
    foreach ($key in $rightsByAce.Keys) {
        $codes = $rightsByAce[$key]
        $dangerous = @('WP', 'SD', 'WD', 'WO') |
            Where-Object { $codes -contains $_ }
        if ($key.StartsWith('D:')) {
            if ($dangerous) { return $false }
        } elseif ($key -ne 'A:SY') {
            if ($dangerous -or $codes -contains 'DC' -or
                $codes -contains 'GA') { return $false }
        }
    }
    return $true
}

$root = Split-Path -Parent $PSScriptRoot
$pw = 'CiTest-Password-123'
$stage = Join-Path $env:SystemDrive 'sal-pipe-test'

dotnet publish "$root\SecureAppLocker.Service\SecureAppLocker.Service.csproj" -c Release -r win-x64 --self-contained true -o "$root\publish-test\Service"
if ($LASTEXITCODE -ne 0) { throw 'service publish failed' }
dotnet publish "$root\tests\PipeIntegrationClient\PipeIntegrationClient.csproj" -c Release -r win-x64 --self-contained true -o "$stage\Client"
if ($LASTEXITCODE -ne 0) { throw 'client publish failed' }

& "$stage\Client\PipeIntegrationClient.exe" write-config $pw
if ($LASTEXITCODE -ne 0) { throw 'write-config failed' }

# One case per line: <request><TAB><expected reply prefix>
$casesFile = Join-Path $stage 'cases.txt'
$resultFile = Join-Path $stage 'result.txt'
$logFile = Join-Path $stage 'client.log'
@(
    "PING`tPONG"
    "VERIFY_MASTER|$pw`tSUCCESS"
    "VERIFY_MASTER|wrong-password`tINVALID"
    # Authenticated tamper-relax: wrong password must not relax,
    # correct password must (this is the only way the hardened
    # service DACL comes off for upgrade/uninstall).
    "TAMPER_RELAX|wrong-password`tINVALID"
    "TAMPER_RELAX|$pw`tSUCCESS"
) | Set-Content -Path $casesFile -Encoding ascii
Remove-Item $resultFile, $logFile -ErrorAction SilentlyContinue

# Wrapper batch file: the only command line runas ever sees is
# "cmd.exe /c <space-free path>", so no quoting can go wrong.
$wrapper = Join-Path $stage 'run-cases.cmd'
@(
    '@echo off'
    "`"$stage\Client\PipeIntegrationClient.exe`" run-cases `"$casesFile`" `"$resultFile`" > `"$logFile`" 2>&1"
    'exit /b %ERRORLEVEL%'
) | Set-Content -Path $wrapper -Encoding ascii

sc.exe stop SecureAppLockerService 2>$null | Out-Null
sc.exe delete SecureAppLockerService 2>$null | Out-Null
Start-Sleep -Seconds 2
sc.exe create SecureAppLockerService binPath= "`"$root\publish-test\Service\SecureAppLocker.Service.exe`"" start= demand
if ($LASTEXITCODE -ne 0) { throw 'sc create failed' }
try {
    sc.exe start SecureAppLockerService
    if ($LASTEXITCODE -ne 0) { throw 'sc start failed' }

    # Wait until the service actually reports RUNNING (state 4);
    # START_PENDING is not ready to accept pipe connections.
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        $state = (sc.exe query SecureAppLockerService | Select-String 'STATE').ToString()
        if ($state -match ':\s+4\s+RUNNING') { break }
        if ((Get-Date) -gt $deadline) { throw "service did not reach RUNNING: $state" }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "service RUNNING: $state"

    # Hardened service DACL (keep SDDL in sync with
    # ServiceTamperGuard.HardenedSddl / installer): owner SYSTEM,
    # allow-only -- STOP/DELETE/WRITE_DAC/WRITE_OWNER/
    # CHANGE_CONFIG granted to SYSTEM only. v1.2.3 left
    # WRITE_DAC/WRITE_OWNER/CHANGE_CONFIG with admins and the
    # creating admin as owner, so IObit simply rewrote the DACL
    # and removed everything; deny ACEs (first v1.2.4 attempt)
    # matched group SIDs in the LocalSystem token and blocked
    # TAMPER_RELAX itself (run #47).
    $hardened = 'O:SYG:SYD:(A;;GA;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)'
    sc.exe sdset SecureAppLockerService $hardened
    if ($LASTEXITCODE -ne 0) { throw "sc sdset hardened failed ($LASTEXITCODE)" }
    $sdshow = (sc.exe sdshow SecureAppLockerService) -join ''
    Write-Host "sdshow: $sdshow"
    if (-not (Test-HardenedDacl $sdshow)) {
        throw "hardened DACL readback mismatch: $sdshow"
    }
    # Even this admin runner must now be denied stop (no STOP
    # grant + no WRITE_DAC to rewrite it). TAMPER_RELAX below
    # below is the only way back.
    sc.exe stop SecureAppLockerService 2>$null | Out-Null
    Start-Sleep -Seconds 2
    $state = (sc.exe query SecureAppLockerService | Select-String 'STATE').ToString()
    if ($state -notmatch ':\s+4\s+RUNNING') {
        throw "hardened service was stopped by admin sc stop: $state"
    }
    Write-Host 'hardened DACL denied admin stop as expected'

    # Restricted token approximates the non-elevated UI companion.
    # $wrapper is space-free by construction (staged under SystemDrive).
    & runas.exe /trustlevel:0x20000 "cmd.exe /c $wrapper"
    if ($LASTEXITCODE -ne 0) { throw "runas failed to launch restricted client (exit $LASTEXITCODE)" }

    # runas may return before the child finishes; poll the verdict file.
    $deadline = (Get-Date).AddSeconds(120)
    while (-not (Test-Path $resultFile)) {
        if ((Get-Date) -gt $deadline) {
            if (Test-Path $logFile) { Get-Content $logFile | Write-Host }
            throw 'pipe integration client produced no result within 120s'
        }
        Start-Sleep -Milliseconds 500
    }
    # Give the writer a moment to finish flushing all lines.
    Start-Sleep -Milliseconds 500
    if (Test-Path $logFile) { Get-Content $logFile | Write-Host }
    $result = Get-Content $resultFile
    $result | Write-Host
    if ($result -notcontains 'ALL PASS') { throw 'pipe integration cases failed (see result above)' }
    # After TAMPER_RELAX with the correct password the DACL is
    # relaxed, so the finally-block stop/delete can proceed --
    # proving legit upgrade/uninstall is not bricked.
    $sdshow = (sc.exe sdshow SecureAppLockerService) -join ''
    Write-Host "sdshow after TAMPER_RELAX: $sdshow"
    if (Test-HardenedDacl $sdshow) {
        throw "DACL still hardened after TAMPER_RELAX: $sdshow"
    }
    Write-Host 'ALL PIPE INTEGRATION TESTS PASSED'
}
finally {
    sc.exe stop SecureAppLockerService 2>$null | Out-Null
    sc.exe delete SecureAppLockerService 2>$null | Out-Null
}
