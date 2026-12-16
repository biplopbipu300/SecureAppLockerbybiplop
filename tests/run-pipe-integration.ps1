# Windows CI pipe integration test (see docs/ci-integration-test.md).
# Registers the real service (SYSTEM, Session 0), then connects
# through the same PipeServerGuard + PipeLineClient code the UI
# uses, from a restricted (non-elevated) token via runas
# /trustlevel, and asserts PING / VERIFY_MASTER replies.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$pw = 'CiTest-Password-123'

dotnet publish "$root\SecureAppLocker.Service\SecureAppLocker.Service.csproj" -c Release -r win-x64 --self-contained true -o "$root\publish-test\Service"
if ($LASTEXITCODE -ne 0) { throw 'service publish failed' }
dotnet publish "$root\tests\PipeIntegrationClient\PipeIntegrationClient.csproj" -c Release -r win-x64 --self-contained true -o "$root\publish-test\Client"
if ($LASTEXITCODE -ne 0) { throw 'client publish failed' }

& "$root\publish-test\Client\PipeIntegrationClient.exe" write-config $pw
if ($LASTEXITCODE -ne 0) { throw 'write-config failed' }

sc.exe stop SecureAppLockerService 2>$null | Out-Null
sc.exe delete SecureAppLockerService 2>$null | Out-Null
Start-Sleep -Seconds 2
sc.exe create SecureAppLockerService binPath= "`"$root\publish-test\Service\SecureAppLocker.Service.exe`"" start= demand
if ($LASTEXITCODE -ne 0) { throw 'sc create failed' }
try {
    sc.exe start SecureAppLockerService
    if ($LASTEXITCODE -ne 0) { throw 'sc start failed' }
    Start-Sleep -Seconds 3

    # Restricted token approximates the non-elevated UI companion.
    foreach ($case in @(
        @('PING', 'PONG'),
        @("VERIFY_MASTER|$pw", 'SUCCESS'),
        @('VERIFY_MASTER|wrong-password', 'INVALID')
    )) {
        $cmd = "`"$root\publish-test\Client\PipeIntegrationClient.exe`" send `"$($case[0])`" `"$($case[1])`""
        cmd /c "runas /trustlevel:0x20000 `"$cmd`""
        if ($LASTEXITCODE -ne 0) { throw "case failed: $($case[0])" }
    }
    Write-Host 'ALL PIPE INTEGRATION TESTS PASSED'
}
finally {
    sc.exe stop SecureAppLockerService 2>$null | Out-Null
    sc.exe delete SecureAppLockerService 2>$null | Out-Null
}
