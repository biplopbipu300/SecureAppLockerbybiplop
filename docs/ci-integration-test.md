# CI pipe integration test

Why: local unlock broke twice while CI stayed green, because CI
only compiled. This test exercises the real unlock path on a
Windows runner: real service registered with SCM (SYSTEM,
Session 0), real config with a known master-password hash, and a
client using the same `PipeServerGuard` + `PipeLineClient` code
as the UI, run under a restricted token (`runas
/trustlevel:0x20000`) to approximate the non-elevated companion.
It asserts `PING -> PONG`, correct `VERIFY_MASTER -> SUCCESS`,
wrong password -> `INVALID`. The v1.2.1 SCM offset bug
(dwProcessId read at offset 32 instead of 28) fails this test at
the guard step.

Reliability limits, honestly: GitHub runners have UAC disabled
and the job user is an administrator, so the restricted token
approximates but does not perfectly reproduce a standard user's
process DACL view. Service registration in CI is generally
reliable (sc.exe create/start as admin). This test catches guard
logic, pipe framing, and reply bugs; it does not replace one
live test on a real standard-user PC.

Run locally (admin PowerShell, Windows):
  powershell -ExecutionPolicy Bypass -File tests\run-pipe-integration.ps1

Workflow step to add to .github/workflows/build.yml after
Setup .NET (workflow files cannot be pushed by the connector;
add via GitHub web UI):

    - name: Pipe integration test
      shell: pwsh
      run: ./tests/run-pipe-integration.ps1

Place it before the publish/zip steps so a broken unlock path
fails the build and no release is produced.
