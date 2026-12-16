using System.IO.Pipes;
using SecureAppLocker.Core;

// CI pipe integration client. Modes:
//   write-config <password>            create ProgramData config with test hash
//   send <request> <expectedPrefix>    guard + PipeLineClient, assert reply
//   run-cases <casesFile> <resultFile> run every case in the file, write verdict
//
// run-cases exists so the CI script never passes a request through a
// shell command line: requests contain '|' (VERIFY_MASTER|<pw>), which
// cmd.exe treats as a pipe operator, and nested quoting through
// runas /trustlevel mangled the arguments (CI run #38). The cases
// file has one case per line: <request><TAB><expectedPrefix>.
// The verdict file gets one PASS/FAIL line per case plus a final
// "ALL PASS" or "FAIL" line, because runas does not reliably wait
// for the child or propagate its exit code; the script polls it.
if (args.Length >= 2 && args[0] == "write-config")
{
    var config = new LockerConfig
    {
        MasterPasswordHash = PasswordHasher.Hash(args[1]),
        IsActive = false,
    };
    string path = ConfigManager.GetConfigFilePath();
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllText(path,
        System.Text.Json.JsonSerializer.Serialize(config, ConfigManager.JsonOptions));
    Console.WriteLine($"config written: {path}");
    return 0;
}

if (args.Length >= 3 && args[0] == "send")
{
    var (ok, detail) = await RunCaseAsync(args[1], args[2]);
    Console.WriteLine(detail);
    return ok ? 0 : 1;
}

if (args.Length >= 3 && args[0] == "run-cases")
{
    var lines = new List<string>();
    bool allOk = true;
    try
    {
        foreach (string raw in File.ReadAllLines(args[1]))
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string[] parts = raw.Split('\t', 2);
            if (parts.Length != 2)
            {
                allOk = false;
                lines.Add($"FAIL malformed case line: {raw}");
                continue;
            }
            var (ok, detail) = await RunCaseAsync(parts[0], parts[1]);
            allOk &= ok;
            lines.Add(detail);
            Console.WriteLine(detail);
        }
    }
    catch (Exception ex)
    {
        allOk = false;
        lines.Add($"FAIL exception: {ex.GetType().Name}: {ex.Message}");
    }
    lines.Add(allOk ? "ALL PASS" : "FAIL");
    File.WriteAllLines(args[2], lines);
    return allOk ? 0 : 1;
}

Console.Error.WriteLine("usage: write-config <pw> | send <request> <expectedPrefix> | run-cases <casesFile> <resultFile>");
return 2;

static async Task<(bool Ok, string Detail)> RunCaseAsync(string request, string expectedPrefix)
{
    // The service may report RUNNING before its pipe server accepts;
    // retry the connect for up to ~10s instead of failing the case.
    NamedPipeClientStream? client = null;
    var deadline = DateTime.UtcNow.AddSeconds(10);
    while (true)
    {
        client = new NamedPipeClientStream(
            ".", "SecureAppLocker_CommandPipe",
            PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await client.ConnectAsync(2000);
            break;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException)
        {
            client.Dispose();
            client = null;
            if (DateTime.UtcNow >= deadline)
                return (false, $"FAIL {request}: connect failed: {ex.Message}");
            await Task.Delay(500);
        }
    }

    using (client)
    {
        if (!PipeServerGuard.IsExpectedService(client, out string reason,
                "SecureAppLockerService", "SecureAppLocker.Service.exe"))
        {
            return (false, $"FAIL {request}: guard rejected: {reason}");
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        string? reply = await PipeLineClient.SendAsync(client, request, timeout.Token);
        bool ok = reply != null && reply.StartsWith(expectedPrefix, StringComparison.Ordinal);
        return (ok, $"{(ok ? "PASS" : "FAIL")} {request} -> {reply ?? "<none>"} (expected {expectedPrefix})");
    }
}
