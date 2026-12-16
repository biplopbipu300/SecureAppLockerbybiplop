using System.IO.Pipes;
using SecureAppLocker.Core;

// CI pipe integration client. Modes:
//   write-config <password>          create ProgramData config with test hash
//   send <request> <expectedPrefix>  guard + PipeLineClient, assert reply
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
    using var client = new NamedPipeClientStream(
        ".", "SecureAppLocker_CommandPipe",
        PipeDirection.InOut, PipeOptions.Asynchronous);
    await client.ConnectAsync(5000);
    if (!PipeServerGuard.IsExpectedService(client, out string reason,
            "SecureAppLockerService", "SecureAppLocker.Service.exe"))
    {
        Console.Error.WriteLine($"FAIL guard: {reason}");
        return 1;
    }
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    string? reply = await PipeLineClient.SendAsync(client, args[1], timeout.Token);
    Console.WriteLine($"reply: {reply ?? "<none>"}");
    if (reply != null && reply.StartsWith(args[2], StringComparison.Ordinal))
    {
        Console.WriteLine("PASS");
        return 0;
    }
    Console.Error.WriteLine($"FAIL expected prefix {args[2]}");
    return 1;
}

Console.Error.WriteLine("usage: write-config <pw> | send <request> <expectedPrefix>");
return 2;
