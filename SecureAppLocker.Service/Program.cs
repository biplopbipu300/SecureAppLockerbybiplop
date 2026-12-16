using System.IO.Pipes;
using SecureAppLocker.Service;
using SecureAppLocker.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// Uninstall guard: the Inno uninstaller runs
//   SecureAppLocker.Service.exe --verify-uninstall <password-file>
// before removing anything. Exit 0 = master password (or recovery
// code) correct, or genuinely no master password set yet; 1 =
// wrong/blocked. The password file is deleted either way.
//
// Fail closed: a corrupt/unreadable config must NOT read as "no
// password set" (that made uninstall protection silently vanish),
// and verification must never create a config file as a side effect.
if (args.Length >= 1 && args[0] == "--verify-uninstall")
{
    if (args.Length < 2)
        return 1;

    string password = string.Empty;
    try
    {
        // UTF-8 explicitly: the uninstaller writes the temp file as
        // UTF-8 so non-ASCII passwords survive the round trip.
        password = File.ReadAllText(args[1], System.Text.Encoding.UTF8)
            .TrimEnd('\r', '\n');
    }
    catch { }
    try { File.Delete(args[1]); } catch { }

    string configPath = ConfigManager.GetConfigFilePath();
    if (!File.Exists(configPath))
    {
        // No config at all: only a genuinely fresh/never-configured
        // install may uninstall without a password. If other data
        // (enrollment, audit, backup config) exists, a deleted
        // config.dat must not become an uninstall bypass.
        string dataDir = Path.GetDirectoryName(configPath) ?? string.Empty;
        bool hasOtherData =
            File.Exists(Path.Combine(dataDir, "config.dat.bak")) ||
            File.Exists(Path.Combine(dataDir, "remote-agent.json")) ||
            File.Exists(Path.Combine(dataDir, "lockout.dat"));
        return hasOtherData ? 1 : 0;
    }

    if (!ConfigManager.TryLoadConfig(out var config, createIfMissing: false))
        return 1; // corrupt/unreadable: fail closed

    if (string.IsNullOrEmpty(config.MasterPasswordHash))
        return 0;
    if (PasswordHasher.Verify(password, config.MasterPasswordHash))
        return 0;
    // Recovery code is accepted too, so a forgotten master password
    // does not force manual file deletion.
    if (!string.IsNullOrEmpty(config.EncryptedRecoveryCode) &&
        PasswordHasher.Verify(password.Trim(), config.EncryptedRecoveryCode))
        return 0;
    return 1;
}

// Authenticated tamper-relax: the installer/uninstaller runs
//   SecureAppLocker.Service.exe --request-tamper-relax <password-file>
// before stopping services for upgrade/uninstall. The running
// service verifies the master password (or recovery code) over
// the guarded command pipe and, as SYSTEM, relaxes the hardened
// service DACLs. Admins no longer hold WRITE_DAC on the services,
// so setup cannot relax them itself -- this is deliberate: it is
// what stops force-uninstall tools doing the same. Exit 0 only
// on a SUCCESS reply. Password file is deleted either way.
if (args.Length >= 1 && args[0] == "--request-tamper-relax")
{
    if (args.Length < 2)
        return 1;
    string relaxPassword = string.Empty;
    try
    {
        relaxPassword = File.ReadAllText(args[1],
            System.Text.Encoding.UTF8).TrimEnd('\r', '\n');
    }
    catch { }
    try { File.Delete(args[1]); } catch { }
    try
    {
        using var client = new NamedPipeClientStream(
            ".", "SecureAppLocker_CommandPipe",
            PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(5000);
        if (!PipeServerGuard.IsExpectedService(client, out _,
                "SecureAppLockerService",
                "SecureAppLocker.Service.exe"))
            return 1;
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(20));
        string? reply = await PipeLineClient.SendAsync(
            client, "TAMPER_RELAX|" + relaxPassword, timeout.Token);
        return reply == "SUCCESS" ? 0 : 1;
    }
    catch { return 1; }
}

var builder = Host.CreateApplicationBuilder(args);

//  SCM Handshake.
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "SecureAppLockerService";
});

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
return 0;
