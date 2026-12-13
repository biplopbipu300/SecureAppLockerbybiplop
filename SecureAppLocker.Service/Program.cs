using SecureAppLocker.Service;
using SecureAppLocker.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// Uninstall guard: the Inno uninstaller runs
//   SecureAppLocker.Service.exe --verify-uninstall <password-file>
// before removing anything. Exit 0 = password correct (or no master
// password set yet), 1 = wrong. The file is deleted either way.
if (args.Length >= 2 && args[0] == "--verify-uninstall")
{
    string password = string.Empty;
    try
    {
        password = File.ReadAllText(args[1]).TrimEnd('\r', '\n');
    }
    catch { }
    try { File.Delete(args[1]); } catch { }

    var config = ConfigManager.LoadConfig();
    if (string.IsNullOrEmpty(config.MasterPasswordHash))
        return 0;
    return PasswordHasher.Verify(password, config.MasterPasswordHash) ? 0 : 1;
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
