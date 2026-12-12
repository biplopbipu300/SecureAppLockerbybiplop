using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SecureAppLocker.RemoteAgent;

var builder = Host.CreateApplicationBuilder(args);

// Runs as a Windows service (installed by the installer phase;
// for manual testing: sc.exe create SecureAppLockerRemoteAgent ...).
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "SecureAppLockerRemoteAgent";
});

builder.Services.AddHostedService<AgentWorker>();

var host = builder.Build();
host.Run();
