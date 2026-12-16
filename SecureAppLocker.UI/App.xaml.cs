using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;

namespace SecureAppLocker.UI
{
	public partial class App : Application
	{
		private MainWindow? _mainWindow;
		private TrayIconManager? _trayIconManager;
		private static System.Threading.Mutex? _instanceMutex;

		public App()
		{
			this.InitializeComponent();
			this.UnhandledException += App_UnhandledException;
			AppDomain.CurrentDomain.ProcessExit += (_, _) => _trayIconManager?.Dispose();
		}

		protected override void OnLaunched(LaunchActivatedEventArgs args)
		{
			base.OnLaunched(args);

			var dispatcherQueue = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();

			_mainWindow = new MainWindow();
			_mainWindow.Activate();

			string[] cmdArgs = Environment.GetCommandLineArgs();
			bool isManualRun = cmdArgs.Any(a => a.Equals("--trusted-run", StringComparison.OrdinalIgnoreCase));

			if (!isManualRun)
			{
				// One persistent tray/prompt instance per session:
				// duplicates fight over the trigger pipe and hotkey.
				_instanceMutex = new System.Threading.Mutex(
					true, "Local\\SecureAppLockerUI", out bool createdNew);
				if (!createdNew)
				{
					Environment.Exit(0);
					return;
				}

				_mainWindow.IsPersistentInstance = true;
				_mainWindow.AppWindow.Hide();
				_trayIconManager = new TrayIconManager(dispatcherQueue);
				Task.Run(() => StartPersistentListenerAsync(dispatcherQueue));
			}
			else
			{
				// Mark as a single-use manual run instance
				_mainWindow.IsPersistentInstance = false;
				_mainWindow.ShowAndFocus();
			}
		}

		private async Task StartPersistentListenerAsync(Microsoft.UI.Dispatching.DispatcherQueue dispatcherQueue)
		{
			// Only the interactive session (this UI's user) and SYSTEM
			// (the service, the only legitimate sender) may connect.
			// Previously BuiltinUsers allowed any local account/service
			// to spoof TRIGGER prompts. Residual risk: another process
			// in the same interactive session can still send TRIGGER or
			// squat the pipe name before the UI starts; closing that
			// needs signed service->UI messages (see docs/DESIGN.md).
			var pipeSecurity = new PipeSecurity();
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Deny));
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
				PipeAccessRights.ReadWrite,
				AccessControlType.Allow));
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Allow));

			while (true)
			{
				try
				{
					using var server = NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_TriggerPipe",
						PipeDirection.In,
						1,
						PipeTransmissionMode.Message,
						PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
						0, 0, pipeSecurity);

					await server.WaitForConnectionAsync();

					using var reader = new StreamReader(server);
					using var readTimeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(5));
					char[] buffer = new char[4096];
					int read = await reader.ReadAsync(buffer.AsMemory(), readTimeout.Token);
					string? message = read > 0
						? new string(buffer, 0, read).Trim()
						: null;

					if (!string.IsNullOrEmpty(message) && message.StartsWith("TRAY_STATUS|"))
					{
						string payload = message.Substring("TRAY_STATUS|".Length);
						dispatcherQueue?.TryEnqueue(() => _trayIconManager?.ApplyStatusPayload(payload));
					}
					else if (!string.IsNullOrEmpty(message) && message.StartsWith("TRIGGER|"))
					{
						var parts = message.Split('|', 3);
						if (parts.Length >= 3)
						{
							string appKey = parts[1];
							string targetPath = parts[2];

							string displayName = Path.GetFileNameWithoutExtension(targetPath);
							try
							{
								if (File.Exists(targetPath))
								{
									var versionInfo = FileVersionInfo.GetVersionInfo(targetPath);
									if (!string.IsNullOrEmpty(versionInfo.FileDescription))
									{
										displayName = versionInfo.FileDescription;
									}
								}
							}
							catch { }

							dispatcherQueue?.TryEnqueue(() =>
							{
								if (_mainWindow == null)
								{
									_mainWindow = new MainWindow();
									_mainWindow.IsPersistentInstance = true;
								}
								
								_mainWindow.UpdatePrompt(appKey, displayName, targetPath);
								
								// Bring the window to the foreground
								_mainWindow.ShowAndFocus();
							});
						}
					}
				}
				catch (UnauthorizedAccessException ex)
				{
					// Another instance/session may own the pipe name
					// right now (upgrade overlap, fast user switch).
					// Retry instead of dying permanently: prompts and
					// tray pushes must recover on their own.
					try
					{
						File.AppendAllText(CrashLogPath(),
							$"[{DateTime.Now}] Trigger pipe unavailable, retrying: {ex.Message}\n");
					}
					catch { }
					await Task.Delay(2000);
				}
				catch (Exception ex)
				{
					File.AppendAllText(CrashLogPath(), $"[{DateTime.Now}] Exception: {ex}\n");
					await Task.Delay(500);
				}
			}
		}
		
		private static string CrashLogPath()
		{
			// Program Files is not writable by the interactive user;
			// the old relative path silently failed (or landed in an
			// arbitrary working directory).
			string dir = Path.Combine(
				Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
				"SecureAppLocker");
			Directory.CreateDirectory(dir);
			return Path.Combine(dir, "ui_crash.log");
		}

		private void App_UnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
		{
			File.AppendAllText(CrashLogPath(), $"[{DateTime.Now}] Unhandled XAML Exception: {e.Exception}\n");
		}
	}
}