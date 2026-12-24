using System;
using System.Diagnostics;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Linq;
using SecureAppLocker.Core;

namespace SecureAppLocker.Service
{
	public class AppInfo
	{
		public string FilePath { get; set; } = string.Empty;
		public string DisplayName { get; set; } = string.Empty;
	}

	public class Worker : BackgroundService
	{
		[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
		private struct PROCESS_BASIC_INFORMATION
		{
			public IntPtr Reserved1;
			public IntPtr PebBaseAddress;
			public IntPtr Reserved2_0;
			public IntPtr Reserved2_1;
			public IntPtr UniqueProcessId;
			public IntPtr InheritedFromUniqueProcessId;
		}

		[System.Runtime.InteropServices.DllImport("ntdll.dll")]
		private static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = true)]
		private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = false)]
		private static extern void WTSFreeMemory(IntPtr memory);

		[System.Runtime.InteropServices.DllImport("kernel32.dll")]
		private static extern int WTSGetActiveConsoleSessionId();

		[System.Runtime.InteropServices.DllImport("ntdll.dll")]
		private static extern int NtSuspendProcess(IntPtr processHandle);

		[System.Runtime.InteropServices.DllImport("ntdll.dll")]
		private static extern int NtResumeProcess(IntPtr processHandle);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, EntryPoint = "OpenProcess")]
		private static extern IntPtr OpenProcessHandle(uint access, bool inherit, int pid);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, EntryPoint = "CloseHandle")]
		private static extern bool CloseHandleNative(IntPtr handle);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool GetNamedPipeClientProcessId(
			System.Runtime.InteropServices.SafeHandle pipe, out uint clientProcessId);

		private readonly ILogger<Worker> _logger;
		private FileSystemWatcher? _configWatcher;

		private readonly ConcurrentDictionary<string, DateTime> _authCache;
		private readonly ConcurrentDictionary<string, AppInfo> _pendingApps;
		private readonly ConcurrentDictionary<string, DateTime> _activePrompts;
		private readonly ConcurrentDictionary<int, byte> _knownPids;
		private readonly ConcurrentDictionary<int, string> _approvedPids;
		private readonly ConcurrentDictionary<int, bool> _safePids;
		
		private readonly ConcurrentDictionary<string, DateTime> _pendingTrustedRuns;
		// Seamless unlock: a detected protected app is SUSPENDED
		// (frozen before it can be used), not killed. Correct
		// password resumes the very same process instantly -- no
		// splash screen, no lost state, no relaunch jitter.
		// Cancel / prompt expiry / explicit lock kills it.
		// appKey -> suspended instances (pid, startTicks, expiry).
		private readonly ConcurrentDictionary<string, List<(int Pid, long StartTicks, DateTime ExpiryUtc)>> _suspended =
			new ConcurrentDictionary<string, List<(int, long, DateTime)>>(StringComparer.OrdinalIgnoreCase);
		private readonly object _suspendedLock = new object();
		// exe path -> matched appKey ("" = no match), so the watcher
		// does not re-read version-info metadata for every new
		// process on every tick. Cleared when config changes.
		private readonly ConcurrentDictionary<int, DateTime> _inspectRetryAfter =
			new ConcurrentDictionary<int, DateTime>();
		private readonly ConcurrentDictionary<string, string> _metadataVerdicts =
			new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
		
		private readonly object _promptLock = new object();
		private readonly object _usbLock = new object();
		private readonly object _lockoutLock = new object();
		private readonly object _passwordUpgradeLock = new object();
		// Serializes every password verification (check lockout ->
		// PBKDF2 -> record failure) so parallel pipe connections
		// cannot race past the failed-attempt lockout or turn the
		// service into a parallel password-guessing oracle.
		private readonly SemaphoreSlim _passwordGate = new SemaphoreSlim(1, 1);
		// Silent (auto-unlock-on-match) attempts do not count toward
		// lockout - they fire while the user is still typing - so
		// they get their own rolling rate cap instead.
		private readonly object _silentAttemptLock = new object();
		private readonly Queue<DateTime> _silentAttempts = new Queue<DateTime>();
		// PID -> process start ticks, to detect PID reuse: without
		// this, a new process inheriting a dead approved/safe PID
		// within one polling interval was never evaluated again.
		private readonly ConcurrentDictionary<int, long> _pidStartTimes =
			new ConcurrentDictionary<int, long>();
		private int _failedAttempts = 0;
		private DateTime? _lockoutUntilUtc = null;
		private volatile bool _isUsbUnlocked = false;
		private string _activeUsbKeyFile = string.Empty;
		private string _activeUsbLabel = string.Empty;
		private int _usbRecheckRequested = 1;

		private volatile LockerConfig _appConfig = new LockerConfig();

		public Worker(ILogger<Worker> logger)
		{
			_logger = logger;
			_authCache = new ConcurrentDictionary<string, DateTime>();
			_pendingApps = new ConcurrentDictionary<string, AppInfo>();
			_activePrompts = new ConcurrentDictionary<string, DateTime>();
			_knownPids = new ConcurrentDictionary<int, byte>();
			_approvedPids = new ConcurrentDictionary<int, string>();
			_safePids = new ConcurrentDictionary<int, bool>();
			_pendingTrustedRuns = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
		}

		private void LoadDynamicConfiguration()
		{
			try
			{
				string configPath = ConfigManager.GetConfigFilePath();
				if (!System.IO.File.Exists(configPath))
				{
					_logger.LogInformation("Config missing. Self-healing with default...");
					// Let LoadConfig handle default creation to ensure passwords are set
				}

				if (!ConfigManager.TryLoadConfig(out var newConfig))
				{
					// Torn write / corrupt / tampered file: keep
					// enforcing the last known-good config rather
					// than dropping to an inactive default.
					_logger.LogWarning("Config file unreadable; keeping last known-good configuration.");
					return;
				}
				var oldConfig = _appConfig;
				Interlocked.Exchange(ref _appConfig, newConfig);
				Interlocked.Exchange(ref _usbRecheckRequested, 1);
				// Disk-side changes (manual edit, backup restore,
				// installer) must not leave stale immunity behind:
				// if security-relevant fields changed, clear the
				// same caches UPDATE_CONFIG clears. The service's
				// own pause/lock saves do not trip this.
				bool securityChanged =
					oldConfig.IsActive != newConfig.IsActive ||
					!string.Equals(oldConfig.MasterPasswordHash, newConfig.MasterPasswordHash, StringComparison.Ordinal) ||
					oldConfig.ProtectedApps.Count != newConfig.ProtectedApps.Count ||
					oldConfig.ProtectedApps.Exists(a => !newConfig.ProtectedApps.Exists(b =>
						string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) && a.IsEnabled == b.IsEnabled));
				if (securityChanged)
				{
					_authCache.Clear();
					_approvedPids.Clear();
					_safePids.Clear();
					_knownPids.Clear();
					_pendingTrustedRuns.Clear();
					_metadataVerdicts.Clear();
				}
				NotifyTrayStatusChanged();
				_logger.LogInformation($"Config loaded. Mode: {_appConfig.UnlockMode}, Protected Apps: {_appConfig.ProtectedApps.Count}");
			}
			catch (Exception ex)
			{
				_logger.LogError($"Failed to load config; keeping previous configuration. {ex.Message}");
			}
		}

		private void SetupConfigWatcher()
		{
			string configPath = ConfigManager.GetConfigFilePath();
			string directory = Path.GetDirectoryName(configPath) ?? string.Empty;
			string fileName = Path.GetFileName(configPath);

			_configWatcher = new FileSystemWatcher(directory, fileName)
			{
				NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.CreationTime,
				EnableRaisingEvents = true
			};

			FileSystemEventHandler onConfigChanged = (s, e) =>
			{
				_logger.LogInformation("Config modification detected. Hot-reloading...");
				Thread.Sleep(300); // Give file time to close
				LoadDynamicConfiguration();
			};

			_configWatcher.Changed += onConfigChanged;
			_configWatcher.Created += onConfigChanged;
			
			_configWatcher.Renamed += (s, e) =>
			{
				_logger.LogInformation("Config file renamed. Hot-reloading...");
				Thread.Sleep(300);
				LoadDynamicConfiguration();
			};
		}

		protected override async Task ExecuteAsync(CancellationToken stoppingToken)
		{
			_logger.LogInformation("Locker Service started (Pure Session-Independent Pipe Mode).");

			try
			{
				ConfigManager.EnforceSecurityACLs();
				_logger.LogInformation("Security ACLs enforced on configuration directory.");
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to enforce ACLs: {ex.Message}");
			}

			LoadDynamicConfiguration();
			LoadLockoutState();
			SetupConfigWatcher();

			// 0. Start WTS Session Lock Watcher
			_ = Task.Run(() => StartSessionLockWatcherAsync(stoppingToken), stoppingToken);
			_ = Task.Run(() => StartUsbKeyWatcherAsync(stoppingToken), stoppingToken);

			// 1. Start the micro-polling process interception watcher concurrently
			_ = Task.Run(() => StartProcessWatcherAsync(stoppingToken), stoppingToken);

			// 2. Start the Command Pipe (for SecureAppLocker.UI unlocks) concurrently
			_ = Task.Run(() => StartCommandPipeServerAsync(stoppingToken), stoppingToken);

			// 3. CRITICAL FIX: Start the Config Pipe (for SecureAppLocker.Manager) concurrently
			_ = Task.Run(() => StartConfigPipeServerAsync(stoppingToken), stoppingToken);

			// 4. UI companion watchdog: tray/hotkey/password prompt
			// must come back if the UI process is killed. Local
			// protection never depends on the relay or agent.
			_ = Task.Run(() => StartUiWatchdogAsync(stoppingToken), stoppingToken);

			// 5. Mutual tamper guard: keep the RemoteAgent service
			// alive (restart if stopped, re-register if deleted).
			// The agent does the same for this service, so a
			// force-uninstall tool must defeat both plus the
			// service DACL, not just stop one service.
			string agentExe = Path.Combine(
				Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(
					Path.DirectorySeparatorChar)) ?? AppContext.BaseDirectory,
				"RemoteAgent", "SecureAppLocker.RemoteAgent.exe");
			_ = Task.Run(() => ServiceTamperGuard.WatchPeerAsync(
				"SecureAppLockerRemoteAgent",
				"AppLock by Biplop Remote Agent",
				agentExe,
				msg => _logger.LogWarning(msg),
				stoppingToken,
				ServiceTamperGuard.MainServiceName), stoppingToken);

			// Keep the main worker thread alive
			try { await Task.Delay(Timeout.Infinite, stoppingToken); } catch (TaskCanceledException) { }
		}


		// ---------------- UI companion watchdog ----------------
		// The tray icon, Ctrl+Alt+L hotkey and password prompt live
		// in SecureAppLocker.UI in the interactive session. There is
		// deliberately no tray Exit, and closing the prompt only
		// hides it; if the process is killed anyway (Task Manager),
		// the service relaunches it in the console session. A
		// Windows admin can still stop SYSTEM services — this is
		// standard-user resistance plus auto-restart, not magic.
		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = true)]
		private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

		[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
		private static extern bool DuplicateTokenEx(
			IntPtr existingToken, uint desiredAccess, IntPtr tokenAttributes,
			int impersonationLevel, int tokenType, out IntPtr newToken);

		[System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError = true)]
		private static extern bool CreateEnvironmentBlock(
			out IntPtr environment, IntPtr token, bool inherit);

		[System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError = true)]
		private static extern bool DestroyEnvironmentBlock(IntPtr environment);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool CloseHandle(IntPtr handle);

		[System.Runtime.InteropServices.StructLayout(
			System.Runtime.InteropServices.LayoutKind.Sequential, CharSet =
			System.Runtime.InteropServices.CharSet.Unicode)]
		private struct STARTUPINFO
		{
			public int cb;
			public string? lpReserved;
			public string? lpDesktop;
			public string? lpTitle;
			public int dwX, dwY, dwXSize, dwYSize;
			public int dwXCountChars, dwYCountChars;
			public int dwFillAttribute;
			public int dwFlags;
			public short wShowWindow;
			public short cbReserved2;
			public IntPtr lpReserved2;
			public IntPtr hStdInput, hStdOutput, hStdError;
		}

		[System.Runtime.InteropServices.StructLayout(
			System.Runtime.InteropServices.LayoutKind.Sequential)]
		private struct PROCESS_INFORMATION
		{
			public IntPtr hProcess;
			public IntPtr hThread;
			public int dwProcessId;
			public int dwThreadId;
		}

		[System.Runtime.InteropServices.DllImport("advapi32.dll",
			SetLastError = true, CharSet =
			System.Runtime.InteropServices.CharSet.Unicode)]
		private static extern bool CreateProcessAsUser(
			IntPtr token, string? applicationName, string? commandLine,
			IntPtr processAttributes, IntPtr threadAttributes,
			bool inheritHandles, uint creationFlags, IntPtr environment,
			string? currentDirectory, ref STARTUPINFO startupInfo,
			out PROCESS_INFORMATION processInformation);

		private async Task StartUiWatchdogAsync(CancellationToken token)
		{
			DateTime lastLaunchAttempt = DateTime.MinValue;
			while (!token.IsCancellationRequested)
			{
				try
				{
					await Task.Delay(TimeSpan.FromSeconds(10), token);
					int sessionId = WTSGetActiveConsoleSessionId();
					if (sessionId <= 0 || sessionId == unchecked((int)0xFFFFFFFF))
						continue;
					if (DateTime.UtcNow - lastLaunchAttempt < TimeSpan.FromSeconds(30))
						continue;

					// Identity, not just name: an old UI surviving an
					// upgrade (e.g. from a legacy test folder) holds the
					// single-instance mutex, suppresses the new UI, and
					// keeps the old broken unlock path alive. Only the
					// UI next to this service counts; a wrong-path UI
					// in the console session is terminated so the
					// current one can start.
					string expectedUiExe = Path.GetFullPath(Path.Combine(
						AppContext.BaseDirectory, "..", "UI",
						"SecureAppLocker.UI.exe"));
					bool uiRunning = false;
					foreach (var proc in Process.GetProcessesByName("SecureAppLocker.UI"))
					{
						try
						{
							if (proc.SessionId != sessionId)
								continue;
							bool pathRead = ProcessImage.TryGetImagePath((uint)proc.Id, out string uiPath);
							if (!pathRead)
							{
								// Unreadable path is not proof of a wrong
								// binary: killing here looped the legit
								// UI every tick. Assume it is ours.
								uiRunning = true;
							}
							else if (string.Equals(Path.GetFullPath(uiPath), expectedUiExe,
									StringComparison.OrdinalIgnoreCase))
							{
								uiRunning = true;
							}
							else if (File.Exists(expectedUiExe))
							{
								_logger.LogWarning(
									$"Terminating UI companion from unexpected path '{uiPath}' (pid {proc.Id}); expected '{expectedUiExe}'.");
								try { proc.Kill(); } catch { }
							}
						}
						catch { }
						finally { proc.Dispose(); }
					}
					if (uiRunning)
						continue;

					lastLaunchAttempt = DateTime.UtcNow;
					if (TryLaunchUiInSession((uint)sessionId))
						_logger.LogInformation(
							"UI companion was not running; relaunched it in the console session.");
				}
				catch (OperationCanceledException) { break; }
				catch (Exception ex)
				{
					_logger.LogDebug($"UI watchdog tick failed: {ex.Message}");
				}
			}
		}

		private bool TryLaunchUiInSession(uint sessionId)
		{
			string serviceDir = AppContext.BaseDirectory;
			string uiExe = Path.GetFullPath(Path.Combine(
				serviceDir, "..", "UI", "SecureAppLocker.UI.exe"));
			if (!File.Exists(uiExe))
				return false; // dev/console layout: nothing to relaunch

			IntPtr userToken = IntPtr.Zero;
			IntPtr primaryToken = IntPtr.Zero;
			IntPtr environment = IntPtr.Zero;
			try
			{
				if (!WTSQueryUserToken(sessionId, out userToken))
					return false;
				// MAXIMUM_ALLOWED, SecurityImpersonation, TokenPrimary.
				if (!DuplicateTokenEx(userToken, 0x02000000, IntPtr.Zero,
						2, 1, out primaryToken))
					return false;
				CreateEnvironmentBlock(out environment, primaryToken, false);

				var startup = new STARTUPINFO
				{
					cb = System.Runtime.InteropServices.Marshal.SizeOf<STARTUPINFO>(),
					lpDesktop = "winsta0\\default",
				};
				// CREATE_UNICODE_ENVIRONMENT = 0x400.
				bool created = CreateProcessAsUser(
					primaryToken, uiExe, "\"" + uiExe + "\"",
					IntPtr.Zero, IntPtr.Zero, false, 0x400,
					environment, Path.GetDirectoryName(uiExe),
					ref startup, out var processInfo);
				if (!created)
				{
					_logger.LogWarning(
						$"UI relaunch failed (win32 {System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
					return false;
				}
				CloseHandle(processInfo.hProcess);
				CloseHandle(processInfo.hThread);
				return true;
			}
			catch (Exception ex)
			{
				_logger.LogWarning($"UI relaunch threw: {ex.Message}");
				return false;
			}
			finally
			{
				if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
				if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
				if (userToken != IntPtr.Zero) CloseHandle(userToken);
			}
		}

		private async Task StartSessionLockWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("WTS Active Polling for Session Lock started.");
			bool? wasLocked = null;
			
			while (!token.IsCancellationRequested)
			{
				bool? isLocked = null;
				int sessionId = WTSGetActiveConsoleSessionId();
				
				if (sessionId != unchecked((int)0xFFFFFFFF))
				{
					IntPtr buffer = IntPtr.Zero;
					try
					{
						if (WTSQuerySessionInformation(IntPtr.Zero, sessionId, 25 /* WTSSessionInfoEx */, out buffer, out uint bytesReturned))
						{
							// SessionFlags is at offset 16 on 64-bit and 12 on 32-bit.
							int offset = IntPtr.Size == 8 ? 16 : 12;
							if (bytesReturned >= offset + 4)
							{
								int sessionFlags = System.Runtime.InteropServices.Marshal.ReadInt32(buffer, offset);
								// wtsapi32.h: WTS_SESSIONSTATE_LOCK = 0,
								// WTS_SESSIONSTATE_UNLOCK = 1,
								// WTS_SESSIONSTATE_UNKNOWN = 0xFFFFFFFF.
								// (v1.2.4 had this inverted: Win+L never
								// relocked, unlocking Windows force-closed
								// protected apps.)
								if (sessionFlags == 0)
									isLocked = true;
								else if (sessionFlags == 1)
									isLocked = false;
							}
						}
					}
					catch (Exception ex)
					{
						_logger.LogDebug($"WTSQuerySessionInformation failed: {ex.Message}");
					}
					finally
					{
						if (buffer != IntPtr.Zero)
						{
							WTSFreeMemory(buffer);
						}
					}
				}

				if (isLocked == true && wasLocked == false)
				{
					_logger.LogInformation("Windows Session Locked (WTS Polling). Invalidating all credential caches...");
					try { Relock("Windows session locked"); }
					catch (Exception ex) { _logger.LogError($"Relock on session lock failed: {ex.Message}"); }
				}

				if (isLocked.HasValue)
					wasLocked = isLocked;
				await Task.Delay(1000, token); // Poll every 1 second
			}
		}

		private async Task StartUsbKeyWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("USB Hardware Key Watcher started.");
			string lastDriveSignature = string.Empty;

			while (!token.IsCancellationRequested)
			{
				try
				{
					var currentConfig = _appConfig;

					if (currentConfig.UsbKeys == null || currentConfig.UsbKeys.Count == 0)
					{
						if (_isUsbUnlocked)
						{
							RevokeUsbUnlock(currentConfig, "No USB keys remain registered.");
						}
						lastDriveSignature = string.Empty;
						await Task.Delay(1000, token);
						continue;
					}

					string driveSignature = string.Join("|", DriveInfo.GetDrives()
						.Where(d => d.IsReady && (d.DriveType == DriveType.Removable || d.DriveType == DriveType.Fixed))
						.Select(d => d.Name)
						.OrderBy(n => n, StringComparer.OrdinalIgnoreCase));

					bool recheck = Interlocked.Exchange(ref _usbRecheckRequested, 0) == 1;
					bool drivesChanged = !string.Equals(driveSignature, lastDriveSignature, StringComparison.OrdinalIgnoreCase);
					bool activeFileMissing = _isUsbUnlocked &&
						(string.IsNullOrEmpty(_activeUsbKeyFile) || !File.Exists(_activeUsbKeyFile));

					if (recheck || drivesChanged || activeFileMissing)
					{
						lastDriveSignature = driveSignature;

						if (UsbKeyHelper.TryFindAuthorizedUsb(currentConfig.UsbKeys, out var matchedRule, out string keyFilePath) && matchedRule != null)
						{
							bool newlyAuthenticated = false;
							lock (_usbLock)
							{
								if (!_isUsbUnlocked || !string.Equals(_activeUsbKeyFile, keyFilePath, StringComparison.OrdinalIgnoreCase))
								{
									_isUsbUnlocked = true;
									_activeUsbKeyFile = keyFilePath;
									_activeUsbLabel = matchedRule.Label;
									newlyAuthenticated = true;
								}
							}

							if (newlyAuthenticated)
							{
								_activePrompts.Clear();
								_pendingApps.Clear();
								NotifyTrayStatusChanged();
								_logger.LogInformation($"USB Hardware Key authenticated: {matchedRule.Label} ({matchedRule.VolumeGuid})");
								if (currentConfig.EnableLogging)
								{
									LogManager.WriteLog("USB_UNLOCK", matchedRule.Label, $"Volume: {matchedRule.VolumeGuid}");
								}
							}
						}
						else if (_isUsbUnlocked)
						{
							RevokeUsbUnlock(currentConfig, "USB Hardware Key removed or invalid.");
						}
					}
				}
				catch (OperationCanceledException)
				{
					break;
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"USB key watcher error: {ex.Message}");
				}

				await Task.Delay(1000, token);
			}
		}

		private void RevokeUsbUnlock(LockerConfig config, string reason)
		{
			string prevLabel;
			lock (_usbLock)
			{
				if (!_isUsbUnlocked) return;
				prevLabel = _activeUsbLabel;
				_isUsbUnlocked = false;
				_activeUsbKeyFile = string.Empty;
				_activeUsbLabel = string.Empty;
			}

			Relock("USB key removed");
			_logger.LogInformation($"{reason} All unlock caches cleared.");
			if (config.EnableLogging)
			{
				LogManager.WriteLog("USB_LOCK", string.IsNullOrEmpty(prevLabel) ? "ALL" : prevLabel, reason);
			}
		}

		public override Task StopAsync(CancellationToken cancellationToken)
		{
			_configWatcher?.Dispose();
			_logger.LogInformation("Locker Service stopped securely.");
			return base.StopAsync(cancellationToken);
		}

		private async Task StartProcessWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("Hybrid Process Watcher started.");

			while (!token.IsCancellationRequested)
			{
			  try
			  {
				HashSet<int> currentTickPids = new HashSet<int>();
				var currentConfig = _appConfig;

				if (currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow >= currentConfig.PausedUntilUtc.Value)
				{
					currentConfig.PausedUntilUtc = null;
					try
					{
						ConfigManager.SaveConfigLocal(currentConfig);
					}
					catch (Exception ex)
					{
						_logger.LogDebug($"Failed to persist auto-rearm state: {ex.Message}");
					}

					if (currentConfig.IsActive)
					{
						// Central relock: also clears _knownPids so
						// already-open protected apps are re-enforced
						// (and force-closed) instead of keeping
						// indefinite immunity after the pause.
						Relock("timed pause expired");
						NotifyManagerPauseCleared();
						_logger.LogInformation("Timed pause expired. Protection automatically resumed.");
						if (currentConfig.EnableLogging)
						{
							LogManager.WriteLog("AUTO_REARM", "ALL", "Timed pause expired; protection resumed.");
						}
					}
				}

				ExpireSuspended();
				bool isTimedPaused = currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow < currentConfig.PausedUntilUtc.Value;

				if (currentConfig.IsActive && !string.IsNullOrEmpty(currentConfig.MasterPasswordHash) && !isTimedPaused && currentConfig.ProtectedApps.Count > 0)
				{
					// Unlock-window expiry must re-enforce running
					// apps: an instance unlocked for 5 minutes must
					// not stay usable forever. Expired auth entries
					// clear the known/safe verdicts so the watcher
					// re-evaluates (and re-prompts/kills) them.
					bool authExpired = false;
					foreach (var entry in _authCache)
					{
						if (DateTime.UtcNow >= entry.Value &&
							_authCache.TryRemove(entry.Key, out _))
							authExpired = true;
					}
					if (authExpired)
					{
						_knownPids.Clear();
						_safePids.Clear();
						_approvedPids.Clear();
						NotifyTrayStatusChanged();
					}

					var activeApps = currentConfig.ProtectedApps.Where(a => a.IsEnabled).ToList();
					// Precomputed once per tick: direct name -> appKey.
					var directNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
					foreach (var a in activeApps)
						directNames[System.IO.Path.GetFileNameWithoutExtension(a.Name)] =
							System.IO.Path.GetFileNameWithoutExtension(a.Name).ToLowerInvariant();
					var allProcs = Process.GetProcesses();

					foreach (var p in allProcs)
					{
						currentTickPids.Add(p.Id);

						// PID-reuse guard: same PID, different start
						// time = a different process; forget every
						// verdict recorded for its predecessor.
						long startTicks = 0;
						try { startTicks = p.StartTime.Ticks; } catch { }
						if (startTicks != 0)
						{
							if (_pidStartTimes.TryGetValue(p.Id, out long seenStart) &&
								seenStart != 0 && seenStart != startTicks)
							{
								_safePids.TryRemove(p.Id, out _);
								_knownPids.TryRemove(p.Id, out _);
								_approvedPids.TryRemove(p.Id, out _);
							}
							_pidStartTimes[p.Id] = startTicks;
						}

						if (_safePids.ContainsKey(p.Id) || _knownPids.ContainsKey(p.Id))
							continue;
						if (_inspectRetryAfter.TryGetValue(p.Id, out DateTime retryAt) &&
							DateTime.UtcNow < retryAt)
							continue;

						string procPath = string.Empty;
						try { procPath = p.MainModule?.FileName ?? string.Empty; } catch { }

						if (!string.IsNullOrEmpty(procPath) && _pendingTrustedRuns.ContainsKey(procPath))
						{
							if (_pendingTrustedRuns.TryGetValue(procPath, out DateTime exp) && DateTime.UtcNow < exp)
							{
								_approvedPids.TryAdd(p.Id, "TRUSTED_RUN_ROOT");
								_safePids.TryAdd(p.Id, true);
								_pendingTrustedRuns.TryRemove(procPath, out _);
								
								_logger.LogInformation($"Trusted Run started and granted full parent immunity: {procPath} (PID: {p.Id})");
								continue;
							}
							else
							{
								_pendingTrustedRuns.TryRemove(procPath, out _);
							}
						}

						bool inheritsImmunity = false;
						int parentId = GetParentProcessId(p);
						
						if (parentId > 0 && IsApprovedPid(parentId) &&
							_approvedPids.TryGetValue(parentId, out string? parentAppKey))
						{
							if (parentAppKey == "TRUSTED_RUN_ROOT" || parentAppKey == "TRUSTED_CHILD")
							{
								_approvedPids.TryAdd(p.Id, "TRUSTED_CHILD");
								_safePids.TryAdd(p.Id, true);
								inheritsImmunity = true;
							}
						}

						if (inheritsImmunity) continue;

						bool isTarget = false;
						string matchedAppKey = string.Empty;
						string matchedProcName = p.ProcessName;

						bool inspectionFailed = false;
						if (directNames.TryGetValue(p.ProcessName, out string? directKey))
						{
							isTarget = true;
							matchedAppKey = directKey;
						}
						else if (!string.IsNullOrEmpty(procPath) &&
							_metadataVerdicts.TryGetValue(procPath, out string? cachedKey))
						{
							if (!string.IsNullOrEmpty(cachedKey))
							{
								isTarget = true;
								matchedAppKey = cachedKey;
							}
						}
						else
						{
							try
							{
								var module = p.MainModule;
								if (module != null)
								{
									string filePath = module.FileName;
									string fileName = System.IO.Path.GetFileName(filePath);
									var vi = module.FileVersionInfo;

									string originalName = vi.OriginalFilename ?? string.Empty;
									string productName = vi.ProductName ?? string.Empty;

									if (string.IsNullOrWhiteSpace(originalName) && string.IsNullOrWhiteSpace(productName))
									{
										originalName = fileName;
									}

									var metaMatch = activeApps.FirstOrDefault(a =>
										(!string.IsNullOrWhiteSpace(a.OriginalFileName) && originalName.Equals(a.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
										(!string.IsNullOrWhiteSpace(a.ProductName) && productName.Equals(a.ProductName, StringComparison.OrdinalIgnoreCase)) ||
										(!string.IsNullOrWhiteSpace(a.Name) && fileName.Equals(a.Name, StringComparison.OrdinalIgnoreCase))
									);

									if (metaMatch != null)
									{
										isTarget = true;
										matchedAppKey = System.IO.Path.GetFileNameWithoutExtension(metaMatch.Name).ToLowerInvariant();
									}
								if (!string.IsNullOrEmpty(filePath))
									_metadataVerdicts[filePath] = matchedAppKey;
							}
							else inspectionFailed = true;
							}
							catch { inspectionFailed = true; }
						}

						if (isTarget)
						{
							_knownPids.TryAdd(p.Id, 1);
							HandleDetectedProcess(p, matchedAppKey, matchedProcName);
						}
						else if (inspectionFailed)
						{
							// Could not inspect (elevated/transient): never cache
							// a permanent safe verdict. Retry in 5 s.
							_inspectRetryAfter[p.Id] = DateTime.UtcNow.AddSeconds(5);
						}
						else
						{
							_safePids.TryAdd(p.Id, true);
						}
					}

					foreach (var p in allProcs) { p.Dispose(); }
				}

				foreach (var pid in _knownPids.Keys.ToList())
				{
					if (!currentTickPids.Contains(pid))
					{
						_knownPids.TryRemove(pid, out _);
						_approvedPids.TryRemove(pid, out _);
					}
				}

				foreach (var pid in _pidStartTimes.Keys.ToList())
				{
					if (!currentTickPids.Contains(pid))
						_pidStartTimes.TryRemove(pid, out _);
				}

				foreach (var pid in _safePids.Keys.ToList())
				{
					if (!currentTickPids.Contains(pid))
					{
						_safePids.TryRemove(pid, out _);
						
						_approvedPids.TryRemove(pid, out _); 
					}
				}

				int delay = Math.Clamp(currentConfig.PollingIntervalMs, 50, 2000);
				await Task.Delay(delay, token);
			  }
			  catch (OperationCanceledException) when (token.IsCancellationRequested)
			  {
				break;
			  }
			  catch (Exception ex)
			  {
				// Enforcement must never die silently because one
				// tick hit a bad process/config shape.
				_logger.LogError(ex, "Process watcher tick failed; continuing.");
				try { await Task.Delay(500, token); } catch { break; }
			  }
			}
		}

		private int GetParentProcessId(Process p)
		{
			try
			{
				PROCESS_BASIC_INFORMATION pbi = new PROCESS_BASIC_INFORMATION();
				int status = NtQueryInformationProcess(p.Handle, 0, ref pbi, System.Runtime.InteropServices.Marshal.SizeOf(pbi), out int returnLength);
				if (status == 0)
				{
					return pbi.InheritedFromUniqueProcessId.ToInt32();
				}
			}
			catch 
			{ 
			}
			return -1;
		}

		// True only if the PID is approved AND still belongs to the
		// process that was approved (start-time match when known).
		private bool IsApprovedPid(int pid)
		{
			if (!_approvedPids.ContainsKey(pid))
				return false;
			if (!_pidStartTimes.TryGetValue(pid, out long recordedStart) || recordedStart == 0)
				return true;
			try
			{
				using var process = Process.GetProcessById(pid);
				return process.StartTime.Ticks == recordedStart;
			}
			catch
			{
				return false;
			}
		}

		private static void KillProcessTree(Process p)
		{
			// Whole tree: a protected app must not leave children it
			// spawned during the polling interval running unlocked.
			try { p.Kill(entireProcessTree: true); }
			catch { try { p.Kill(); } catch { } }
		}

		private const uint ProcessSuspendResume = 0x0800;

		private static bool TrySuspendProcess(int pid)
		{
			IntPtr handle = OpenProcessHandle(ProcessSuspendResume, false, pid);
			if (handle == IntPtr.Zero) return false;
			try { return NtSuspendProcess(handle) == 0; }
			finally { CloseHandleNative(handle); }
		}

		private static bool TryResumeProcess(int pid)
		{
			IntPtr handle = OpenProcessHandle(ProcessSuspendResume, false, pid);
			if (handle == IntPtr.Zero) return false;
			try { return NtResumeProcess(handle) == 0; }
			finally { CloseHandleNative(handle); }
		}

		private void TrackSuspended(string appKey, Process p)
		{
			long startTicks = 0;
			try { startTicks = p.StartTime.Ticks; } catch { }
			lock (_suspendedLock)
			{
				var list = _suspended.GetOrAdd(appKey,
					_ => new List<(int, long, DateTime)>());
				list.RemoveAll(e => e.Pid == p.Id);
				list.Add((p.Id, startTicks, DateTime.UtcNow.AddMinutes(2)));
			}
		}

		// Resume suspended instances for an appKey (or all when
		// null). Returns how many actually resumed; identity is
		// re-verified by start time so a reused PID is never
		// resumed/killed by mistake.
		private int ResumeSuspended(string? appKey)
		{
			int resumed = 0;
			lock (_suspendedLock)
			{
				foreach (string key in _suspended.Keys.ToList())
				{
					if (appKey != null &&
						!string.Equals(key, appKey, StringComparison.OrdinalIgnoreCase))
						continue;
					if (!_suspended.TryRemove(key, out var list)) continue;
					foreach (var entry in list)
					{
						try
						{
							using var proc = Process.GetProcessById(entry.Pid);
							if (entry.StartTicks != 0 &&
								proc.StartTime.Ticks != entry.StartTicks)
								continue;
							if (TryResumeProcess(entry.Pid))
							{
								_approvedPids[entry.Pid] = key;
								_knownPids[entry.Pid] = 1;
								resumed++;
							}
						}
						catch { /* already exited */ }
					}
				}
			}
			return resumed;
		}

		private void KillSuspended(string? appKey)
		{
			lock (_suspendedLock)
			{
				foreach (string key in _suspended.Keys.ToList())
				{
					if (appKey != null &&
						!string.Equals(key, appKey, StringComparison.OrdinalIgnoreCase))
						continue;
					if (!_suspended.TryRemove(key, out var list)) continue;
					foreach (var entry in list)
					{
						try
						{
							using var proc = Process.GetProcessById(entry.Pid);
							if (entry.StartTicks != 0 &&
								proc.StartTime.Ticks != entry.StartTicks)
								continue;
							KillProcessTree(proc);
						}
						catch { }
					}
				}
			}
		}

		// Prompt abandoned (no cancel, no unlock): suspended apps
		// must not stay frozen forever or be resumable later.
		private void ExpireSuspended()
		{
			lock (_suspendedLock)
			{
				foreach (string key in _suspended.Keys.ToList())
				{
					if (!_suspended.TryGetValue(key, out var list)) continue;
					var expired = list.Where(e => DateTime.UtcNow >= e.ExpiryUtc).ToList();
					if (expired.Count == 0) continue;
					list.RemoveAll(e => DateTime.UtcNow >= e.ExpiryUtc);
					if (list.Count == 0) _suspended.TryRemove(key, out _);
					foreach (var entry in expired)
					{
						try
						{
							using var proc = Process.GetProcessById(entry.Pid);
							if (entry.StartTicks == 0 ||
								proc.StartTime.Ticks == entry.StartTicks)
								KillProcessTree(proc);
						}
						catch { }
					}
					_activePrompts.TryRemove(key, out _);
					_pendingApps.TryRemove(key, out _);
				}
			}
		}

		// Central relock: every path that ends an unlock (lock now,
		// session lock, USB revoke, pause expiry, config change)
		// clears every cache so running apps are re-enforced, and
		// force-closes protected programs already open.
		private void Relock(string reason, bool forceClose = true,
			bool explicitLock = false)
		{
			// Suspended-pending-password apps are force-closed by
			// any relock: they were never authenticated.
			KillSuspended(null);
			if (explicitLock)
			{
				// Explicit Lock must mean lock even with a USB key
				// inserted; otherwise relaunch needs no password.
				lock (_usbLock)
				{
					_isUsbUnlocked = false;
					_activeUsbKeyFile = string.Empty;
					_activeUsbLabel = string.Empty;
				}
			}
			_authCache.Clear();
			_approvedPids.Clear();
			_safePids.Clear();
			_knownPids.Clear();
			_pendingTrustedRuns.Clear();
			// Force-close discards unsaved work, so incidental
			// relocks (Win+L, USB removal, pause expiry) only do it
			// while protection is actually on and not paused. An
			// explicit Lock (tray/hotkey/relay) always force-closes:
			// that is what the user asked for.
			var config = _appConfig;
			bool protecting = config.IsActive &&
				!string.IsNullOrEmpty(config.MasterPasswordHash) &&
				!(config.PausedUntilUtc.HasValue &&
				  DateTime.UtcNow < config.PausedUntilUtc.Value);
			if (forceClose && (explicitLock || protecting))
				ForceCloseProtectedApps(config);
			NotifyTrayStatusChanged();
			_logger.LogInformation($"Relocked ({reason}).");
		}

		// Lock means lock: already-open protected programs are
		// force-closed immediately, not left running until restart.
		private int ForceCloseProtectedApps(LockerConfig config)
		{
			var activeApps = config.ProtectedApps.Where(a => a.IsEnabled).ToList();
			if (activeApps.Count == 0) return 0;
			int closed = 0;
			foreach (var p in Process.GetProcesses())
			{
				try
				{
					if (p.SessionId == 0) continue;
					string name = p.ProcessName;
					if (name.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase) ||
						name.StartsWith("AppLockByBiplop", StringComparison.OrdinalIgnoreCase))
						continue;
					bool match = activeApps.Any(a =>
						name.Equals(System.IO.Path.GetFileNameWithoutExtension(a.Name),
							StringComparison.OrdinalIgnoreCase));
					if (!match)
					{
						try
						{
							var vi = p.MainModule?.FileVersionInfo;
							string original = vi?.OriginalFilename ?? string.Empty;
							string product = vi?.ProductName ?? string.Empty;
							// Same matching as the watcher, so an app
							// the watcher would lock is also closed
							// on Lock (ProductName-only matches were
							// previously missed here).
							match = activeApps.Any(a =>
								(!string.IsNullOrWhiteSpace(a.OriginalFileName) &&
								 original.Equals(a.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
								(!string.IsNullOrWhiteSpace(a.ProductName) &&
								 product.Equals(a.ProductName, StringComparison.OrdinalIgnoreCase)));
						}
						catch { }
					}
					if (match) { KillProcessTree(p); closed++; }
				}
				catch { }
				finally { p.Dispose(); }
			}
			_knownPids.Clear();
			if (closed > 0)
				_logger.LogInformation($"Lock force-closed {closed} protected program(s).");
			return closed;
		}

		private bool IsMatchWithWildcard(string pattern, string target)
		{
			if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(target)) return false;

			if (!pattern.Contains('*'))
			{
				return target.Equals(pattern, StringComparison.OrdinalIgnoreCase);
			}

			try
			{
				string regexPattern = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
				return Regex.IsMatch(target, regexPattern, RegexOptions.IgnoreCase);
			}
			catch
			{
				return false;
			}
		}

		private void LogAudit(string appKey, string parentName, string cmdLine)
		{
			try
			{
				string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
				string auditFile = Path.Combine(programData, "SecureAppLocker", "AuditLog.json");

				List<AuditLogEntry> logs = new List<AuditLogEntry>();
				if (File.Exists(auditFile))
				{
					string json = File.ReadAllText(auditFile);
					logs = JsonSerializer.Deserialize<List<AuditLogEntry>>(json, ConfigManager.JsonOptions) ?? new List<AuditLogEntry>();
				}

				if (logs.Count >= 100) logs.RemoveAt(0);

				logs.Add(new AuditLogEntry
				{
					Timestamp = DateTime.Now,
					AppKey = appKey,
					ParentProcess = string.IsNullOrEmpty(parentName) ? "Unknown" : parentName,
						 CommandLine = string.IsNullOrEmpty(cmdLine) ? "N/A" : cmdLine
				});

				File.WriteAllText(auditFile, JsonSerializer.Serialize(logs, ConfigManager.JsonOptions));
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Audit log failed: {ex.Message}");
			}
		}

		private void HandleDetectedProcess(Process p, string appKey, string procName)
		{
			try
			{
				if (p.HasExited) return;

				// --- 1. SESSION 0 (OS BACKGROUND SERVICES) BYPASS ---
				try
				{
					if (p.SessionId == 0)
					{
						_logger.LogInformation($"Auto-bypass granted to {procName} (PID: {p.Id}) because it runs in Session 0 (OS Background Service).");
						return;
					}
				}
				catch { }

				bool isGlobalUnlocked = (string.Equals(_appConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
										_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime globalExpiry) &&
										DateTime.UtcNow < globalExpiry) ||
										(_authCache.TryGetValue("REMOTE_GLOBAL_UNLOCK", out DateTime remoteExpiry) &&
										DateTime.UtcNow < remoteExpiry);

				bool isAppUnlocked = _authCache.TryGetValue(appKey, out DateTime appExpiry) &&
									 DateTime.UtcNow < appExpiry;

				bool isActiveAppImmunity = false; // auth cache window is the only immunity

				bool isParentApproved = false;
				int parentId = GetParentProcessId(p);
				string parentName = string.Empty;
				
				if (parentId > 0)
				{
					try
					{
						if (_approvedPids.ContainsKey(parentId) && IsApprovedPid(parentId))
						{
							isParentApproved = true;
						}
						else
						{
							// --- 2. OS CORE PARENT BYPASS ---
							using (var parentProcess = Process.GetProcessById(parentId))
							{
								parentName = parentProcess.ProcessName;
                                string pNameLower = parentName.ToLowerInvariant();

								string parentPath = string.Empty;
								try { parentPath = parentProcess.MainModule?.FileName ?? string.Empty; } catch { }
								bool isOsCoreParent =
									(pNameLower == "svchost" || pNameLower == "services" || pNameLower == "taskhostw" || pNameLower == "sihost" || pNameLower == "net") &&
									parentPath.StartsWith(
										Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\",
										StringComparison.OrdinalIgnoreCase);
								if (isOsCoreParent)
								{
									isParentApproved = true;
									_logger.LogInformation($"Auto-bypass granted to {procName} because it was spawned by OS service: {parentName}");
								}
                                else if (_appConfig.TrustedParents.Any(tp => IsMatchWithWildcard(tp, pNameLower) || IsMatchWithWildcard(tp, parentName)))
                                {
                                    isParentApproved = true;
                                    _logger.LogInformation($"Auto-bypass granted to {procName} because parent {parentName} is in TrustedParents.");
                                }
							}
						}
					}
					catch 
					{ 
					}
				}

				bool isUsbUnlocked = _isUsbUnlocked &&
									 !string.IsNullOrEmpty(_activeUsbKeyFile) &&
									 File.Exists(_activeUsbKeyFile);

				if (isUsbUnlocked || isGlobalUnlocked || isAppUnlocked || isActiveAppImmunity || isParentApproved)
				{
					_approvedPids.TryAdd(p.Id, appKey);
					return;
				}

				string cmdLine = string.Empty;
				if (appKey == "cmd" || appKey == "powershell" || appKey == "pwsh" || appKey == "windowsterminal" || appKey == "wt")
				{
					try
					{
						using (var searcher = new System.Management.ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {p.Id}"))
						using (var objects = searcher.Get())
						{
							var mo = objects.Cast<System.Management.ManagementBaseObject>().FirstOrDefault();
							if (mo != null && mo["CommandLine"] != null)
							{
								cmdLine = mo["CommandLine"]?.ToString() ?? string.Empty;
							}
						}

						if (_appConfig.TrustedCommands.Any(tc =>
							(string.IsNullOrWhiteSpace(tc.ParentProcess) || IsMatchWithWildcard(tc.ParentProcess, parentName)) &&
							!string.IsNullOrWhiteSpace(tc.CommandSnippet) &&
							cmdLine.Contains(tc.CommandSnippet, StringComparison.OrdinalIgnoreCase)))
						{
							_logger.LogInformation($"Auto-bypass granted to {procName} due to trusted command line rule.");
							_approvedPids.TryAdd(p.Id, appKey);
							return;
						}
					}
					catch { }
				}

				bool isGhostProcess = false;
				if ((appKey == "cmd" || appKey == "powershell" || appKey == "pwsh") && !string.IsNullOrWhiteSpace(cmdLine))
				{
					string cmdLower = cmdLine.ToLowerInvariant();
					if (cmdLower.Contains(" /c ") || cmdLower.Contains(" -c ") || cmdLower.Contains(" -file ") || cmdLower.Contains(" -executionpolicy ") || cmdLower.Contains(" --version ") || cmdLower.Contains("chrome-extension://"))
					{
						isGhostProcess = true;
					}
				}

				lock (_promptLock)
				{
					bool blockPrompt = false;

					if (string.Equals(_appConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase))
					{
						var keys = _activePrompts.Keys.ToList();
						foreach (var k in keys)
						{
							if (_activePrompts.TryGetValue(k, out DateTime exp) && DateTime.UtcNow > exp)
								_activePrompts.TryRemove(k, out _);
						}

						if (_activePrompts.Count > 0) blockPrompt = true;
					}
					else
					{
						if (_activePrompts.TryGetValue(appKey, out DateTime expiry))
						{
							if (DateTime.UtcNow < expiry) blockPrompt = true;
							else _activePrompts.TryRemove(appKey, out _);
						}
					}

					if (blockPrompt || isGhostProcess)
					{
						KillProcessTree(p);
                        if (isGhostProcess)
                        {
                            LogAudit(appKey, parentName, cmdLine ?? string.Empty);
                        }
						return;
					}
				}

				string targetPath = procName;
				try
				{
					if (p.MainModule != null && !string.IsNullOrEmpty(p.MainModule.FileName))
					{
						targetPath = p.MainModule.FileName;
					}
				}
				catch { }

				// Freeze first, ask second: suspending is instant and
				// reversible, so a correct password resumes this exact
				// process with zero relaunch jitter. If suspend is
				// denied (protected/elevated target), fall back to
				// the old kill + relaunch-after-unlock path.
				if (TrySuspendProcess(p.Id))
				{
					TrackSuspended(appKey, p);
					_logger.LogInformation($"Process {procName} suspended pending password.");
				}
				else
				{
					KillProcessTree(p);
					_logger.LogInformation($"Process {procName} could not be suspended; killed.");
				}

				if (_appConfig.EnableLogging)
				{
					LogManager.WriteLog("KILLED", procName, $"Path: {targetPath}");
				}

				TriggerPasswordUI(appKey, targetPath);
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to inspect or kill process {procName} (PID: {p.Id}): {ex.Message}");
			}
		}

		private void TriggerPasswordUI(string appKey, string targetPath)
		{
			// Mark the password prompt as triggered
			_activePrompts[appKey] = DateTime.UtcNow.AddMinutes(2);
			_pendingApps[appKey] = new AppInfo { FilePath = targetPath };

			Task.Run(async () =>
			{
				int maxRetries = 3;
				int currentRetry = 0;
				bool success = false;
				string message = $"TRIGGER|{appKey}|{targetPath}";

				while (currentRetry < maxRetries && !success)
				{
					using (var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_TriggerPipe", PipeDirection.Out, PipeOptions.Asynchronous))
					{
						try
						{
							await pipeClient.ConnectAsync(1500);

							if (!PipeServerGuard.IsExpectedServer(pipeClient, "SecureAppLocker.UI.exe"))
								throw new InvalidOperationException("Trigger pipe server is not the SecureAppLocker UI.");

							using (var writer = new StreamWriter(pipeClient))
							{
								writer.AutoFlush = true;
								await writer.WriteLineAsync(message);
								success = true; 
								_logger.LogInformation($"UI triggered successfully via Named Pipe for {appKey}.");
							}
						}
						catch (TimeoutException)
						{
							currentRetry++;
							_logger.LogInformation($"UI companion not responding (Timeout). Retry {currentRetry}/{maxRetries}...");
							await Task.Delay(500); // Short delay before the next attempt
						}
						catch (Exception ex)
						{
							currentRetry++;
							_logger.LogError($"Failed to contact UI companion via pipe: {ex.Message}. Retry {currentRetry}/{maxRetries}...");
							await Task.Delay(500);
						}
					}
				}

				if (!success)
				{
					_logger.LogWarning($"Giving up on triggering UI for {appKey}. Clearing pending prompt state.");
					_activePrompts.TryRemove(appKey, out _);
					_pendingApps.TryRemove(appKey, out _);
				}
			});
		}

		private PipeSecurity CreateCommonPipeSecurity()
		{
			var pipeSecurity = new PipeSecurity();
			
			// CRITICAL: Block all incoming LAN connections
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Deny));

			// Allow Interactive Session 1 UI
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
				PipeAccessRights.ReadWrite,
				AccessControlType.Allow));

			// Allow NT Service / SYSTEM
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Allow));

			return pipeSecurity;
		}

		// Verifies the master password against PBKDF2 (or a legacy DPAPI
		// value from a pre-hardening install). On a successful legacy
		// verify the stored value is upgraded to PBKDF2 immediately, so
		// reversible password storage disappears after first login.
		// Empty stored hash (setup required) never verifies.
		private bool VerifyMasterPassword(LockerConfig config, string password)
		{
			string stored = config.MasterPasswordHash;
			if (!PasswordHasher.Verify(password, stored))
				return false;

			if (PasswordHasher.IsLegacyFormat(stored))
			{
				lock (_passwordUpgradeLock)
				{
					try
					{
						if (config.MasterPasswordHash == stored)
						{
							config.MasterPasswordHash = PasswordHasher.Hash(password);
							ConfigManager.SaveConfigLocal(config);
							_logger.LogInformation("Master password storage upgraded from legacy DPAPI to PBKDF2.");
						}
					}
					catch (Exception ex)
					{
						_logger.LogWarning($"Failed to upgrade legacy password storage: {ex.Message}");
					}
				}
			}

			return true;
		}

		// Config pipe ACL: administrators + SYSTEM only. The command pipe
		// stays Interactive (lock/status/password-checked unlock), but
		// configuration changes are an admin operation: Manager runs
		// requireAdministrator, and a standard user's token has no enabled
		// Administrators SID, so it cannot even connect here.
		private PipeSecurity CreateConfigPipeSecurity()
		{
			var pipeSecurity = new PipeSecurity();

			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Deny));

			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
				PipeAccessRights.ReadWrite,
				AccessControlType.Allow));

			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Allow));

			return pipeSecurity;
		}

		// Defense in depth on top of the ACL: impersonate the pipe client
		// and require an elevated administrator (or SYSTEM) token.
		// A filtered (non-elevated) admin token reports IsInRole=false,
		// so only a genuinely elevated Manager passes. Any failure -
		// including a client that refuses impersonation - fails closed.
		private bool IsElevatedAdminClient(NamedPipeServerStream pipeServer, out string clientDescription)
		{
			uint clientPid = 0;
			try { GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out clientPid); } catch { }
			clientDescription = clientPid > 0 ? $"pid {clientPid}" : "unknown pid";

			try
			{
				bool isAdmin = false;
				string clientName = string.Empty;
				pipeServer.RunAsClient(() =>
				{
					using var identity = WindowsIdentity.GetCurrent();
					clientName = identity.Name ?? string.Empty;
					var principal = new WindowsPrincipal(identity);
					isAdmin = identity.IsSystem ||
						principal.IsInRole(WindowsBuiltInRole.Administrator);
				});
				if (!string.IsNullOrEmpty(clientName))
					clientDescription += $", user {clientName}";
				return isAdmin;
			}
			catch (Exception ex)
			{
				_logger.LogWarning($"Config pipe client authentication failed ({clientDescription}): {ex.Message}");
				return false;
			}
		}

		// One request per connection, length-capped and time-capped:
		// an interactive client must not be able to make the SYSTEM
		// service buffer an unbounded line or hold a handler forever.
		private static async Task<string?> ReadBoundedLineAsync(
			StreamReader reader, int maxChars, TimeSpan timeout)
		{
			using var cts = new CancellationTokenSource(timeout);
			var buffer = new char[4096];
			var builder = new System.Text.StringBuilder();
			while (builder.Length <= maxChars)
			{
				int read = await reader.ReadAsync(
					buffer.AsMemory(0, Math.Min(buffer.Length, maxChars + 1 - builder.Length)),
					cts.Token);
				if (read == 0)
					break;
				for (int i = 0; i < read; i++)
				{
					if (buffer[i] == '\n')
						return builder.ToString().TrimEnd('\r');
					builder.Append(buffer[i]);
				}
			}
			return builder.Length > maxChars ? null : builder.ToString().TrimEnd('\r');
		}

		// REMOTE_* commands are for the RemoteAgent service only
		// (Session 0). A local interactive process must not be able
		// to turn the app-specific password prompt into a timed
		// global unlock, or lock via the remote path.
		private bool IsSystemSessionClient(NamedPipeServerStream pipeServer)
		{
			// REMOTE_* is for our RemoteAgent service only: Session 0
			// alone would let any local service lock the PC or spend
			// password attempts. Require the agent executable too.
			try
			{
				if (!GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out uint pid) || pid == 0)
					return false;
				if (!ProcessImage.TryGetSessionId(pid, out uint sessionId) ||
					sessionId != 0)
				{
					_logger.LogWarning(
						$"Rejected REMOTE_* from pid {pid} in session {sessionId} (not Session 0).");
					return false;
				}
				if (!ProcessImage.TryGetImagePath(pid, out string exePath) ||
					!string.Equals(Path.GetFileName(exePath),
						"SecureAppLocker.RemoteAgent.exe",
						StringComparison.OrdinalIgnoreCase))
				{
					_logger.LogWarning(
						$"Rejected REMOTE_* from pid {pid} ('{exePath}'), not the Remote Agent.");
					return false;
				}
				return true;
			}
			catch
			{
				return false;
			}
		}

		// Reply-loss race: WriteLineAsync completing only means the
		// bytes reached the pipe buffer; disposing the server pipe
		// immediately can discard a reply the client has not read
		// yet (fast replies like SUCCESS/LOCKED_OUT raced this and
		// the agent reported "service unavailable" after a
		// successful lock). Drain before disposal, bounded so a
		// non-reading client cannot hang the handler: after the
		// watchdog the pipe is disposed, which unblocks the drain.
		private static void DrainPipe(NamedPipeServerStream pipeServer)
		{
			try
			{
				if (!pipeServer.IsConnected)
					return;
				var drain = Task.Run(() =>
				{
					try { pipeServer.WaitForPipeDrain(); } catch { }
				});
				if (!drain.Wait(TimeSpan.FromSeconds(2)))
				{
					try { pipeServer.Dispose(); } catch { }
					drain.Wait(TimeSpan.FromSeconds(1));
				}
			}
			catch { }
		}

		// Rolling cap for silent auto-unlock attempts (see field note).
		private bool TryAcquireSilentAttempt()
		{
			lock (_silentAttemptLock)
			{
				DateTime cutoff = DateTime.UtcNow.AddMinutes(-1);
				while (_silentAttempts.Count > 0 && _silentAttempts.Peek() < cutoff)
					_silentAttempts.Dequeue();
				if (_silentAttempts.Count >= 20)
					return false;
				_silentAttempts.Enqueue(DateTime.UtcNow);
				return true;
			}
		}

		private async Task StartCommandPipeServerAsync(CancellationToken stoppingToken)
		{
			var pipeSecurity = CreateCommonPipeSecurity();
			_logger.LogInformation("Command IPC Server is listening for UI signals on SecureAppLocker_CommandPipe.");
			// First instance must be ours: if a squatter already owns
			// the name, fail (and keep retrying) instead of sharing
			// the pipe with it. Later instances may coexist with
			// in-flight handlers.
			bool firstInstance = true;

			while (!stoppingToken.IsCancellationRequested)
			{
				try
				{
					var pipeServer = NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_CommandPipe",
						PipeDirection.InOut,
						NamedPipeServerStream.MaxAllowedServerInstances,
						PipeTransmissionMode.Byte,
						PipeOptions.Asynchronous |
							(firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None),
						4096, 4096, pipeSecurity);
					bool wasFirstInstance = firstInstance;
					try
					{
						await pipeServer.WaitForConnectionAsync(stoppingToken);
					}
					catch
					{
						// Do not leak the instance (leaks accumulate
						// toward the 255 cap and then every Create
						// fails forever), and keep FirstPipeInstance
						// armed until a connection is actually accepted.
						try { pipeServer.Dispose(); } catch { }
						if (wasFirstInstance)
							firstInstance = true;
						throw;
					}
					firstInstance = false;

					_ = Task.Run(async () =>
					{
						try
						{
							// leaveOpen: reader/writer disposal must not
							// close the pipe before DrainPipe runs in
							// the finally below.
							using (var reader = new StreamReader(pipeServer, leaveOpen: true))
							using (var writer = new StreamWriter(pipeServer, leaveOpen: true) { AutoFlush = true })
							{
								var request = await ReadBoundedLineAsync(reader, 8192, TimeSpan.FromSeconds(10));
								if (string.IsNullOrEmpty(request)) return;

								if (request == "PING")
							{
								if (pipeServer.IsConnected)
									await writer.WriteLineAsync("PONG");
								return;
							}

							if (request == "GET_UI_SETTINGS")
								{
									if (pipeServer.IsConnected)
									{
										var currentConfig = _appConfig;
										string langCode = LocalizationManager.NormalizeCode(currentConfig.Language);
										int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
										await writer.WriteLineAsync($"AUTO_UNLOCK={(currentConfig.AutoUnlockOnMatch ? "1" : "0")};LANG={langCode};LOCKOUT_SEC={lockoutSec};HOTKEY_ENABLED={(currentConfig.HotkeyEnabled ? "1" : "0")};HOTKEY_MODS={currentConfig.HotkeyModifiers};HOTKEY_VK={currentConfig.HotkeyVirtualKey}");
									}
									return;
								}

								if (request == "GET_LOCKOUT_STATUS")
								{
									if (pipeServer.IsConnected)
									{
										int lockoutSec = GetRemainingLockoutSeconds(_appConfig);
										await writer.WriteLineAsync($"LOCKOUT_SEC={lockoutSec}");
									}
									return;
								}

								if (request == "GET_TRAY_STATUS")
								{
									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync(BuildTrayStatusPayload());
									}
									return;
								}

								if (request == "REMOTE_LOCK_NOW" && !IsSystemSessionClient(pipeServer))
								{
									_logger.LogWarning("Rejected REMOTE_LOCK_NOW from a non-system client.");
									if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
									return;
								}

								if (request == "LOCK_NOW" || request == "REMOTE_LOCK_NOW")
								{
									var currentConfig = _appConfig;
									if (currentConfig.PausedUntilUtc.HasValue)
									{
										currentConfig.PausedUntilUtc = null;
										try
										{
											ConfigManager.SaveConfigLocal(currentConfig);
										}
										catch (Exception ex)
										{
											_logger.LogDebug($"Failed to persist lock-now state: {ex.Message}");
										}
									}

									// Explicit Lock: central relock clears every
								// cache (incl. known PIDs and trusted-run
								// pre-auth) and force-closes already-open
								// protected programs.
								Relock(request == "REMOTE_LOCK_NOW"
										? "remote lock" : "manual lock",
									forceClose: true, explicitLock: true);
									NotifyManagerPauseCleared();
									_logger.LogInformation(request == "REMOTE_LOCK_NOW" ? "Lock Now triggered remotely via relay." : "Manual Lock Now triggered from tray.");
									if (currentConfig.EnableLogging)
									{
										LogManager.WriteLog(request == "REMOTE_LOCK_NOW" ? "REMOTE_LOCK_NOW" : "LOCK_NOW", "ALL", request == "REMOTE_LOCK_NOW" ? "Protection re-armed remotely via relay." : "Protection manually re-armed from tray.");
									}

									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync("SUCCESS");
									}
									return;
								}

								int separatorIndex = request.IndexOf('|');
								if (separatorIndex > 0)
								{
									string command = request.Substring(0, separatorIndex);

									bool isPasswordCommand =
										command == "REMOTE_UNLOCK" || command == "REMOTE_PAUSE" || command == "UNLOCK" ||
										command == "UNLOCK_SILENT" || command == "TRUSTED_RUN" ||
										command == "TRUSTED_RUN_SILENT" || command == "VERIFY_MASTER" ||
									command == "TAMPER_RELAX";
									bool gateHeld = false;
								bool isSilentCommand =
									command == "UNLOCK_SILENT" ||
									command == "TRUSTED_RUN_SILENT";
								if (isPasswordCommand)
								{
									// Silent auto-unlock attempts fire while
									// typing and must never queue ahead of a
									// real unlock: cap-check first, then
									// take the gate only if it is free.
									if (isSilentCommand &&
										(!_appConfig.AutoUnlockOnMatch ||
										 !TryAcquireSilentAttempt()))
									{
										if (pipeServer.IsConnected)
											await writer.WriteLineAsync("NO_MATCH");
										return;
									}
									gateHeld = isSilentCommand
										? await _passwordGate.WaitAsync(0, stoppingToken)
										: await _passwordGate.WaitAsync(
											TimeSpan.FromSeconds(10), stoppingToken);
									if (!gateHeld)
									{
										// Distinct BUSY, not a fake lockout:
										// clients must not start a lockout
										// countdown for a busy service.
										if (pipeServer.IsConnected)
											await writer.WriteLineAsync(
												isSilentCommand ? "NO_MATCH" : "BUSY");
										return;
									}
								}
									try
									{
									if ((command == "REMOTE_UNLOCK" || command == "REMOTE_PAUSE") && !IsSystemSessionClient(pipeServer))
									{
										_logger.LogWarning($"Rejected {command} from a non-system client.");
										if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
										return;
									}
									else if (command == "REMOTE_PAUSE")
									{
										// Remote pause (via RemoteAgent + relay): the password
										// gate is already held by the caller and the failed-attempt
										// lockout is the same as REMOTE_UNLOCK; session-0 only
										// (checked above). Pause supersedes any live unlock window:
										// unlock caches are cleared so protection re-arms cleanly
										// when the pause expires (LOCK_NOW clears the pause itself).
										var parts = request.Split('|', 3);
										if (parts.Length >= 3)
										{
											int minutes = int.TryParse(parts[1], out int parsedMinutes)
												? Math.Clamp(parsedMinutes, 1, 240) : 5;
											string password = parts[2];
											var currentConfig = _appConfig;

											int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
											if (lockoutSec > 0)
											{
												if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
												return;
											}

											if (VerifyMasterPassword(currentConfig, password))
											{
												ResetLockoutState();
												currentConfig.PausedUntilUtc = DateTime.UtcNow.AddMinutes(minutes);
												try
												{
													ConfigManager.SaveConfigLocal(currentConfig);
												}
												catch (Exception ex)
												{
													// Pause still applies in memory for this run;
													// a restart would lose it (fail-secure).
													_logger.LogWarning($"Failed to persist remote pause state: {ex.Message}");
												}
												_authCache.Clear();
												_approvedPids.Clear();
												_safePids.Clear();
												_knownPids.Clear();
												_pendingTrustedRuns.Clear();
												NotifyTrayStatusChanged();
												_logger.LogInformation($"Remote pause granted for {minutes} minutes.");
												if (currentConfig.EnableLogging) LogManager.WriteLog("REMOTE_PAUSE", "ALL", $"Timeout: {minutes}m");
												if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
											}
											else
											{
												var (lockedOut, value) = RecordFailedAttempt(currentConfig, "REMOTE_PAUSE");
												string reply = lockedOut
													? $"LOCKED_OUT|{value}"
													: (value > 0 ? $"INVALID|{value}" : "INVALID");
												if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
												_logger.LogWarning("Invalid remote pause password attempt.");
												if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", "REMOTE_PAUSE", "Wrong master password entered remotely.");
											}
										}
										else if (pipeServer.IsConnected)
										{
											await writer.WriteLineAsync("INVALID");
										}
									}
									else if (command == "REMOTE_UNLOCK")
							{
								// Remote unlock (via RemoteAgent + relay). The master
								// password is verified here, in the service, with the
								// same failed-attempt lockout as the local prompt.
								// Grants a timed global unlock regardless of UnlockMode;
								// LOCK_NOW / hotkey / session lock wipe it (auth cache).
								var parts = request.Split('|', 3);
								if (parts.Length >= 3)
								{
									int minutes = int.TryParse(parts[1], out int parsedMinutes)
										? Math.Clamp(parsedMinutes, 1, 240) : 5;
									string password = parts[2];
									var currentConfig = _appConfig;

									int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
									if (lockoutSec > 0)
									{
										if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
										return;
									}

									if (VerifyMasterPassword(currentConfig, password))
									{
										ResetLockoutState();
										_authCache["REMOTE_GLOBAL_UNLOCK"] = DateTime.UtcNow.AddMinutes(minutes);
										ResumeSuspended(null);
										NotifyTrayStatusChanged();
										_logger.LogInformation($"Remote global unlock granted for {minutes} minutes.");
										if (currentConfig.EnableLogging) LogManager.WriteLog("REMOTE_UNLOCK", "ALL", $"Timeout: {minutes}m");
										if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
									}
									else
									{
										var (lockedOut, value) = RecordFailedAttempt(currentConfig, "REMOTE_UNLOCK");
										string reply = lockedOut
											? $"LOCKED_OUT|{value}"
											: (value > 0 ? $"INVALID|{value}" : "INVALID");
										if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
										_logger.LogWarning("Invalid remote unlock password attempt.");
										if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", "REMOTE_UNLOCK", "Wrong master password entered remotely.");
									}
								}
							}
							else if (command == "UNLOCK" || command == "UNLOCK_SILENT")
									{
										bool isSilent = command == "UNLOCK_SILENT";
										var parts = request.Split('|', 3);
										if (parts.Length >= 3)
										{
											string appKey = parts[1].Trim().ToLowerInvariant();
											string password = parts[2];
											var currentConfig = _appConfig;

											int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
											if (lockoutSec > 0)
											{
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
												}
												return;
											}

											if (isSilent && !currentConfig.AutoUnlockOnMatch)
											{
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync("NO_MATCH");
												}
												return;
											}

											bool isValid = VerifyMasterPassword(currentConfig, password);
											if (isValid)
											{
												ResetLockoutState();
												int configTimeout = currentConfig.TimeoutMinutes >= 0 ? currentConfig.TimeoutMinutes : 5;
												TimeSpan cacheDuration = configTimeout == 0 ? TimeSpan.FromSeconds(15) : TimeSpan.FromMinutes(configTimeout);

												if (string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase))
												{
													_authCache["GLOBAL_UNLOCK"] = DateTime.UtcNow.Add(cacheDuration);
													NotifyTrayStatusChanged();
													_logger.LogInformation($"GLOBAL Access Granted for {cacheDuration.TotalMinutes} minutes.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("UNLOCK_GLOBAL", "ALL", $"Timeout: {configTimeout}m (Instant={configTimeout==0})");
												}
												else
												{
													bool isTerminalEcosystem = appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole";

													if (isTerminalEcosystem)
													{
														_authCache["cmd"] = DateTime.UtcNow.Add(cacheDuration);
														_authCache["powershell"] = DateTime.UtcNow.Add(cacheDuration);
														_authCache["pwsh"] = DateTime.UtcNow.Add(cacheDuration);
														_authCache["windowsterminal"] = DateTime.UtcNow.Add(cacheDuration);
														_authCache["wt"] = DateTime.UtcNow.Add(cacheDuration);
														_authCache["openconsole"] = DateTime.UtcNow.Add(cacheDuration);
													}
													else
													{
														_authCache[appKey] = DateTime.UtcNow.Add(cacheDuration);
													}

													NotifyTrayStatusChanged();
													_logger.LogInformation($"Access Granted for {appKey} for {cacheDuration.TotalMinutes} minutes.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("UNLOCK_APP", appKey, $"Timeout: {configTimeout}m (Instant={configTimeout==0})");
												}

												bool globalMode = string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase);
												int resumed = ResumeSuspended(globalMode ? null : appKey);
												if (pipeServer.IsConnected)
												{
													// SUCCESS_RESUMED: app already running again;
													// UI must not relaunch it.
													await writer.WriteLineAsync(resumed > 0 ? "SUCCESS_RESUMED" : "SUCCESS");
												}

												if (_pendingApps.TryRemove(appKey, out AppInfo? info))
												{
													_logger.LogInformation($"App unlock successful for {appKey}.");
												}

												_activePrompts.TryRemove(appKey, out _);

												if (appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole")
												{
													string[] terminalKeys = { "cmd", "powershell", "pwsh", "windowsterminal", "wt", "openconsole" };
													foreach (var tk in terminalKeys)
													{
														_activePrompts.TryRemove(tk, out _);
														_pendingApps.TryRemove(tk, out _);
													}
												}
											}
											else
											{
												if (isSilent)
												{
													if (pipeServer.IsConnected)
													{
														await writer.WriteLineAsync("NO_MATCH");
													}
												}
												else
												{
													var (lockedOut, value) = RecordFailedAttempt(currentConfig, appKey);
													string reply = lockedOut
														? $"LOCKED_OUT|{value}"
														: (value > 0 ? $"INVALID|{value}" : "INVALID");

													if (pipeServer.IsConnected)
													{
														await writer.WriteLineAsync(reply);
													}

													_logger.LogWarning($"Invalid password attempt for {appKey}.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", appKey, "Wrong master password entered.");
												}
											}
										}
									}
									else if (command == "TRUSTED_RUN" || command == "TRUSTED_RUN_SILENT")
									{
										bool isSilent = command == "TRUSTED_RUN_SILENT";
										var parts = request.Split('|', 3);
										if (parts.Length >= 3)
										{
											string targetPath = parts[1].Trim();
											string password = parts[2];
											var currentConfig = _appConfig;

											int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
											if (lockoutSec > 0)
											{
												if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
												return;
											}

											if (isSilent && !currentConfig.AutoUnlockOnMatch)
											{
												if (pipeServer.IsConnected) await writer.WriteLineAsync("NO_MATCH");
												return;
											}

											bool isValid = VerifyMasterPassword(currentConfig, password);
											if (isValid)
											{
												ResetLockoutState();
												_pendingTrustedRuns[targetPath] = DateTime.UtcNow.AddSeconds(15);
												if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
												_logger.LogInformation($"Pre-auth granted for Trusted Run. Waiting for: {targetPath}");
											}
											else
											{
												if (isSilent)
												{
													if (pipeServer.IsConnected) await writer.WriteLineAsync("NO_MATCH");
												}
												else
												{
													string targetName = Path.GetFileName(targetPath);
													var (lockedOut, value) = RecordFailedAttempt(currentConfig, string.IsNullOrEmpty(targetName) ? "TRUSTED_RUN" : targetName);
													string reply = lockedOut
														? $"LOCKED_OUT|{value}"
														: (value > 0 ? $"INVALID|{value}" : "INVALID");

													if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
													_logger.LogWarning($"Invalid password attempt for Trusted Run: {targetPath}");
													if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", string.IsNullOrEmpty(targetName) ? "TRUSTED_RUN" : targetName, "Wrong master password entered.");
												}
											}
										}
									}
									else if (command == "VERIFY_MASTER")
									{
										string password = request.Substring(separatorIndex + 1);
										var currentConfig = _appConfig;

										int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
										if (lockoutSec > 0)
										{
											if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
											return;
										}

										bool isValid = VerifyMasterPassword(currentConfig, password);
										if (isValid)
										{
											ResetLockoutState();
											if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
										}
										else
										{
											var (lockedOut, value) = RecordFailedAttempt(currentConfig, "MANAGER_LOGIN");
											string reply = lockedOut
												? $"LOCKED_OUT|{value}"
												: (value > 0 ? $"INVALID|{value}" : "INVALID");

											if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
											_logger.LogWarning("Invalid password attempt for Manager login.");
											if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", "MANAGER_LOGIN", "Wrong master password entered.");
										}
									}

						else if (command == "TAMPER_RELAX")
						{
							// Authenticated tamper-relax for upgrade /
							// uninstall: master password or recovery
							// code, same lockout gate as unlock. This
							// is the only way the hardened service
							// DACLs come off -- admins no longer hold
							// WRITE_DAC, so setup cannot relax them
							// itself and force-uninstall tools cannot
							// either (short of taking ownership).
							string password = request.Substring(separatorIndex + 1);
							var currentConfig = _appConfig;

							int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
							if (lockoutSec > 0)
							{
								if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
								return;
							}

							bool isValid = VerifyMasterPassword(currentConfig, password) ||
								(!string.IsNullOrEmpty(currentConfig.EncryptedRecoveryCode) &&
								 PasswordHasher.Verify(password.Trim(), currentConfig.EncryptedRecoveryCode));
							if (isValid)
							{
								ResetLockoutState();
								var (relaxed, relaxDetail) =
									ServiceTamperGuard.RelaxAll(
										msg => _logger.LogWarning(msg));
								if (pipeServer.IsConnected)
									await writer.WriteLineAsync(relaxed
										? "SUCCESS"
										: $"ERROR|{relaxDetail}");
							}
							else
							{
								var (lockedOut, value) = RecordFailedAttempt(currentConfig, "TAMPER_RELAX");
								string reply = lockedOut
									? $"LOCKED_OUT|{value}"
									: (value > 0 ? $"INVALID|{value}" : "INVALID");
								if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
								_logger.LogWarning("Invalid password attempt for tamper relax.");
							}
						}
							else if (command != "CANCEL")
								{
									// Malformed/unknown command: always
									// reply so clients fail fast instead
									// of waiting out their full timeout
									// ("cannot reach service").
									_logger.LogWarning($"Rejected malformed command: {command}");
									if (pipeServer.IsConnected)
										await writer.WriteLineAsync("ERROR");
								}
								else if (command == "CANCEL")
									{
										var parts = request.Split('|');
										if (parts.Length >= 2)
										{
											string appKey = parts[1].Trim().ToLowerInvariant();
											KillSuspended(appKey);
											_pendingApps.TryRemove(appKey, out _);
											_activePrompts.TryRemove(appKey, out _);

											bool isTerminalEcosystem = appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole";
											if (isTerminalEcosystem)
											{
												_activePrompts.TryRemove("cmd", out _);
												_activePrompts.TryRemove("powershell", out _);
												_activePrompts.TryRemove("pwsh", out _);
												_activePrompts.TryRemove("windowsterminal", out _);
												_activePrompts.TryRemove("wt", out _);
												_activePrompts.TryRemove("openconsole", out _);
											}

											_logger.LogInformation($"Prompt cancelled by user. Lock cleared for: {appKey}");
										}
									}
									}
									finally
									{
										if (gateHeld) _passwordGate.Release();
									}
								}
							}
						}
						catch (IOException ex)
						{
							if (!ex.Message.Contains("Pipe is broken", StringComparison.OrdinalIgnoreCase))
							{
								_logger.LogWarning($"UI client disconnected unexpectedly: {ex.Message}");
							}
						}
						catch (Exception ex)
						{
							_logger.LogError(ex, "UI client handler failed.");
							try
							{
								if (pipeServer.IsConnected)
								{
									byte[] err = System.Text.Encoding.UTF8.GetBytes("ERROR\n");
									await pipeServer.WriteAsync(err, 0, err.Length);
									await pipeServer.FlushAsync();
								}
							}
							catch { }
						}
						finally
						{
							DrainPipe(pipeServer);
							pipeServer.Dispose();
						}
					}, stoppingToken);
				}
				catch (UnauthorizedAccessException uae)
				{
					_logger.LogError($"Command Server access denied: {uae.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
				catch (OperationCanceledException) { break; }
				catch (Exception ex)
				{
					_logger.LogError($"Command Server connection error: {ex.GetType().Name} - {ex.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
			}
		}

		private async Task StartConfigPipeServerAsync(CancellationToken stoppingToken)
		{
			// Administrators + SYSTEM only (see CreateConfigPipeSecurity).
			// This previously used the common Interactive ACL, leaving
			// impersonation as the only barrier.
			var pipeSecurity = CreateConfigPipeSecurity();
			_logger.LogInformation("Config IPC Server is listening for Manager signals.");
			bool firstInstance = true;

			while (!stoppingToken.IsCancellationRequested)
			{
				try
				{
					var pipeServer = NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_ConfigPipe",
						PipeDirection.InOut,
						NamedPipeServerStream.MaxAllowedServerInstances,
						PipeTransmissionMode.Byte,
						PipeOptions.Asynchronous |
							(firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None),
						4096, 4096, pipeSecurity);
					bool wasFirstInstance = firstInstance;
					try
					{
						await pipeServer.WaitForConnectionAsync(stoppingToken);
					}
					catch
					{
						// Do not leak the instance (leaks accumulate
						// toward the 255 cap and then every Create
						// fails forever), and keep FirstPipeInstance
						// armed until a connection is actually accepted.
						try { pipeServer.Dispose(); } catch { }
						if (wasFirstInstance)
							firstInstance = true;
						throw;
					}
					firstInstance = false;

					_ = Task.Run(async () =>
					{
						try
						{
							// leaveOpen: reader/writer disposal must not
							// close the pipe before DrainPipe runs in
							// the finally below.
							using (var reader = new StreamReader(pipeServer, leaveOpen: true))
							using (var writer = new StreamWriter(pipeServer, leaveOpen: true) { AutoFlush = true })
							{
								var request = await ReadBoundedLineAsync(reader, 1024 * 1024, TimeSpan.FromSeconds(30));
								if (string.IsNullOrEmpty(request)) return;

								int separatorIndex = request.IndexOf('|');
								if (separatorIndex > 0)
								{
									string command = request.Substring(0, separatorIndex);

									if (command == "UPDATE_CONFIG")
									{
										if (!IsElevatedAdminClient(pipeServer, out string clientDescription))
										{
											_logger.LogWarning($"Rejected UPDATE_CONFIG from non-elevated client ({clientDescription}).");
											if (_appConfig.EnableLogging) LogManager.WriteLog("CONFIG_UPDATE_REJECTED", "ALL", $"Non-elevated client ({clientDescription}) attempted UPDATE_CONFIG.");
											if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
											return;
										}

										_logger.LogInformation($"Accepted UPDATE_CONFIG from elevated client ({clientDescription}).");
										try
										{
											string json = request.Substring(separatorIndex + 1);
											_logger.LogInformation($"[DEBUG] IPC Server: Received UPDATE_CONFIG with JSON length {json.Length}");
											var config = System.Text.Json.JsonSerializer.Deserialize<LockerConfig>(json, ConfigManager.JsonOptions);
											if (config == null) throw new InvalidOperationException("Empty config payload.");
											ConfigManager.Normalize(config);
											if ((config.ProtectedApps.Count > 500 ||
												 config.TrustedParents.Count > 200 ||
												 config.TrustedCommands.Count > 200 ||
												 config.UsbKeys.Count > 50) ||
												!PasswordHasher.IsWellFormedStoredSecret(config.MasterPasswordHash) ||
												!PasswordHasher.IsWellFormedStoredSecret(config.EncryptedRecoveryCode))
											{
												_logger.LogWarning("Rejected UPDATE_CONFIG with oversized lists or malformed stored secrets.");
												if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
												return;
											}
											if (!string.IsNullOrEmpty(_appConfig.MasterPasswordHash) &&
										string.IsNullOrEmpty(config.MasterPasswordHash))
									{
										// Never let a save wipe an existing
										// master password (corrupt-config
										// Manager saves did exactly this,
										// taking the protected list with it).
										_logger.LogWarning("Rejected UPDATE_CONFIG that would erase the master password.");
										if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
										return;
									}
									if (config != null)
									{
										// No-op save (e.g. Manager toggle
										// binding sync): do not clear auth
										// caches or rewrite the file.
										string oldJson = System.Text.Json.JsonSerializer.Serialize(_appConfig, ConfigManager.JsonOptions);
										string newJson = System.Text.Json.JsonSerializer.Serialize(config, ConfigManager.JsonOptions);
										if (string.Equals(oldJson, newJson, StringComparison.Ordinal))
										{
											if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
											return;
										}
										ConfigManager.SaveConfigLocal(config);
												Interlocked.Exchange(ref _appConfig, config);
												Interlocked.Exchange(ref _usbRecheckRequested, 1);
												ResetLockoutState();
										_authCache.Clear();
										_approvedPids.Clear();
										_safePids.Clear();
										// Re-evaluate running processes under
										// the new rules (newly protected apps
										// must not keep old immunity).
										_knownPids.Clear();
										_pendingTrustedRuns.Clear();
										NotifyTrayStatusChanged();
												_logger.LogInformation("Configuration updated via authenticated admin IPC.");
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync("SUCCESS");
												}
											}
										}
										catch (Exception ex)
										{
											_logger.LogError($"Failed to update config via IPC: {ex.Message}");
											if (pipeServer.IsConnected)
											{
												try { await writer.WriteLineAsync("ERROR"); } catch { }
											}
										}
									}
									else
									{
										_logger.LogWarning($"Rejected unknown config pipe command: {command}");
										if (pipeServer.IsConnected) await writer.WriteLineAsync("ERROR");
									}
								}
							}
						}
						catch (IOException ex)
						{
							if (ex.Message.Contains("Pipe is broken", StringComparison.OrdinalIgnoreCase)) { }
							else _logger.LogWarning($"Manager client disconnected unexpectedly: {ex.Message}");
						}
						catch (Exception ex)
						{
							_logger.LogError(ex, "Manager client handler failed.");
						}
						finally
						{
							DrainPipe(pipeServer);
							pipeServer.Dispose();
						}
					}, stoppingToken);
				}
				catch (UnauthorizedAccessException uae)
				{
					_logger.LogError($"Config Server access denied: {uae.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
				catch (OperationCanceledException) { break; }
				catch (Exception ex)
				{
					_logger.LogError($"Config Server connection error: {ex.GetType().Name} - {ex.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
			}
		}

		private string BuildTrayStatusPayload()
		{
			var currentConfig = _appConfig;

			bool usbActive;
			string usbLabel;
			string usbFile;
			lock (_usbLock)
			{
				usbActive = _isUsbUnlocked;
				usbLabel = _activeUsbLabel;
				usbFile = _activeUsbKeyFile;
			}

			usbActive = usbActive && !string.IsNullOrEmpty(usbFile) && File.Exists(usbFile);

			long pausedUntilMs = 0;
			if (currentConfig.IsActive && currentConfig.PausedUntilUtc.HasValue && currentConfig.PausedUntilUtc.Value > DateTime.UtcNow)
			{
				pausedUntilMs = new DateTimeOffset(DateTime.SpecifyKind(currentConfig.PausedUntilUtc.Value, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
			}

			long globalUntilMs = 0;
			if (currentConfig.IsActive &&
				string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
				_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime globalExpiry) &&
				DateTime.UtcNow < globalExpiry)
			{
				globalUntilMs = new DateTimeOffset(DateTime.SpecifyKind(globalExpiry, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
			}
			if (currentConfig.IsActive &&
				_authCache.TryGetValue("REMOTE_GLOBAL_UNLOCK", out DateTime remoteExpiry) &&
				DateTime.UtcNow < remoteExpiry)
			{
				long remoteUntilMs = new DateTimeOffset(DateTime.SpecifyKind(remoteExpiry, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
				globalUntilMs = Math.Max(globalUntilMs, remoteUntilMs);
			}

			// Latest LOCAL unlock expiry (per-app, terminal-ecosystem
			// and global-mode unlocks granted on this PC). Without it
			// a per-app master-password unlock was invisible outside
			// the service: the tray and the relay web app kept saying
			// "Locked" while the user was using the unlocked app.
			// REMOTE_GLOBAL_UNLOCK is excluded -- it already rides in
			// GLOBAL_UNTIL above and must not read as a local unlock.
			long localUnlockUntilMs = 0;
			if (currentConfig.IsActive)
			{
				DateTime nowUtc = DateTime.UtcNow;
				foreach (var entry in _authCache)
				{
					if (entry.Value <= nowUtc ||
						string.Equals(entry.Key, "REMOTE_GLOBAL_UNLOCK",
							StringComparison.Ordinal))
						continue;
					long entryMs = new DateTimeOffset(
						DateTime.SpecifyKind(entry.Value, DateTimeKind.Utc))
						.ToUnixTimeMilliseconds();
					if (entryMs > localUnlockUntilMs)
						localUnlockUntilMs = entryMs;
				}
			}

			string langCode = LocalizationManager.NormalizeCode(currentConfig.Language);
			string escapedLabel = Uri.EscapeDataString(usbActive ? usbLabel : string.Empty);

			return $"ACTIVE={(currentConfig.IsActive ? "1" : "0")};PAUSED_UNTIL={pausedUntilMs};GLOBAL_UNTIL={globalUntilMs};LOCAL_UNLOCK_UNTIL={localUnlockUntilMs};USB={(usbActive ? "1" : "0")};USB_LABEL={escapedLabel};LANG={langCode}";
		}

		private void NotifyTrayStatusChanged()
		{
			string message = $"TRAY_STATUS|{BuildTrayStatusPayload()}";

			_ = Task.Run(async () =>
			{
				try
				{
					using var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_TriggerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
					await pipeClient.ConnectAsync(500);
					if (!PipeServerGuard.IsExpectedServer(pipeClient, "SecureAppLocker.UI.exe"))
						return;
					using var writer = new StreamWriter(pipeClient) { AutoFlush = true };
					await writer.WriteLineAsync(message);
				}
				catch
				{
				}
			});
		}

		private void NotifyManagerPauseCleared()
		{
			_ = Task.Run(async () =>
			{
				try
				{
					using var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_ManagerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
					await pipeClient.ConnectAsync(300);
					if (!PipeServerGuard.IsExpectedServer(pipeClient, "SecureAppLocker.Manager.exe"))
						return;
					using var writer = new StreamWriter(pipeClient) { AutoFlush = true };
					await writer.WriteLineAsync("PAUSE_CLEARED");
				}
				catch
				{
				}
			});
		}

		private sealed class LockoutState
		{
			public int FailedAttempts { get; set; }
			public DateTime? LockoutUntilUtc { get; set; }
		}

		private void LoadLockoutState()
		{
			lock (_lockoutLock)
			{
				try
				{
					string path = ConfigManager.GetLockoutFilePath();
					if (!File.Exists(path))
						return;

					string json = File.ReadAllText(path);
					var state = JsonSerializer.Deserialize<LockoutState>(json, ConfigManager.JsonOptions);
					if (state == null)
						return;

					if (state.LockoutUntilUtc.HasValue)
					{
						DateTime utcUntil = DateTime.SpecifyKind(state.LockoutUntilUtc.Value, DateTimeKind.Utc);
						if (utcUntil > DateTime.UtcNow)
						{
							// Clamp: skewed clock / tampered file must
							// never create a permanent lockout.
							DateTime maxUntil = DateTime.UtcNow.AddMinutes(
								Math.Clamp(_appConfig.LockoutDurationMinutes, 1, 60));
							_lockoutUntilUtc = utcUntil > maxUntil ? maxUntil : utcUntil;
							_failedAttempts = 0;
						}
						else
						{
							_lockoutUntilUtc = null;
							_failedAttempts = 0;
							SaveLockoutStateLocked();
						}
					}
					else
					{
						_failedAttempts = Math.Max(0, state.FailedAttempts);
					}
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"Failed to load lockout state: {ex.Message}");
				}
			}
		}

		private void SaveLockoutStateLocked()
		{
			try
			{
				string path = ConfigManager.GetLockoutFilePath();
				if (_failedAttempts == 0 && !_lockoutUntilUtc.HasValue)
				{
					if (File.Exists(path))
						File.Delete(path);
					return;
				}

				var state = new LockoutState
				{
					FailedAttempts = _failedAttempts,
					LockoutUntilUtc = _lockoutUntilUtc
				};

				string json = JsonSerializer.Serialize(state, ConfigManager.JsonOptions);
				string tempPath = path + ".tmp";
				File.WriteAllText(tempPath, json);
				File.Move(tempPath, path, overwrite: true);
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to save lockout state: {ex.Message}");
			}
		}

		private int GetRemainingLockoutSeconds(LockerConfig config)
		{
			if (!config.EnableFailedAttemptLockout)
				return 0;

			lock (_lockoutLock)
			{
				if (!_lockoutUntilUtc.HasValue)
					return 0;

				TimeSpan remaining = _lockoutUntilUtc.Value - DateTime.UtcNow;
				if (remaining > TimeSpan.Zero)
					return (int)Math.Ceiling(remaining.TotalSeconds);

				_lockoutUntilUtc = null;
				_failedAttempts = 0;
				SaveLockoutStateLocked();
				return 0;
			}
		}

		private (bool LockedOut, int Value) RecordFailedAttempt(LockerConfig config, string context)
		{
			if (!config.EnableFailedAttemptLockout)
				return (false, -1);

			lock (_lockoutLock)
			{
				if (_lockoutUntilUtc.HasValue)
				{
					TimeSpan existing = _lockoutUntilUtc.Value - DateTime.UtcNow;
					if (existing > TimeSpan.Zero)
						return (true, (int)Math.Ceiling(existing.TotalSeconds));

					_lockoutUntilUtc = null;
					_failedAttempts = 0;
				}

				int maxAttempts = Math.Clamp(config.MaxFailedAttempts, 3, 20);
				int durationMinutes = Math.Clamp(config.LockoutDurationMinutes, 1, 60);

				_failedAttempts++;

				if (_failedAttempts >= maxAttempts)
				{
					_lockoutUntilUtc = DateTime.UtcNow.AddMinutes(durationMinutes);
					_failedAttempts = 0;
					SaveLockoutStateLocked();

					_logger.LogWarning($"Lockout triggered for {durationMinutes}m after {maxAttempts} failed attempts ({context}).");
					if (config.EnableLogging)
					{
						LogManager.WriteLog("LOCKOUT", context, $"Locked out for {durationMinutes}m after {maxAttempts} failed attempts.");
					}

					return (true, durationMinutes * 60);
				}

				SaveLockoutStateLocked();
				return (false, maxAttempts - _failedAttempts);
			}
		}

		private void ResetLockoutState()
		{
			lock (_lockoutLock)
			{
				if (_failedAttempts == 0 && !_lockoutUntilUtc.HasValue)
					return;

				_failedAttempts = 0;
				_lockoutUntilUtc = null;
				SaveLockoutStateLocked();
			}
		}
	}
}