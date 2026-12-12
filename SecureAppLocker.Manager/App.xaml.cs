using System;
using System.IO;
using System.IO.Pipes;
using Microsoft.UI.Xaml;

namespace SecureAppLocker.Manager
{
	public partial class App : Application
	{
		private MainWindow? _mainWindow;
		// Held for the process lifetime. The activation pipe alone
		// could be squatted by another process, making Manager exit
		// believing an instance already exists.
		private static System.Threading.Mutex? _instanceMutex;

		public App()
		{
			this.InitializeComponent();
		}

		protected override void OnLaunched(LaunchActivatedEventArgs args)
		{
			base.OnLaunched(args);

			_instanceMutex = new System.Threading.Mutex(
				true, "Local\\SecureAppLockerManager", out bool createdNew);
			if (!createdNew)
			{
				TryActivateExistingInstance();
				Environment.Exit(0);
				return;
			}

			_mainWindow = new MainWindow();
			_mainWindow.Activate();
		}

		private static bool TryActivateExistingInstance()
		{
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_ManagerPipe", PipeDirection.Out);
				client.Connect(150);
				using var writer = new StreamWriter(client) { AutoFlush = true };
				writer.WriteLine("ACTIVATE");
				return true;
			}
			catch
			{
				return false;
			}
		}
	}
}