using System;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// One request line / one reply line over a named pipe, raw bytes.
    /// A StreamReader+StreamWriter pair on the same pipe loses the
    /// reply when the server closes its end right after answering
    /// (ObjectDisposedException "Cannot access a closed pipe") —
    /// that broke remote lock/unlock and the local password prompt.
    /// Every pipe client must go through here.
    /// </summary>
    public static class PipeLineClient
    {
        public static async Task<string?> SendAsync(
            NamedPipeClientStream client, string request,
            CancellationToken cancellationToken = default)
        {
            byte[] payload = Encoding.UTF8.GetBytes(request + "\n");
            await client.WriteAsync(payload, cancellationToken);
            await client.FlushAsync(cancellationToken);

            var buffer = new byte[4096];
            var reply = new StringBuilder();
            while (true)
            {
                int read = await client.ReadAsync(buffer, cancellationToken);
                if (read == 0) break;
                reply.Append(Encoding.UTF8.GetString(buffer, 0, read));
                if (reply.ToString().Contains('\n')) break;
                if (reply.Length > 1_000_000) break;
            }
            string line = reply.ToString().Split('\n')[0].TrimEnd('\r');
            return line.Length == 0 ? null : line;
        }
    }
}
