using System.Net;
using System.Net.Sockets;
using CipherLink.Core.Abstractions;

namespace CipherLink.Network
{
    /// <summary>Creates a FrameConnection, either as the listening or the connecting side.</summary>
    public static class TcpConnector
    {
        public const int DefaultPort = 5000;

        public static async Task<FrameConnection> ListenAsync(
            int port, Func<IHashFunction> createHash, CancellationToken ct = default)
        {
            // one peer only: the listener is closed as soon as it connects
            using var listener = new TcpListener(IPAddress.Any, port);
            listener.Start();
            TcpClient client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            return Wrap(client, createHash);
        }

        public static async Task<FrameConnection> ConnectAsync(
            string host, int port, Func<IHashFunction> createHash, CancellationToken ct = default)
        {
            var client = new TcpClient();
            try
            {
                await client.ConnectAsync(host, port, ct).ConfigureAwait(false);
            }
            catch
            {
                client.Dispose();
                throw;
            }
            return Wrap(client, createHash);
        }

        // the stream owns the socket, so disposing the connection closes it
        private static FrameConnection Wrap(TcpClient client, Func<IHashFunction> createHash)
        {
            // detects a dead peer even while nothing is being transferred
            Socket socket = client.Client;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 30);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
            return new(client.GetStream(), createHash);
        }
    }
}
