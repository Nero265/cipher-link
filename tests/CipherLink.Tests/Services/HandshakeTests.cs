using System.Net;
using System.Net.Sockets;
using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Core.Registry;
using CipherLink.Network;
using CipherLink.Protocol;
using CipherLink.Services;

namespace CipherLink.Tests.Services
{
    public class HandshakeTests
    {
        private static async Task<(FrameConnection A, FrameConnection B)> ConnectedPairAsync()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
            var server = await listener.AcceptTcpClientAsync();

            return (new FrameConnection(client.GetStream(), () => new Blake256()),
                    new FrameConnection(server.GetStream(), () => new Blake256()));
        }

        [Fact]
        public async Task BothSides_GetSameKeys()
        {
            var (a, b) = await ConnectedPairAsync();
            await using var _ = a;
            await using var __ = b;

            Session[] sessions = await Task.WhenAll(
                Handshake.PerformAsync(a, "Ana"), Handshake.PerformAsync(b, "Bojan"));

            var cipher = CipherRegistryFactory.CreateDefault().Get("XTEA-OFB");
            Assert.Equal("Bojan", sessions[0].PeerName);
            Assert.Equal("Ana", sessions[1].PeerName);
            Assert.Equal(sessions[0].Keys.KeyFor(cipher), sessions[1].Keys.KeyFor(cipher));
        }

        [Fact]
        public async Task SilentPeer_TimesOut()
        {
            var (a, b) = await ConnectedPairAsync();
            await using var _ = a;
            await using var __ = b;

            var error = await Assert.ThrowsAsync<HandshakeException>(
                () => Handshake.PerformAsync(a, "Ana", TimeSpan.FromMilliseconds(500)));

            Assert.Equal("Handshake timed out.", error.Message);
        }

        [Fact]
        public async Task WrongFirstFrame_IsRejected()
        {
            var (a, b) = await ConnectedPairAsync();
            await using var _ = a;
            await using var __ = b;

            await b.SendAsync(
                new MessageHeader(MessageType.FswStart, "Bojan", DateTimeOffset.Now, 0), new MemoryStream());

            await Assert.ThrowsAsync<HandshakeException>(() => Handshake.PerformAsync(a, "Ana"));
        }
    }
}