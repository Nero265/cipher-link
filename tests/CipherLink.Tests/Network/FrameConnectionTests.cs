using System.Net;
using System.Net.Sockets;
using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Network;
using CipherLink.Protocol;

namespace CipherLink.Tests.Network
{
    public class FrameConnectionTests
    {
        private static FrameConnection Create(Stream stream) => new(stream, () => new Blake256());

        private static MessageHeader Header(int size) =>
    new(MessageType.Text, "Nenad", DateTimeOffset.UtcNow, size, "XTEA-OFB", Iv: "AAECAwQFBgc=");

        [Fact]
        public async Task SendThenReceive_ReturnsSameFrames()
        {
            var wire = new MemoryStream();
            var sender = Create(wire);
            await sender.SendAsync(Header(3), new MemoryStream([1, 2, 3]));
            await sender.SendAsync(Header(0), new MemoryStream());
            wire.Position = 0;
            var receiver = Create(wire);

            var first = new MemoryStream();
            var a = await receiver.ReceiveAsync(_ => first);
            var b = await receiver.ReceiveAsync(_ => new MemoryStream());

            Assert.True(a.IsIntact);
            Assert.True(b.IsIntact);
            Assert.Equal([1, 2, 3], first.ToArray());
        }

        [Fact]
        public async Task CorruptedPayload_IsNotIntact()
        {
            var wire = new MemoryStream();
            await Create(wire).SendAsync(Header(3), new MemoryStream([1, 2, 3]));
            byte[] bytes = wire.ToArray();
            bytes[^34] ^= 1; // last payload byte: 1 B hash length + 32 B hash follow

            var frame = await Create(new MemoryStream(bytes)).ReceiveAsync(_ => new MemoryStream());

            Assert.False(frame.IsIntact);
        }

        [Fact]
        public async Task StalledPeer_TimesOut()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
            using var peer = await listener.AcceptTcpClientAsync();
            await using var connection = new FrameConnection(
                peer.GetStream(), () => new Blake256(), TimeSpan.FromMilliseconds(200));

            // header announces 10 bytes, but they never arrive
            await FrameWriter.WriteHeaderAsync(client.GetStream(), Header(10));

            await Assert.ThrowsAsync<TimeoutException>(
                () => connection.ReceiveAsync(_ => new MemoryStream()));
        }

        [Fact]
        public async Task ShortPayload_ClosesConnection()
        {
            var wire = new MemoryStream();

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => Create(wire).SendAsync(Header(5), new MemoryStream([1])));

            Assert.False(wire.CanWrite);
        }
    }
}
