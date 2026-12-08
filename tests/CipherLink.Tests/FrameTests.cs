using CipherLink.Protocol;
using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Tests
{
    public class FrameTests
    {
        [Fact]
        public async Task Header_RoundTrip()
        {
            var header = new MessageHeader(MessageType.File, "Nenad", DateTimeOffset.UtcNow, 1234, "XTEA-OFB", "slika.png", "AAECAwQFBgc=", "BLAKE-256");
            var ms = new MemoryStream();

            await FrameWriter.WriteHeaderAsync(ms, header);
            ms.Position = 0;
            var read = await FrameReader.ReadHeaderAsync(ms);

            Assert.Equal(header, read);
        }

        [Fact]
        public async Task BadMagic_Throws()
        {
            var ms = new MemoryStream(new byte[] { 1, 2, 3, 4, 1, 0, 0, 0, 5 });
            await Assert.ThrowsAsync<InvalidDataException>(() => FrameReader.ReadHeaderAsync(ms));
        }

        [Fact]
        public async Task OversizedHeader_Throws()
        {
            var bytes = new byte[] { (byte)'C', (byte)'L', (byte)'N', (byte)'K', 1, 0xFF, 0xFF, 0xFF, 0xFF };
            await Assert.ThrowsAsync<InvalidDataException>(
                () => FrameReader.ReadHeaderAsync(new MemoryStream(bytes)));
        }

        [Theory]
        [InlineData(1)]
        [InlineData(20)]
        [InlineData(32)]
        [InlineData(64)]
        public async Task Hash_RoundTrip_ReturnsSameBytes(int size)
        {
            var hash = new byte[size];
            Random.Shared.NextBytes(hash);

            using var ms = new MemoryStream();
            await FrameWriter.WriteHashAsync(ms, hash);
            ms.Position = 0;

            var result = await FrameReader.ReadHashAsync(ms);

            Assert.Equal(hash, result);
        }

        [Fact]
        public async Task WriteHash_WritesLengthThenHash()
        {
            var hash = new byte[] { 0xAA, 0xBB, 0xCC };

            using var ms = new MemoryStream();
            await FrameWriter.WriteHashAsync(ms, hash);

            Assert.Equal(new byte[] { 3, 0xAA, 0xBB, 0xCC }, ms.ToArray());
        }

        [Theory]
        [InlineData(0)]
        [InlineData(FrameFormat.MaxHashSize + 1)]
        public async Task WriteHash_InvalidLength_Throws(int size)
        {
            using var ms = new MemoryStream();

            await Assert.ThrowsAsync<ArgumentException>(
                () => FrameWriter.WriteHashAsync(ms, new byte[size]));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(FrameFormat.MaxHashSize + 1)]
        [InlineData(200)]
        public async Task ReadHash_InvalidLength_Throws(byte length)
        {
            using var ms = new MemoryStream(new[] { length });

            await Assert.ThrowsAsync<InvalidDataException>(
                () => FrameReader.ReadHashAsync(ms));
        }

        [Fact]
        public async Task ReadHash_TruncatedStream_Throws()
        {
            // kaže 32 bajta, a ima samo 10
            var data = new byte[1 + 10];
            data[0] = 32;
            using var ms = new MemoryStream(data);

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => FrameReader.ReadHashAsync(ms));
        }

        [Fact]
        public async Task ReadHash_EmptyStream_Throws()
        {
            using var ms = new MemoryStream();

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => FrameReader.ReadHashAsync(ms));
        }
    }
}
