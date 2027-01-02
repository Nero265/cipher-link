using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Protocol;

namespace CipherLink.Tests
{
    public class PayloadTransferTests
    {
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(64 * 1024)]
        [InlineData(200_000)]
        public async Task Copy_CopiesExactLengthAndHashes(int size)
        {
            var data = new byte[size + 10]; // 10 extra bytes that must stay unread
            Random.Shared.NextBytes(data);
            using var source = new MemoryStream(data);
            using var destination = new MemoryStream();

            var result = await PayloadTransfer.CopyAsync(source, destination, size, new Blake256());

            var expected = new Blake256();
            expected.Update(data.AsSpan(0, size));
            Assert.Equal(expected.Finish(), result);
            Assert.Equal(data[..size], destination.ToArray());
            Assert.Equal(size, source.Position);
        }

        [Fact]
        public async Task Copy_TruncatedSource_Throws()
        {
            using var source = new MemoryStream(new byte[10]);

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => PayloadTransfer.CopyAsync(source, Stream.Null, 11, new Blake256()));
        }
    }
}
