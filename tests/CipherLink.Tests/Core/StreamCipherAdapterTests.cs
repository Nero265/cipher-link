using CipherLink.Core.Abstractions;
using CipherLink.Core.Adapters;
using Xunit;

namespace CipherLink.Tests.Core;

public class StreamCipherAdapterTests
{
    // Keystream[i] = (byte)(i + 1); pamti poziciju između poziva.
    private sealed class CounterCipher : IStreamCipher
    {
        private long _pos;

        public void Process(ReadOnlySpan<byte> input, Span<byte> output)
        {
            for (int i = 0; i < input.Length; i++)
                output[i] = (byte)(input[i] ^ (byte)(++_pos));
        }
    }

    // Stream koji vraća najviše 1 bajt po Read-u (simulira spor mrežni stream).
    private sealed class OneByteStream(byte[] data) : MemoryStream(data)
    {
        public override int Read(byte[] buffer, int offset, int count) =>
            base.Read(buffer, offset, Math.Min(count, 1));
    }

    private static byte[] Run(Action<Stream, Stream> op, Stream input)
    {
        var output = new MemoryStream();
        op(input, output);
        return output.ToArray();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(70_000)] // više od jednog dela (64 KB)
    public void RoundTrip_RestoresOriginal(int length)
    {
        var plain = new byte[length];
        new Random(42).NextBytes(plain);

        // Nova instanca za svaki smer, jer šifra pamti stanje.
        var enc = new StreamCipherAdapter(new CounterCipher());
        var dec = new StreamCipherAdapter(new CounterCipher());

        var cipher = Run(enc.Encrypt, new MemoryStream(plain));
        var restored = Run(dec.Decrypt, new MemoryStream(cipher));

        Assert.Equal(plain, restored);
        Assert.Equal(plain.Length, cipher.Length);
    }

    [Fact]
    public void Result_DoesNotDependOnHowStreamSplitsReads()
    {
        var plain = new byte[1000];
        new Random(1).NextBytes(plain);

        var whole = Run(new StreamCipherAdapter(new CounterCipher()).Encrypt,
                        new MemoryStream(plain));
        var byteByByte = Run(new StreamCipherAdapter(new CounterCipher()).Encrypt,
                             new OneByteStream(plain));

        Assert.Equal(whole, byteByByte);
    }
}