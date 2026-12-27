using CipherLink.Core.Algorithms.StreamCiphers;

namespace CipherLink.Tests.Core;

public class A51CipherTests
{
    private static readonly byte[] Key = { 0x12, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    private const uint Frame = 0x134;

    private static byte[] Run(A51Cipher cipher, byte[] data)
    {
        var result = new byte[data.Length];
        cipher.Process(data, result);
        return result;
    }

    [Fact]
    public void EncryptingZeros_GivesReferenceKeystream()
    {
        // XOR with zeros exposes the keystream: first 14 bytes of the A->B vector.
        byte[] expected = { 0x53, 0x4E, 0xAA, 0x58, 0x2F, 0xE8, 0x15,
                            0x1A, 0xB6, 0xE1, 0x85, 0x5A, 0x72, 0x8C };

        var actual = Run(new A51Cipher(Key, Frame), new byte[14]);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void RoundTrip_RestoresOriginal()
    {
        var plain = System.Text.Encoding.UTF8.GetBytes("Zdravo, šđčćž ШЂЧЋЖ!");

        var encrypted = Run(new A51Cipher(Key, Frame), plain);
        var decrypted = Run(new A51Cipher(Key, Frame), encrypted);

        Assert.NotEqual(plain, encrypted);
        Assert.Equal(plain, decrypted);
    }

    [Fact]
    public void EmptyInput_ProducesEmptyOutput()
    {
        Assert.Empty(Run(new A51Cipher(Key, Frame), Array.Empty<byte>()));
    }

    [Fact]
    public void ChunkedInput_EqualsWholeInput()
    {
        var data = Enumerable.Range(0, 100).Select(i => (byte)i).ToArray();
        var whole = Run(new A51Cipher(Key, Frame), data);

        var chunked = new byte[data.Length];
        var cipher = new A51Cipher(Key, Frame);
        for (int pos = 0; pos < data.Length; pos += 3)
        {
            int len = Math.Min(3, data.Length - pos);
            cipher.Process(data.AsSpan(pos, len), chunked.AsSpan(pos, len));
        }

        Assert.Equal(whole, chunked);
    }

    [Fact]
    public void DifferentFrame_ProducesDifferentOutput()
    {
        var data = new byte[32];
        Assert.NotEqual(
            Run(new A51Cipher(Key, 1), data),
            Run(new A51Cipher(Key, 2), data));
    }

    [Fact]
    public void InvalidArguments_Throw()
    {
        Assert.Throws<ArgumentException>(() => new A51Cipher(new byte[7], 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new A51Cipher(Key, A51Cipher.MaxFrame + 1));
    }
}