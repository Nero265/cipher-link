using CipherLink.Core.Algorithms.StreamCiphers;

namespace CipherLink.Tests.Core;

public class A51KeystreamTests
{
    private static readonly byte[] Key =
        { 0x12, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };

    private const uint Frame = 0x134;

    private static readonly byte[] GoodAtoB =
        { 0x53, 0x4E, 0xAA, 0x58, 0x2F, 0xE8, 0x15, 0x1A,
          0xB6, 0xE1, 0x85, 0x5A, 0x72, 0x8C, 0x00 };

    private static readonly byte[] GoodBtoA =
        { 0x24, 0xFD, 0x35, 0xA3, 0x5D, 0x5F, 0xB6, 0x52,
          0x6D, 0x32, 0xF9, 0x06, 0xDF, 0x1A, 0xC0 };

    [Fact]
    public void Keystream_MatchesReferenceTestVector()
    {
        var ks = new A51Keystream(Key, Frame);

        byte[] aToB = ReadBits(ks, 114);
        byte[] bToA = ReadBits(ks, 114);

        Assert.Equal(GoodAtoB, aToB);
        Assert.Equal(GoodBtoA, bToA);
    }

    // Packs bits MSB first, same as the reference run() function.
    private static byte[] ReadBits(A51Keystream ks, int count)
    {
        var buffer = new byte[(count + 7) / 8];
        for (int i = 0; i < count; i++)
            buffer[i / 8] |= (byte)(ks.NextBit() << (7 - (i & 7)));
        return buffer;
    }
}