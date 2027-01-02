using CipherLink.Core.Algorithms.BlockCiphers;
using CipherLink.Core.Algorithms.Modes;
using CipherLink.Core.Registry;

namespace CipherLink.Tests.Core;

public class OfbModeTests
{
    private static readonly byte[] Key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
    private static readonly byte[] Iv = Convert.FromHexString("0001020304050607");
    private static readonly byte[] Plain = "ABCDEFGHIJKLMNOPQRST"u8.ToArray();
    private const string Expected = "BE876E54E5564643E54AFDFE9088818069378639";

    private static OfbMode Create() => new(new XteaCipher(Key), Iv);

    [Fact]
    public void KnownVector_EncryptAndDecrypt()
    {
        var encrypted = new byte[Plain.Length];
        Create().Encrypt(Plain, encrypted);
        Assert.Equal(Expected, Convert.ToHexString(encrypted));

        var decrypted = new byte[Plain.Length];
        Create().Decrypt(encrypted, decrypted);
        Assert.Equal(Plain, decrypted);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(8)]
    [InlineData(13)]
    public void ChunkedProcessing_MatchesOneShot(int chunk)
    {
        var mode = Create();
        var output = new byte[Plain.Length];
        for (int i = 0; i < Plain.Length; i += chunk)
        {
            int n = Math.Min(chunk, Plain.Length - i);
            mode.Encrypt(Plain.AsSpan(i, n), output.AsSpan(i, n));
        }

        Assert.Equal(Expected, Convert.ToHexString(output));
    }

    [Fact]
    public void WrongIvLength_Throws() =>
        Assert.Throws<ArgumentException>(() => new OfbMode(new XteaCipher(Key), new byte[3]));

    [Fact]
    public void Registry_XteaOfb_EncryptsStream()
    {
        var cipher = CipherRegistryFactory.CreateDefault().Get("XTEA-OFB").Create(Key, Iv);
        var output = new MemoryStream();

        cipher.Encrypt(new MemoryStream(Plain), output);

        Assert.Equal(Expected, Convert.ToHexString(output.ToArray()));
    }
}