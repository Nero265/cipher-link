using CipherLink.Core.Algorithms.BlockCiphers;

namespace CipherLink.Tests.Core;

public class XteaCipherTests
{
    private const string Key = "000102030405060708090A0B0C0D0E0F";
    private const string ZeroKey = "00000000000000000000000000000000";

    [Theory]
    [InlineData(Key, "4142434445464748", "497DF3D072612CB5")]
    [InlineData(Key, "4141414141414141", "E78F2D13744341D8")]
    [InlineData(ZeroKey, "4142434445464748", "A0390589F8B8EFA5")]
    [InlineData(ZeroKey, "4141414141414141", "ED23375A821A8C2D")]
    public void KnownVectors_EncryptAndDecrypt(string key, string plain, string cipher)
    {
        var xtea = new XteaCipher(Convert.FromHexString(key));
        var block = new byte[8];

        xtea.EncryptBlock(Convert.FromHexString(plain), block);
        Assert.Equal(cipher, Convert.ToHexString(block));

        xtea.DecryptBlock(Convert.FromHexString(cipher), block);
        Assert.Equal(plain, Convert.ToHexString(block));
    }

    [Fact]
    public void WrongKeyLength_Throws() =>
        Assert.Throws<ArgumentException>(() => new XteaCipher(new byte[8]));
}