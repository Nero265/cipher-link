using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Core.KeyExchange;
using CipherLink.Core.Registry;

namespace CipherLink.Tests.Core;

public class KeyExchangeTests
{
    [Fact]
    public void BothSides_GetSameSecret()
    {
        var a = new DiffieHellman();
        var b = new DiffieHellman();

        Assert.Equal(a.ComputeSharedSecret(b.PublicKey), b.ComputeSharedSecret(a.PublicKey));
        Assert.Equal(DiffieHellman.PublicKeySize, a.PublicKey.Length);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void TrivialPublicKey_Throws(byte value)
    {
        var key = new byte[DiffieHellman.PublicKeySize];
        key[^1] = value;

        Assert.Throws<ArgumentException>(() => new DiffieHellman().ComputeSharedSecret(key));
    }

    [Fact]
    public void Keys_AreSlicesOfHash()
    {
        var secret = new byte[DiffieHellman.PublicKeySize];
        var hash = new Blake256();
        hash.Update(secret);
        byte[] k = hash.Finish();

        var keys = SessionKeys.Derive(secret);
        var registry = CipherRegistryFactory.CreateDefault();

        Assert.Equal(k[..16], keys.KeyFor(registry.Get("XTEA-OFB")));
        Assert.Equal(k[16..24], keys.KeyFor(registry.Get("A5/1")));
    }
}