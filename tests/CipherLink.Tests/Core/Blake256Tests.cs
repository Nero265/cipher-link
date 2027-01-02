using CipherLink.Core.Algorithms.Hashing;

namespace CipherLink.Tests.Core;

public class Blake256Tests
{
    [Theory]
    [InlineData(0, "716F6E863F744B9AC22C97EC7B76EA5F5908BC5B2F67C61510BFC4751384EA7A")]
    [InlineData(1, "0CE8D4EF4DD7CD8D62DFDED9D4EDB0A774AE6A41929A74DA23109E8F11139C87")]
    [InlineData(72, "D419BAD32D504FB7D44D460C42C5593FE544FA4C135DEC31E21BD9ABDCC22D41")]
    public void ZeroBytes_KnownVectors(int length, string expected) =>
        Assert.Equal(expected, Hash(new byte[length]));

    // padding boundaries; input is 00 01 02 ...
    [Theory]
    [InlineData(55, "D7EC78BC615D99E41D371CF6401449969144B5F789BDE014A9AEAFD8987257F2")]
    [InlineData(56, "26CA422697C9FABC642129B1A5669BE07FB0A3C31F14F1C7859E048AD5958E44")]
    [InlineData(64, "4432B2C1E983B0C326583516920F3949C2ACF5D85A99353601228CAB40C867BC")]
    public void PaddingBoundaries(int length, string expected) =>
        Assert.Equal(expected, Hash(Sequence(length)));

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(64)]
    [InlineData(100)]
    public void Chunked_EqualsWhole(int chunk)
    {
        var data = Sequence(1000);
        var hash = new Blake256();

        for (int i = 0; i < data.Length; i += chunk)
            hash.Update(data.AsSpan(i, Math.Min(chunk, data.Length - i)));

        Assert.Equal(Hash(data), Convert.ToHexString(hash.Finish()));
    }

    [Fact]
    public void Finish_ResetsState()
    {
        var hash = new Blake256();
        hash.Update(Sequence(100));
        hash.Finish();

        Assert.Equal(Hash([]), Convert.ToHexString(hash.Finish()));
    }

    private static byte[] Sequence(int length) =>
        Enumerable.Range(0, length).Select(i => (byte)i).ToArray();

    private static string Hash(byte[] data)
    {
        var hash = new Blake256();
        hash.Update(data);
        return Convert.ToHexString(hash.Finish());
    }
}