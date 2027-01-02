using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace CipherLink.Core.KeyExchange
{
    /// <summary>
    /// Diffie-Hellman over the 2048-bit MODP group 14 (RFC 3526), g = 2.
    /// </summary>
    public sealed class DiffieHellman
    {
        public const int PublicKeySize = 256;
        private const int PrivateKeySize = 32;
        private static readonly BigInteger G = 2;

        // leading "0" keeps the number positive when parsed as hex
        private static readonly BigInteger P = BigInteger.Parse("0" +
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
            NumberStyles.HexNumber);

        private readonly BigInteger _private;

        public DiffieHellman() : this(RandomNumberGenerator.GetBytes(PrivateKeySize)) { }

        internal DiffieHellman(byte[] privateKey)
        {
            _private = new BigInteger(privateKey, isUnsigned: true, isBigEndian: true);
            PublicKey = ToFixedBytes(BigInteger.ModPow(G, _private, P));
        }

        public byte[] PublicKey { get; }

        public byte[] ComputeSharedSecret(ReadOnlySpan<byte> peerPublicKey)
        {
            if (peerPublicKey.Length != PublicKeySize)
                throw new ArgumentException($"Public key must be {PublicKeySize} bytes.", nameof(peerPublicKey));

            var y = new BigInteger(peerPublicKey, isUnsigned: true, isBigEndian: true);
            if (y <= 1 || y >= P - 1)
                throw new ArgumentException("Invalid public key.", nameof(peerPublicKey));

            return ToFixedBytes(BigInteger.ModPow(y, _private, P));
        }

        // big-endian, padded with zeros on the left
        private static byte[] ToFixedBytes(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var result = new byte[PublicKeySize];
            bytes.CopyTo(result, PublicKeySize - bytes.Length);
            return result;
        }
    }
}