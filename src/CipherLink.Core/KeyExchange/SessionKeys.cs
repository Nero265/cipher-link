using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Core.Registry;

namespace CipherLink.Core.KeyExchange
{
    public sealed class SessionKeys
    {
        private readonly byte[] _material;

        private SessionKeys(byte[] material) => _material = material;

        public static SessionKeys Derive(ReadOnlySpan<byte> sharedSecret)
        {
            var hash = new Blake256();
            hash.Update(sharedSecret);
            return new SessionKeys(hash.Finish());
        }

        public byte[] KeyFor(CipherDescriptor cipher) =>
            _material.AsSpan(cipher.KeyOffset, cipher.KeySize).ToArray();
    }
}