using CipherLink.Core.Adapters;
using CipherLink.Core.Algorithms;
using CipherLink.Core.Algorithms.StreamCiphers;

namespace CipherLink.Core.Registry
{
    public static class CipherRegistryFactory
    {
        public static CipherRegistry CreateDefault()
        {
            var registry = new CipherRegistry();

            registry.Register(new CipherDescriptor(
                "A5/1",
                A51Cipher.KeySize,
                A51Cipher.IvSize,
                (key, iv) => new StreamCipherAdapter(new A51Cipher(key, iv))));

            // XTEA + OFB, BLAKE ... kasnije

            return registry;
        }
    }
}