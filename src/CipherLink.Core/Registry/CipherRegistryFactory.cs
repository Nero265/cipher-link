using CipherLink.Core.Adapters;
using CipherLink.Core.Algorithms;
using CipherLink.Core.Algorithms.BlockCiphers;
using CipherLink.Core.Algorithms.Modes;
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
                KeyOffset: 16,
                A51Cipher.IvSize,
                (key, iv) => new StreamCipherAdapter(new A51Cipher(key, iv))));

            registry.Register(new CipherDescriptor(
                "XTEA-OFB",
                XteaCipher.KeySize,
                KeyOffset: 0,
                XteaCipher.BlockBytes,
                (key, iv) => new BlockModeAdapter(new OfbMode(new XteaCipher(key), iv))));

            return registry;
        }
    }
}