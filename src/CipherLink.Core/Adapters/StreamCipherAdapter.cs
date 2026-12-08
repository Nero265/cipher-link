using CipherLink.Core.Abstractions;

namespace CipherLink.Core.Adapters
{
    public sealed class StreamCipherAdapter(IStreamCipher cipher) : ICipher
    {
        // XOR je simetrican ===> ista operacija je i za dekripciju
        public void Decrypt(Stream input, Stream output) =>
            StreamPump.Run(input, output, cipher.Process);

        public void Encrypt(Stream input, Stream output) =>
            StreamPump.Run(input, output, cipher.Process);
    }
}
