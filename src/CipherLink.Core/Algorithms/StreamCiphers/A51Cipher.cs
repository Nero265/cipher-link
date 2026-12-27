using CipherLink.Core.Abstractions;

/// <summary>
/// A5/1 as a byte-oriented stream cipher. One instance = one message:
/// the keystream advances on every call, so create a new instance
/// (same key and frame) for decryption.
/// </summary>
namespace CipherLink.Core.Algorithms.StreamCiphers
{
    public sealed class A51Cipher : IStreamCipher
    {
        public const int KeySize = 8; // 64 btis
        public const uint MaxFrame = 0x3FFFFF; // 22 bits
        public const int IvSize = 3; //22bit frame number stored in 3 bytes

        private readonly A51Keystream _keystream;

        public A51Cipher(byte[] key, uint frame)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (key.Length != KeySize)
                throw new ArgumentException($"A5/1 key must be {KeySize} bytes.", nameof(key));
            if (frame > MaxFrame)
                throw new ArgumentOutOfRangeException(nameof(frame), "A5/1 frame number is 22 bits.");

            _keystream = new A51Keystream(key, frame);
        }

        public A51Cipher(byte[] key, byte[] iv) : this(key, FrameFromIv(iv)) { }
        public void Process(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (output.Length < input.Length)
                throw new ArgumentException("Output buffer is to small.", nameof(output));

            for (int i = 0; i < input.Length; i++)
                output[i] = (byte)(input[i] ^ NextKeyStreamByte());
        }

        // MSB first packed
        private byte NextKeyStreamByte()
        {
            int b = 0;
            for (int i = 0; i < 8; i++)
                b = (b << 1) | _keystream.NextBit();
            return (byte)b;
        }

        private static uint FrameFromIv(byte[] iv)
        {
            ArgumentNullException.ThrowIfNull(iv);
            if (iv.Length != IvSize)
                throw new ArgumentException($"A5/1 IV must be {IvSize} bytes.", nameof(iv));
            return (uint)(iv[0] | (iv[1] << 8) | (iv[2] << 16)) & MaxFrame;
        }
    }
}
