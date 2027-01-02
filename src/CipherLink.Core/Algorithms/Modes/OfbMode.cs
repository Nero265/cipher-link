using CipherLink.Core.Abstractions;
using System.Diagnostics;

namespace CipherLink.Core.Algorithms.Modes
{
    /// <summary>
    /// Output Feedback mode: O1 = E(iv), Oi = E(O(i-1)), Ci = Pi XOR Oi.
    /// One instance = one message: the keystream advances on every call.
    /// </summary>
    public sealed class OfbMode : IBlockMode
    {

        private readonly IBlockCipher _cipher;
        private readonly byte[] _register; // last keystream block (the IV at the start)
        private int _used; // bytes of _register already consumed

        public OfbMode(IBlockCipher cipher, byte[] iv)
        {
            ArgumentNullException.ThrowIfNull(cipher);
            ArgumentNullException.ThrowIfNull(iv);
            if (iv.Length != cipher.BlockSize)
                throw new ArgumentException($"IV must be {cipher.BlockSize} bytes.", nameof(iv));

            _cipher = cipher;
            _register = (byte[])iv.Clone();
            _used = _register.Length;
        }

        public void Decrypt(ReadOnlySpan<byte> input, Span<byte> output) => Process(input, output);

        public void Encrypt(ReadOnlySpan<byte> input, Span<byte> output) => Process(input, output);
        
        private void Process(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (output.Length < input.Length)
                throw new ArgumentException("Output buffer is too small.", nameof(output));

            for (int i = 0; i < input.Length; i++)
            {
                if (_used == _register.Length)
                {
                    _cipher.EncryptBlock(_register, _register);
                    _used = 0;
                }

                output[i] = (byte)(input[i] ^ _register[_used++]);
            }
        }
    }
}
