using CipherLink.Core.Abstractions;
using System.Buffers.Binary;

namespace CipherLink.Core.Algorithms.BlockCiphers
{
    /// <summary>
    /// XTEA (Needham/Wheeler): 64-bit block, 128-bit key, 32 cycles.
    /// Words are read and written big-endian.
    /// Reference: https://www.movable-type.co.uk/scripts/xtea.pdf
    /// </summary>
    public sealed class XteaCipher : IBlockCipher
    {
        public const int KeySize = 16;
        public const int BlockBytes = 8;
        private const int Cycles = 32;
        private const uint Delta = 0x9E3779B9;

        private readonly uint[] _key = new uint[4];

        public XteaCipher(byte[] key)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (key.Length != KeySize)
                throw new ArgumentException($"XTEA key must be {KeySize} bytes.", nameof(key));

            for (int i = 0; i < _key.Length; i++)
                _key[i] = BinaryPrimitives.ReadUInt32BigEndian(key.AsSpan(i * 4));
        }

        public int BlockSize => BlockBytes;

        // Kljuc ima 4 reci, sa indeksima 0..3
        // & 3 zadrzava poseldnja dva bita broja, i dobijemo neka od ta cetiri indeksa
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            uint v0 = BinaryPrimitives.ReadUInt32BigEndian(input);
            uint v1 = BinaryPrimitives.ReadUInt32BigEndian(input[4..]);
            uint sum = 0;

            for (int i = 0; i < Cycles; i++)
            {
                v0 += Mix(v1) ^ (sum + _key[sum & 3]);
                sum += Delta;
                v1 += Mix(v0) ^ (sum + _key[(sum >> 11) & 3]);
            }

            Write(output, v0, v1);
        }


        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            uint v0 = BinaryPrimitives.ReadUInt32BigEndian(input);
            uint v1 = BinaryPrimitives.ReadUInt32BigEndian(input[4..]);
            uint sum = unchecked(Delta * Cycles);

            for (int i = 0; i < Cycles; i++)
            {
                v1 -= Mix(v0) ^ (sum + _key[(sum >> 11) & 3]);
                sum -= Delta;
                v0 -= Mix(v1) ^ (sum + _key[sum & 3]);
            }

            Write(output, v0, v1);
        }
        private static uint Mix(uint v) => ((v << 4) ^ (v >> 5)) + v;

        private static void Write(Span<byte> output, uint v0, uint v1)
        {
            BinaryPrimitives.WriteUInt32BigEndian(output, v0);
            BinaryPrimitives.WriteUInt32BigEndian(output[4..], v1);
        }
    }
}
