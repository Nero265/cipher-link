using CipherLink.Core.Abstractions;
using System.Buffers.Binary;
using System.Numerics;

namespace CipherLink.Core.Algorithms.Hashing
{
    /// <summary>
    /// BLAKE-256 (SHA-3 final round version, 14 rounds, zero salt).
    /// Reference: https://www.aumasson.jp/blake/blake.pdf
    /// </summary>
    public sealed class Blake256 : IHashFunction
    {
        public const string AlgorithmName = "BLAKE-256";
        private const int BlockBytes = 64;
        private const int DigestBytes = 32;
        private const int Rounds = 14;
        private const int LengthOffset = BlockBytes - 8;

        private static readonly uint[] InitialState =
        [
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
        ];

        // Cifre PI broja - tzv. nothing up my sleeve brojevi
        private static readonly uint[] C =
        [
            0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
            0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
            0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
            0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917
        ];


        // kojim redom se reci bloka m ubacuju u kompresiju
        // Videti poglavlje 5.1 Permutations
        private static readonly byte[][] Sigma =
        [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
            [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
            [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
            [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
            [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
            [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
            [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
            [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
            [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
        ];

        private readonly uint[] _h = new uint[8];
        private readonly byte[] _buffer = new byte[BlockBytes];
        private int _buffered; //bytes waiting in _buffer
        private ulong _compressedBits;

        public Blake256() => Reset();

        public string Name => AlgorithmName;
        public int HashSize => DigestBytes;

        public void Update(ReadOnlySpan<byte> data)
        {
            while (!data.IsEmpty)
            {
                int take = Math.Min(BlockBytes - _buffered, data.Length);
                data[..take].CopyTo(_buffer.AsSpan(_buffered));
                _buffered += take;
                data = data[take..];

                if (_buffered == BlockBytes)
                {
                    _compressedBits += BlockBytes * 8;
                    Compress(_buffer, _compressedBits);
                    _buffered = 0;
                }
            }
        }

        /// <summary>Pads, returns the digest and resets the instance.</summary>
        public byte[] Finish()
        {
            ulong totalBits = _compressedBits + (ulong)_buffered * 8;
            // a block without any message bits uses counter 0
            ulong counter = _buffered == 0 ? 0 : totalBits;

            Span<byte> block = stackalloc byte[BlockBytes];
            block.Clear();
            _buffer.AsSpan(0, _buffered).CopyTo(block);
            block[_buffered] = 0x80;

            if (_buffered >= LengthOffset) // no room for the length: one extra block
            {
                Compress(block, counter);
                block.Clear();
                counter = 0;
            }

            block[LengthOffset - 1] |= 0x01;
            BinaryPrimitives.WriteUInt64BigEndian(block[LengthOffset..], totalBits);
            Compress(block, counter);

            var digest = new byte[DigestBytes];
            for (int i = 0; i < _h.Length; i++)
                BinaryPrimitives.WriteUInt32BigEndian(digest.AsSpan(i * 4), _h[i]);

            Reset();
            return digest;
        }

        public void Reset()
        {
            InitialState.CopyTo(_h, 0);
            Array.Clear(_buffer);
            _buffered = 0;
            _compressedBits = 0;
        }

        private void Compress(ReadOnlySpan<byte> block, ulong counter)
        {
            Span<uint> m = stackalloc uint[16];
            for (int i = 0; i < m.Length; i++)
                m[i] = BinaryPrimitives.ReadUInt32BigEndian(block[(i * 4)..]);

            uint t0 = (uint)counter;
            uint t1 = (uint)(counter >> 32);

            // salt is zero, so v[8..11] are just the constants
            Span<uint> v =
            [
                _h[0], _h[1], _h[2], _h[3],
                _h[4], _h[5], _h[6], _h[7],
                C[0], C[1], C[2], C[3],
                t0 ^ C[4], t0 ^ C[5], t1 ^ C[6], t1 ^ C[7]
            ];

            for (int r = 0; r < Rounds; r++)
            {
                byte[] s = Sigma[r % Sigma.Length];

                // columns
                G(v, m, s, 0, 0, 4, 8, 12);
                G(v, m, s, 1, 1, 5, 9, 13);
                G(v, m, s, 2, 2, 6, 10, 14);
                G(v, m, s, 3, 3, 7, 11, 15);
                // diagonals
                G(v, m, s, 4, 0, 5, 10, 15);
                G(v, m, s, 5, 1, 6, 11, 12);
                G(v, m, s, 6, 2, 7, 8, 13);
                G(v, m, s, 7, 3, 4, 9, 14);
            }

            for (int i = 0; i < _h.Length; i++)
                _h[i] ^= v[i] ^ v[i + 8];
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
        private static void G(Span<uint> v, ReadOnlySpan<uint> m, byte[] s, int i,
                              int a, int b, int c, int d)
        {
            int x = s[2 * i];
            int y = s[2 * i + 1];

            v[a] += v[b] + (m[x] ^ C[y]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] += v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 12);

            v[a] += v[b] + (m[y] ^ C[x]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 8);
            v[c] += v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 7);
        }
    }
}
