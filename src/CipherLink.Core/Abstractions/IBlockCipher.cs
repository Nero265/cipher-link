using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Abstractions
{
    // XTEA; kljuc se prosledjuje u konstruktoru
    public interface IBlockCipher
    {
        int BlockSize { get; }
        void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
        void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    }
}
