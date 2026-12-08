using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Abstractions
{
    //rezim rada nad IBlockcipherom. inicijalizovani vektor se prosledjuje u konstruktoru
    //moze se zvati vise puta nad uzastopnimd elovima podataka
    public interface IBlockMode
    {
        void Encrypt(ReadOnlySpan<byte> input, Span<byte> output);
        void Decrypt(ReadOnlySpan<byte> input, Span<byte> output);
    }
}
