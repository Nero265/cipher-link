using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Abstractions
{
    // xor (A5/1). stanje napreduje sa svakim pozivoom, pa se moze zvati nad delovima fajla
    public interface IStreamCipher
    {
        void Process(ReadOnlySpan<byte> input, Span<byte> output);
    }
}
