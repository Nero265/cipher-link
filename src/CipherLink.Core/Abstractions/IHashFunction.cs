using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Abstractions
{
    public interface IHashFunction
    {
        string Name { get; }
        int HashSize { get; }
        void Update(ReadOnlySpan<byte> data);
        byte[] Finish(); //razlika od destruktora
        void Reset();
    }
}
