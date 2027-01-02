using CipherLink.Core.Abstractions;
using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Registry
{
    public sealed record CipherDescriptor(
        string Name,
        int KeySize,
        int KeyOffset, // od kog bajta u K pocinje kljuc
        int IvSize,
        Func<byte[], byte[], ICipher> Create); // par (key, iv) => cipher
}
