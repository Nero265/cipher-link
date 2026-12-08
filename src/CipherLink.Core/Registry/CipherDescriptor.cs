using CipherLink.Core.Abstractions;
using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Registry
{
    public sealed record CipherDescriptor(
        string Name,
        int keySize, //kolko bajtova
        int IvSize, // 0 ako sifra ne koristi IV
        Func<byte[], byte[], ICipher> Create); // par (key, iv) => cipher
}
