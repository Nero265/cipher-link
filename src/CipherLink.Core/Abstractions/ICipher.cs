using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Abstractions
{
    public interface ICipher
    {
        void Encrypt(Stream input, Stream output);
        void Decrypt(Stream input, Stream output);
    }
}
