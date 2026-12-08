using CipherLink.Core.Abstractions;
using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Adapters
{
    public sealed class BlockModeAdapter(IBlockMode mode) : ICipher
    {
        public void Encrypt(Stream input, Stream output) =>
        StreamPump.Run(input, output, mode.Encrypt);

        public void Decrypt(Stream input, Stream output) =>
            StreamPump.Run(input, output, mode.Decrypt);
    }
}
