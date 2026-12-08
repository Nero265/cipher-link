using System;
using System.Collections.Generic;
using System.Text;

namespace CipherLink.Core.Adapters
{
    internal static class StreamPump
    {
        public delegate void Transform(ReadOnlySpan<byte> input, Span<byte> output);

        private const int ChunkSize = 64 * 1024;

        public static void Run(Stream input, Stream output, Transform transform)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);

            var inBuf = new byte[ChunkSize];
            var outBuf = new byte[ChunkSize];
            int read;
            while ((read = input.Read(inBuf, 0, inBuf.Length)) > 0)
            {
                transform(inBuf.AsSpan(0, read), outBuf);
                output.Write(outBuf, 0, read);
            }
        }
    }
}
