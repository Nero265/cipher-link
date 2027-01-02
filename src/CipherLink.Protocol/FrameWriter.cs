using System.Buffers.Binary;
using System.Text.Json;

namespace CipherLink.Protocol
{
    public static class FrameWriter
    {
        public static async Task WriteHeaderAsync(Stream stream, MessageHeader header, CancellationToken ct = default)
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(header, HeaderSerializer.Options);
            if (json.Length > FrameFormat.MaxHeaderSize)
                throw new InvalidDataException("Header too large");

            var prefix = new byte[FrameFormat.PrefixSize];
            FrameFormat.Magic.CopyTo(prefix);
            prefix[4] = FrameFormat.Version;
            BinaryPrimitives.WriteUInt32BigEndian(prefix.AsSpan(5), (uint)json.Length);

            await stream.WriteAsync(prefix, ct).ConfigureAwait(false);
            await stream.WriteAsync(json, ct).ConfigureAwait(false);
        }

        public static async Task WriteHashAsync(Stream stream, ReadOnlyMemory<byte> hash, CancellationToken ct = default)
        {
            if (hash.Length == 0 || hash.Length > FrameFormat.MaxHashSize)
                throw new ArgumentException("Invalid hash length", nameof(hash));

            var buffer = new byte[1 + hash.Length];
            buffer[0] = (byte)hash.Length;
            hash.Span.CopyTo(buffer.AsSpan(1));
            await stream.WriteAsync(buffer, ct).ConfigureAwait(false);
        }
    }
}
