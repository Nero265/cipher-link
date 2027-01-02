
using System.Buffers.Binary;
using System.Text.Json;

namespace CipherLink.Protocol
{
    public static class FrameReader
    {
        public static async Task<MessageHeader> ReadHeaderAsync(Stream stream, CancellationToken ct = default)
        {
            var prefix = new byte[FrameFormat.PrefixSize];
            await stream.ReadExactlyAsync(prefix, ct).ConfigureAwait(false);

            if (!prefix.AsSpan(0, 4).SequenceEqual(FrameFormat.Magic))
                throw new InvalidDataException("Invalid magic");
            if (prefix[4] != FrameFormat.Version)
                throw new InvalidDataException($"Unsupported version {prefix[4]}");

            uint len = BinaryPrimitives.ReadUInt32BigEndian(prefix.AsSpan(5));
            if (len == 0 || len > FrameFormat.MaxHeaderSize)
                throw new InvalidDataException("Invalid header length");

            var json = new byte[len];
            await stream.ReadExactlyAsync(json, ct).ConfigureAwait(false);

            MessageHeader header = Parse(json);
            HeaderValidator.Validate(header);
            return header;
        }

        private static MessageHeader Parse(byte[] json)
        {
            try
            {
                return JsonSerializer.Deserialize<MessageHeader>(json, HeaderSerializer.Options)
                    ?? throw new InvalidDataException("Empty header");
            }
            catch (JsonException e)
            {
                throw new InvalidDataException("Malformed header", e);
            }
        }

        public static async Task<byte[]> ReadHashAsync(Stream stream, CancellationToken ct = default)
        {
            var lenBuf = new byte[1];
            await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);

            int len = lenBuf[0];
            if (len == 0 || len > FrameFormat.MaxHashSize)
                throw new InvalidDataException("Invalid hash length");

            var hash = new byte[len];
            await stream.ReadExactlyAsync(hash, ct).ConfigureAwait(false);
            return hash;
        }
    }
}
