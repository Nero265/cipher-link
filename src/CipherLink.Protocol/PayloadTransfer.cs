using System.Buffers;
using CipherLink.Core.Abstractions;

namespace CipherLink.Protocol
{
    /// <summary>
    /// Moves the (already encrypted) payload between two streams and hashes it on the way.
    /// Used both for sending (file -> socket) and receiving (socket -> file).
    /// </summary>
    public static class PayloadTransfer
    {
        private const int ChunkSize = 64 * 1024;

        /// <summary>Copies exactly <paramref name="length"/> bytes and returns their hash.</summary>
        public static async Task<byte[]> CopyAsync(
            Stream source,
            Stream destination,
            long length,
            IHashFunction hash,
            IProgress<long>? progress = null,
            CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(hash);
            ArgumentOutOfRangeException.ThrowIfNegative(length);

            // a previous transfer may have failed half way
            hash.Reset();

            byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
            try
            {
                long done = 0;
                while (done < length)
                {
                    // never read past the payload: the hash of this frame comes next
                    int wanted = (int)Math.Min(buffer.Length, length - done);
                    int read = await source.ReadAsync(buffer.AsMemory(0, wanted), ct).ConfigureAwait(false);
                    if (read == 0)
                        throw new EndOfStreamException($"Payload ended after {done} of {length} bytes.");

                    hash.Update(buffer.AsSpan(0, read));
                    await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);

                    done += read;
                    progress?.Report(done);
                }

                return hash.Finish();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }
}
