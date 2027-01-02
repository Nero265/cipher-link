using System.Security.Cryptography;
using CipherLink.Core.Abstractions;
using CipherLink.Protocol;

namespace CipherLink.Network
{
    /// <summary>
    /// Sends and receives whole frames over one stream.
    /// SendAsync is safe to call concurrently; ReceiveAsync is meant for a single reading loop.
    /// Any failure in the middle of a frame closes the connection.
    /// Waiting for the next header has no time limit; everything else does.
    /// </summary>
    public sealed class FrameConnection(
        Stream stream, Func<IHashFunction> createHash, TimeSpan? idleTimeout = null) : IAsyncDisposable
    {
        private readonly SemaphoreSlim _sendLock = new(1, 1);
        private readonly IdleTimeoutStream _timed = new(stream, idleTimeout ?? TimeSpan.FromSeconds(30));

        public async Task SendAsync(
            MessageHeader header,
            Stream payload,
            IProgress<long>? progress = null,
            CancellationToken ct = default)
        {
            // canceling while waiting for the lock leaves the connection usable
            await _sendLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await FrameWriter.WriteHeaderAsync(_timed, header, ct).ConfigureAwait(false);
                byte[] hash = await PayloadTransfer.CopyAsync(
                    payload, _timed, header.EncryptedSize, createHash(), progress, ct).ConfigureAwait(false);
                await FrameWriter.WriteHashAsync(_timed, hash, ct).ConfigureAwait(false);
                await _timed.FlushAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                await DisposeAsync().ConfigureAwait(false);
                throw;
            }
            finally
            {
                _sendLock.Release();
            }
        }

        /// <param name="openDestination">Chooses where the payload goes, based on the header.
        /// The caller owns the returned stream.</param>
        public async Task<ReceivedFrame> ReceiveAsync(
            Func<MessageHeader, Stream> openDestination,
            IProgress<long>? progress = null,
            CancellationToken ct = default)
        {
            try
            {
                MessageHeader header = await FrameReader.ReadHeaderAsync(stream, ct).ConfigureAwait(false);
                Stream destination = openDestination(header);
                byte[] actual = await PayloadTransfer.CopyAsync(
                    _timed, destination, header.EncryptedSize, createHash(), progress, ct).ConfigureAwait(false);
                byte[] expected = await FrameReader.ReadHashAsync(_timed, ct).ConfigureAwait(false);

                return new ReceivedFrame(header, CryptographicOperations.FixedTimeEquals(actual, expected));
            }
            catch
            {
                await DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        public ValueTask DisposeAsync() => stream.DisposeAsync();
    }
}
