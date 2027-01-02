using System.Text;
using CipherLink.Core.Algorithms.Hashing;
using CipherLink.Core.KeyExchange;
using CipherLink.Network;
using CipherLink.Protocol;

namespace CipherLink.Services
{
    /// <summary>
    /// hello, then keyExchange. Both sides run the same steps.
    /// Any failure closes the connection.
    /// </summary>
    public static class Handshake
    {
        private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

        // hello, keyExchange and error are all small
        private const int MaxPayload = 4 * 1024;

        public static async Task<Session> PerformAsync(
            FrameConnection connection,
            string localName,
            TimeSpan? timeout = null,
            CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(connection);
            ArgumentException.ThrowIfNullOrWhiteSpace(localName);

            // one limit for the whole handshake
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout ?? DefaultTimeout);

            try
            {
                var dh = new DiffieHellman();

                await SendAsync(connection, MessageType.Hello, localName, [], limit.Token).ConfigureAwait(false);
                var (hello, _) = await ReceiveAsync(
                    connection, MessageType.Hello, localName, limit.Token).ConfigureAwait(false);

                await SendAsync(connection, MessageType.KeyExchange, localName, dh.PublicKey, limit.Token)
                    .ConfigureAwait(false);
                var (_, peerKey) = await ReceiveAsync(
                    connection, MessageType.KeyExchange, localName, limit.Token).ConfigureAwait(false);

                byte[] secret;
                try
                {
                    secret = dh.ComputeSharedSecret(peerKey);
                }
                catch (ArgumentException)
                {
                    throw await RejectAsync(connection, localName, "Invalid public key.", limit.Token)
                        .ConfigureAwait(false);
                }

                return new Session(hello.Sender, SessionKeys.Derive(secret));
            }
            catch (Exception e)
            {
                await connection.DisposeAsync().ConfigureAwait(false);

                if (e is HandshakeException || (e is OperationCanceledException && ct.IsCancellationRequested))
                    throw;

                throw new HandshakeException(
                    e is OperationCanceledException ? "Handshake timed out." : "Handshake failed.", e);
            }
        }

        private static Task SendAsync(
            FrameConnection connection, MessageType type, string sender, byte[] payload, CancellationToken ct)
        {
            var header = new MessageHeader(
                type, sender, DateTimeOffset.Now, payload.Length, HashAlgorithm: Blake256.AlgorithmName);

            return connection.SendAsync(header, new MemoryStream(payload), ct: ct);
        }

        private static async Task<(MessageHeader Header, byte[] Payload)> ReceiveAsync(
            FrameConnection connection, MessageType expected, string localName, CancellationToken ct)
        {
            var payload = new MemoryStream();
            ReceivedFrame frame = await connection.ReceiveAsync(
                header => header.EncryptedSize <= MaxPayload
                    ? payload
                    : throw new HandshakeException("Peer sent too much data during the handshake."),
                ct: ct).ConfigureAwait(false);

            MessageHeader received = frame.Header;

            // an error is never answered with another error
            if (received.Type == MessageType.Error)
            {
                string reason = frame.IsIntact ? Encoding.UTF8.GetString(payload.ToArray()) : "unreadable error";
                throw new HandshakeException($"Peer reported: {reason}");
            }

            string? problem =
                !frame.IsIntact ? "Integrity check failed."
                : received.Type != expected ? $"Expected {expected}, got {received.Type}."
                : received.HashAlgorithm is not (null or Blake256.AlgorithmName) ? "Unsupported hash algorithm."
                : null;

            if (problem is not null)
                throw await RejectAsync(connection, localName, problem, ct).ConfigureAwait(false);

            return (received, payload.ToArray());
        }

        // tells the peer why, and returns the exception to throw
        private static async Task<HandshakeException> RejectAsync(
            FrameConnection connection, string localName, string reason, CancellationToken ct)
        {
            await SendAsync(connection, MessageType.Error, localName, Encoding.UTF8.GetBytes(reason), ct)
                .ConfigureAwait(false);
            return new HandshakeException(reason);
        }
    }
}