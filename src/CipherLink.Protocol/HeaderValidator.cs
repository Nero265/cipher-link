using CipherLink.Core.KeyExchange;

namespace CipherLink.Protocol
{
    /// <summary>
    /// Structural rules for every received header. Whether an algorithm is supported
    /// is not checked here: that is answered with an error frame, not by disconnecting.
    /// </summary>
    internal static class HeaderValidator
    {
        public const int MaxErrorSize = 4 * 1024;

        public static void Validate(MessageHeader header)
        {
            Require(!string.IsNullOrWhiteSpace(header.Sender), "sender");
            Require(header.EncryptedSize >= 0, "encryptedSize");

            switch (header.Type)
            {
                case MessageType.Hello:
                case MessageType.FswStart:
                case MessageType.FswStop:
                    Require(header.EncryptedSize == 0, "encryptedSize");
                    break;
                case MessageType.KeyExchange:
                    Require(header.EncryptedSize == DiffieHellman.PublicKeySize, "encryptedSize");
                    break;
                case MessageType.Error:
                    Require(header.EncryptedSize <= MaxErrorSize, "encryptedSize");
                    break;
                case MessageType.Text:
                case MessageType.File:
                    Require(!string.IsNullOrEmpty(header.Algorithm), "algorithm");
                    Require(!string.IsNullOrEmpty(header.Iv), "iv");
                    Require(header.Type != MessageType.File || !string.IsNullOrWhiteSpace(header.FileName), "fileName");
                    break;
                default:
                    Require(false, "type");
                    break;
            }
        }

        private static void Require(bool condition, string field)
        {
            if (!condition)
                throw new InvalidDataException($"Invalid or missing header field '{field}'.");
        }
    }
}