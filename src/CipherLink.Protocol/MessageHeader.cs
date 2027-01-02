using System.Text.Json.Serialization;

namespace CipherLink.Protocol
{
    public sealed record MessageHeader(
        [property: JsonRequired] MessageType Type,
        string Sender,
        [property: JsonRequired] DateTimeOffset Timestamp,
        [property: JsonRequired] long EncryptedSize,
        string? Algorithm = null,
        string? FileName = null,
        string? Iv = null,
        string? HashAlgorithm = null);
}
