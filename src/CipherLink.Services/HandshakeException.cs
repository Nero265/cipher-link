namespace CipherLink.Services
{
    public sealed class HandshakeException(string message, Exception? inner = null)
        : Exception(message, inner);
}