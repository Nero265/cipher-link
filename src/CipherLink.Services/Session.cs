using CipherLink.Core.KeyExchange;

namespace CipherLink.Services
{
    /// <summary>What both sides know after a successful handshake.</summary>
    public sealed record Session(string PeerName, SessionKeys Keys);
}