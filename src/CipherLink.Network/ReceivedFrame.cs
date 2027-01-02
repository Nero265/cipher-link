using CipherLink.Protocol;

namespace CipherLink.Network
{
    public sealed record ReceivedFrame(MessageHeader Header, bool IsIntact);
}
