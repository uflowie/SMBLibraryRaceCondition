using System.Net;
using System.Net.Sockets;
using SMBLibrary.NetBios;
using SMBLibrary.SMB2;

const int SmbPort = 44567;
const int ExtraResponseDelayMilliseconds = 1;
var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
{
    NoDelay = true
};
listener.Bind(new IPEndPoint(IPAddress.Loopback, SmbPort));
listener.Listen(128);

Console.WriteLine($"Race server listening on 127.0.0.1:{SmbPort}");

while (true)
{
    var client = await listener.AcceptAsync();
    Log("Accepted client " + client.RemoteEndPoint);
    _ = HandleClientAsync(client);
}

static async Task HandleClientAsync(Socket client)
{
    using var _ = client;
    client.NoDelay = true;

    var request = (NegotiateRequest)SMB2Command.ReadRequest(((SessionMessagePacket)await ReadSessionMessageAsync(client)).Trailer, 0);
    Log("Received negotiate request from " + client.RemoteEndPoint);

    var negotiateResponse = new NegotiateResponse
    {
        SecurityMode = SecurityMode.SigningEnabled,
        DialectRevision = request.Dialects.Contains(SMB2Dialect.SMB210) ? SMB2Dialect.SMB210 : SMB2Dialect.SMB202,
        ServerGuid = Guid.NewGuid(),
        MaxTransactSize = 0x10000,
        MaxReadSize = 0x10000,
        MaxWriteSize = 0x10000,
        SystemTime = DateTime.UtcNow,
        ServerStartTime = DateTime.UtcNow,
        SecurityBuffer = [],
    };
    negotiateResponse.Header.MessageID = request.Header.MessageID;
    negotiateResponse.Header.Credits = 1;

    var negotiateBytes = new SessionMessagePacket { Trailer = negotiateResponse.GetBytes() }.GetBytes();
    await client.SendAsync(negotiateBytes, SocketFlags.None);
    Log("Sent negotiate response to " + client.RemoteEndPoint);

    // client should disconnect after this message but - depending on the timing - will still try
    // to receive the following message: 

    var extraResponse = new EchoResponse();
    extraResponse.Header.MessageID = ulong.MaxValue;
    extraResponse.Header.Credits = 1;

    var extraBytes = new SessionMessagePacket { Trailer = extraResponse.GetBytes() }.GetBytes();

    // i fiddled around with different delays here. 1 ms seems to work best
    await Task.Delay(ExtraResponseDelayMilliseconds);
    Log("Sending extra response to " + client.RemoteEndPoint);
    await client.SendAsync(extraBytes, SocketFlags.None);
    Log("Sent extra response to " + client.RemoteEndPoint);
}

static async Task<SessionPacket> ReadSessionMessageAsync(Socket socket)
{
    var header = new byte[SessionPacket.HeaderLength];
    await ReceiveExactAsync(socket, header);

    var packetBytes = new byte[SessionPacket.GetSessionPacketLength(header, 0)];
    Array.Copy(header, packetBytes, header.Length);
    await ReceiveExactAsync(socket, packetBytes.AsMemory(header.Length));

    return SessionPacket.GetSessionPacket(packetBytes, 0);
}

static async Task ReceiveExactAsync(Socket socket, Memory<byte> buffer)
{
    for (var received = 0; received < buffer.Length;)
    {
        received += await socket.ReceiveAsync(buffer[received..], SocketFlags.None);
    }
}

static void Log(string message)
{
    Console.WriteLine("[RaceServer {0} T{1}] {2}",
        DateTime.UtcNow.ToString("HH:mm:ss.fffffff"),
        Environment.CurrentManagedThreadId,
        message);
}
