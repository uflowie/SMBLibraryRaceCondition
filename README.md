# SMBLibrary Disconnect Race Repro

This solution contains two projects:

- `RaceServer`: a raw TCP listener that performs the minimum SMB2 negotiate handshake needed by `SMBLibrary.SMB2Client`, then sends one extra response packet.
- `RaceClient`: a minimal ASP.NET Core app that runs repeated SMBLibrary connect/disconnect attempts directly inside an HTTP request handler.

The crash reproduces the race in `SMBLibrary` where `Disconnect()` disposes the receive buffer while a queued receive callback can still run afterwards.

## Run

Start the raw server:

```powershell
dotnet run --project .\RaceServer\RaceServer.csproj
```

Start the ASP.NET app in another terminal:

```powershell
dotnet run --project .\RaceClient\RaceClient.csproj
```

Run the repro request:

```powershell
Invoke-WebRequest -Uri http://127.0.0.1:5099/start -Method Post
```

## Expected result

`RaceClient` logs each connection attempt. The HTTP request then dies because the ASP.NET Core process terminates from an unhandled `NullReferenceException` on an SMBLibrary receive callback thread-pool thread.

The relevant crash path is:

```text
SMBLibrary.Client.SMB2Client.OnClientSocketReceive
SMBLibrary.Client.SMB2Client.ProcessConnectionBuffer
SMBLibrary.NetBios.NBTConnectionReceiveBuffer.HasCompletePacket
SMBLibrary.NetBios.SessionPacket.GetSessionPacketLength
Utilities.ByteReader.ReadByte
```
