using System.Net;
using SMBLibrary;
using SMBLibrary.Client;

const int SmbPort = 44567;
const int Attempts = 10_000;

AppDomain.CurrentDomain.UnhandledException += (_, args) =>
{
    Console.WriteLine(
        $"Unhandled exception on thread {Environment.CurrentManagedThreadId} (thread-pool={Thread.CurrentThread.IsThreadPoolThread})");
    Console.WriteLine(args.ExceptionObject);
};

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapPost("/start", (ILogger<Program> logger) =>
{
    try
    {
        logger.LogInformation(
            "Repro loop is running on thread {ThreadId} for {Attempts} attempts.",
            Environment.CurrentManagedThreadId,
            Attempts);

        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            logger.LogInformation("Running attempt number {}", attempt);
            var client = new PortAwareSmb2Client();
            client.ConnectToPort(IPAddress.Loopback, SmbPort);
            client.Disconnect();
        }

        return Results.Ok("Request finished without seeing an exception.");
    }
    catch (Exception ex)
    {
        logger.LogError(ex, "An exception reached the request pipeline.");
        throw;
    }
});

app.Run("http://127.0.0.1:5099");

sealed class PortAwareSmb2Client : SMB2Client
{
    public bool ConnectToPort(IPAddress address, int port)
    {
        return Connect(address, SMBTransportType.DirectTCPTransport, port);
    }
}
