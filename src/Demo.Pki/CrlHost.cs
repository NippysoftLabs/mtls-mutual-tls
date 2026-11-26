using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Demo.Pki;

// Serves the two CRLs at the URL written in each certificate's CRL distribution point.
// In a real deployment the CA publishes them; here the probe and the tests start this host.
public sealed class CrlHost : IAsyncDisposable
{
    public const int Port = 5480;

    private readonly WebApplication _app;
    private int _fetches;

    private CrlHost(WebApplication app) => _app = app;

    // How many times a CRL was downloaded. Windows caches a CRL until its NextUpdate.
    public int Fetches => Volatile.Read(ref _fetches);

    public static async Task<CrlHost> StartAsync(PkiFiles pki)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls($"http://localhost:{Port}");
        builder.Logging.ClearProviders();
        var app = builder.Build();
        var host = new CrlHost(app);

        var crlDirectory = Path.Combine(pki.Directory, "crl");
        var currentRun = File.ReadAllText(Path.Combine(crlDirectory, "run.txt")).Trim();
        app.MapGet("/crl/{run}/{file}", (string run, string file) =>
        {
            if (run != currentRun || file is not ("root.crl" or "issuing.crl"))
            {
                return Results.NotFound();
            }

            Interlocked.Increment(ref host._fetches);
            return Results.File(Path.Combine(crlDirectory, file), "application/pkix-crl");
        });

        await app.StartAsync();
        return host;
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
