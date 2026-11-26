using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Demo.Pki;

// Stands at the AIA and CDP URLs of the hostile certificates (port 5491) and records who asks.
// It answers only after 30 s, like a host that never responds, so a download also shows up as a delay.
public sealed class AiaListener : IAsyncDisposable
{
    public const int Port = 5491;

    private readonly WebApplication _app;
    private readonly ConcurrentQueue<Hit> _hits = new();

    private AiaListener(WebApplication app) => _app = app;

    public sealed record Hit(string Path, string UserAgent, string Process, DateTime At);

    public IReadOnlyList<Hit> Hits => [.. _hits];

    public void Clear() => _hits.Clear();

    public static async Task<AiaListener> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://localhost:{Port}");
        var app = builder.Build();
        var listener = new AiaListener(app);
        app.MapGet("/aia/{**rest}", async (HttpContext http) =>
        {
            listener._hits.Enqueue(new Hit(http.Request.Path, http.Request.Headers.UserAgent.ToString(),
                CallerProcess(http.Connection.RemotePort), DateTime.UtcNow));
            await Task.Delay(TimeSpan.FromSeconds(30), http.RequestAborted);
            return Results.NotFound();
        });
        await app.StartAsync();
        return listener;
    }

    // The process that owns the client end of the connection (Windows: netstat -ano lists IPv4 and IPv6).
    private static string CallerProcess(int remotePort)
    {
        if (!OperatingSystem.IsWindows())
        {
            return "unknown";
        }

        using var netstat = System.Diagnostics.Process.Start(
            new ProcessStartInfo("netstat", "-ano") { RedirectStandardOutput = true })!;
        foreach (var line in netstat.StandardOutput.ReadToEnd().Split('\n'))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 5 && parts[1].EndsWith(":" + remotePort) && int.TryParse(parts[4], out var pid))
            {
                try
                {
                    return System.Diagnostics.Process.GetProcessById(pid).ProcessName;
                }
                catch (ArgumentException)
                {
                    return "pid " + pid;
                }
            }
        }

        return "unknown";
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
