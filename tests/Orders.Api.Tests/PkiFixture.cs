using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Demo.Pki;
using Orders.Api;

[assembly: AssemblyFixture(typeof(Orders.Api.Tests.PkiFixture))]

namespace Orders.Api.Tests;

// One fresh PKI (certs/make-certs.sh into certs/test-<guid>), one CRL host and one Orders.Api for all tests.
// Needs bash and OpenSSL 3 on PATH, and port 5480 free (the CRL URL inside the certificates).
public sealed class PkiFixture : IAsyncLifetime
{
    private CrlHost? _crl;
    private WebApplication? _app;

    public PkiFiles Pki { get; private set; } = null!;

    public string BaseUrl { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        var repo = FindRepositoryRoot();
        // make-certs.sh only writes inside certs/; certs/test-*/ is ignored by git and deleted at the end.
        var directory = Path.Combine(repo, "certs", "test-" + Guid.NewGuid().ToString("N"));
        var script = Process.Start(new ProcessStartInfo("bash", ["certs/make-certs.sh", Path.GetRelativePath(repo, directory).Replace('\\', '/')])
        {
            WorkingDirectory = repo,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        var output = await script.StandardOutput.ReadToEndAsync() + await script.StandardError.ReadToEndAsync();
        await script.WaitForExitAsync();
        if (script.ExitCode != 0)
        {
            throw new InvalidOperationException("certs/make-certs.sh failed: " + output);
        }

        Pki = new PkiFiles(directory);
        _crl = await CrlHost.StartAsync(Pki);

        var port = FreePort();
        BaseUrl = $"https://localhost:{port}";
        _app = OrdersApp.Build(
        [
            "--environment", "Production",
            $"--Pki:Directory={directory}",
            $"--Mtls:Port={port}",
            "--Logging:LogLevel:Default=Warning",
            "--Logging:LogLevel:Orders.Api=None",
        ]);
        await _app.StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        if (_crl is not null)
        {
            await _crl.DisposeAsync();
        }

        // The folder holds private keys: remove it.
        if (Pki is not null && Directory.Exists(Pki.Directory))
        {
            Directory.Delete(Pki.Directory, recursive: true);
        }
    }

    public static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string FindRepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "MutualTlsDemo.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("MutualTlsDemo.slnx not found above " + AppContext.BaseDirectory);
    }
}
