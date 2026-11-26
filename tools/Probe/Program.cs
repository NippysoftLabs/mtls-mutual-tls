using System.Diagnostics;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Billing.Client;
using Demo.Pki;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Orders.Api.Security;

// Hostile inputs against a running Orders.Api (dotnet run --project src/Orders.Api).
// Usage: dotnet run --project tools/Probe -- [pki-directory] [base-url]
var pki = new PkiFiles(args.Length > 0 ? args[0] : Path.Combine("certs", "out"));
var baseUrl = args.Length > 1 ? args[1] : "https://localhost:5443";
var root = pki.Root;
var issuing = pki.Issuing;

Console.WriteLine($"# runtime {Environment.Version}, {System.Runtime.InteropServices.RuntimeInformation.OSDescription}");

// A client certificate (or none) against one path.
async Task<string> CallAsync(string? certName, string path, X509Certificate2[]? extraChain = null,
    Action<HttpRequestMessage>? edit = null, string? url = null, HttpMessageHandler? handler = null)
{
    var client = certName is null ? null : pki.LoadWithKey(certName);
    X509Certificate2Collection chain = [issuing, .. extraChain ?? []];
    using var http = new HttpClient(handler ?? MtlsHandler.Create(client, chain, root));
    using var request = new HttpRequestMessage(HttpMethod.Get, (url ?? baseUrl) + path);
    edit?.Invoke(request);
    var watch = Stopwatch.StartNew();
    try
    {
        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        return $"{(int)response.StatusCode} {Short(body)} ({watch.Elapsed.TotalSeconds:0.00} s)";
    }
    catch (Exception ex)
    {
        return $"{Describe(ex)} ({watch.Elapsed.TotalSeconds:0.00} s)";
    }
}

async Task CaseAsync(string id, string title, string? certName, params string[] paths)
{
    Console.WriteLine($"## {id} {title}");
    foreach (var path in paths)
    {
        Console.WriteLine($"{id} {certName ?? "(no certificate)"} GET {path} -> {await CallAsync(certName, path)}");
    }
}

// Modes that need a fresh process (nothing cached yet): see run-bench.sh.
var mode = args.Length > 2 ? args[2] : "all";
if (mode == "no-cert-first")
{
    await CaseAsync("H1a", "no client certificate, first connection of this process", null, "/whoami");
    return;
}

if (mode == "no-cert-after-billing")
{
    Console.WriteLine("## H1b billing first, then a handler with no client certificate, same process");
    Console.WriteLine("H1b billing GET /whoami -> " + await CallAsync("billing", "/whoami"));
    Console.WriteLine("H1b (no certificate) GET /whoami -> " + await CallAsync(null, "/whoami"));
    Console.WriteLine("## H1c the same, but the handler without certificate sets AllowTlsResume = false (another credential cache key)");
    var noResume = MtlsHandler.Create(null, [], root);
    noResume.SslOptions.AllowTlsResume = false;
    Console.WriteLine("H1c (no certificate, AllowTlsResume=false) GET /whoami -> " + await CallAsync(null, "/whoami", handler: noResume));
    return;
}

if (mode == "crl-offline-first")
{
    var first = new ClientCertificateValidator(root, issuing).Validate(pki.LoadPublic("billing-crl-offline"));
    Console.WriteLine("## H9a CRL distribution point unreachable, first revocation check of the server and of this process");
    Console.WriteLine($"H9a K billing-crl-offline: chain={(first.IsValid ? "valid" : "invalid")} [{first.Status}]");
    Console.WriteLine("H9a billing-crl-offline GET /whoami -> " + await CallAsync("billing-crl-offline", "/whoami"));
    return;
}

await CaseAsync("C1", "valid billing certificate", "billing", "/whoami", "/orders");
await CaseAsync("H2", "same names, signed by a rogue root CA", "billing-rogue", "/whoami");
await CaseAsync("H3", "self-signed copy of billing", "billing-selfsigned", "/whoami");
await CaseAsync("H4", "expired yesterday", "billing-expired", "/whoami");
await CaseAsync("H5", "not valid for 30 more days", "billing-future", "/whoami");
await CaseAsync("H6", "right CA, serverAuth EKU only", "billing-serverauth", "/whoami");

Console.WriteLine("## H7 signed by the billing leaf (CA:FALSE), billing sent as an intermediate");
Console.WriteLine($"H7 billing-by-leaf GET /whoami -> {await CallAsync("billing-by-leaf", "/whoami", [pki.LoadPublic("billing")])}");

Console.WriteLine("## H20 issued by a CA that the issuing CA signed despite its pathlen:0, subca sent as an intermediate");
Console.WriteLine($"H20 billing-under-subca GET /whoami -> {await CallAsync("billing-under-subca", "/whoami", [pki.LoadPublic("subca")])}");

await CaseAsync("H8", "revoked in the CRL (keyCompromise)", "billing-revoked", "/whoami");
await CaseAsync("H9b", "CRL distribution point unreachable, after the issuer's CRL was read for other certificates", "billing-crl-offline", "/whoami");
await CaseAsync("H10", "valid certificate, workload not allowed to read orders", "reports", "/whoami", "/orders");
await CaseAsync("H11", "two URI SANs (billing and admin)", "billing-two-uris", "/whoami", "/orders");
await CaseAsync("H12", "no SAN, CN=billing only", "billing-cn-only", "/whoami", "/orders");

Console.WriteLine("## H13 reports certificate plus forwarded-certificate headers carrying the billing certificate");
var billingPem = Convert.ToBase64String(pki.LoadPublic("billing").RawData);
Console.WriteLine("H13 reports GET /orders -> " + await CallAsync("reports", "/orders", edit: request =>
{
    request.Headers.Add("X-ARR-ClientCert", billingPem);
    request.Headers.Add("X-Client-Cert", billingPem);
    request.Headers.Add("ssl-client-cert", Uri.EscapeDataString(pki.LoadPublic("billing").ExportCertificatePem()));
}));

// Client side: a server on port 5444 whose certificate chains to the rogue root.
var rogueBuilder = WebApplication.CreateSlimBuilder();
rogueBuilder.Logging.ClearProviders();
rogueBuilder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(5444, l => l.UseHttps(pki.LoadWithKey("server-rogue"))));
await using var rogueServer = rogueBuilder.Build();
rogueServer.MapGet("/whoami", () => "rogue server");
await rogueServer.StartAsync();

Console.WriteLine("## H14 server certificate from a rogue root CA, valid client certificate");
Console.WriteLine("H14 billing GET https://localhost:5444/whoami -> " + await CallAsync("billing", "/whoami", url: "https://localhost:5444"));
Console.WriteLine("## H15 right server certificate, wrong host name (127.0.0.1 instead of localhost)");
Console.WriteLine("H15 billing GET https://127.0.0.1:5443/whoami -> " + await CallAsync("billing", "/whoami", url: "https://127.0.0.1:5443"));
Console.WriteLine("## H16 the same rogue server with server validation turned off");
var insecure = new SocketsHttpHandler
{
    SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
};
Console.WriteLine("H16 billing GET https://localhost:5444/whoami -> " + await CallAsync("billing", "/whoami", url: "https://localhost:5444", handler: insecure));
await rogueServer.StopAsync();

Console.WriteLine("## H19 billing loaded straight from PEM (ephemeral private key), no PKCS#12 round trip");
var ephemeral = X509Certificate2.CreateFromPemFile(
    Path.Combine(pki.Directory, "billing.pem"), Path.Combine(pki.Directory, "billing.key"));
Console.WriteLine("H19 billing (ephemeral key) GET /whoami -> " +
    await CallAsync(null, "/whoami", handler: MtlsHandler.Create(ephemeral, [issuing], root)));

// AIA: certificates from an unknown CA whose AIA and CDP point at a listener on port 5491 (it answers after 30 s).
await using (var aia = await AiaListener.StartAsync())
{
    void PrintHits(string id, DateTime start)
    {
        Console.WriteLine($"{id} listener requests: {aia.Hits.Count}");
        foreach (var hit in aia.Hits)
        {
            Console.WriteLine($"{id}   GET .../{hit.Path.Split('/').Last()} UA={hit.UserAgent} from={hit.Process} at {(hit.At - start).TotalSeconds:+0.00;-0.00} s");
        }
    }

    // Client and server share this machine's TLS service (lsass), so "from=lsass" does not say which side asked.
    // OpenSSL does not use the Windows TLS stack: with it on one side, any download comes from the other side.
    Console.WriteLine("## H21o the AIA client certificate sent by openssl s_client: only the Windows server could download");
    var start = DateTime.UtcNow;
    var watch = Stopwatch.StartNew();
    var sClient = await OpenSslAsync(["s_client", "-connect", "localhost:5443", "-servername", "localhost",
        "-cert", Path.Combine(pki.Directory, "billing-aia.pem"), "-key", Path.Combine(pki.Directory, "billing-aia.key"),
        "-CAfile", Path.Combine(pki.Directory, "root.pem"), "-quiet"], string.Join("\r\n", "GET /whoami HTTP/1.1", "Host: localhost", "Connection: close", "", ""));
    Console.WriteLine($"H21o openssl s_client billing-aia -> {AlertOf(sClient)} ({watch.Elapsed.TotalSeconds:0.00} s)");
    await Task.Delay(TimeSpan.FromSeconds(35));
    PrintHits("H21o", start);

    aia.Clear();
    Console.WriteLine("## H21 the same kind of certificate sent by the .NET client: the client's own Windows may download");
    start = DateTime.UtcNow;
    Console.WriteLine("H21 billing-aia GET /whoami -> " + await CallAsync("billing-aia", "/whoami", []));
    await Task.Delay(TimeSpan.FromSeconds(35)); // late requests still arrive after the handshake ends
    PrintHits("H21", start);

    // H22o: openssl s_server presents the AIA server certificate, so only the .NET client could download.
    aia.Clear();
    var sServer = StartOpenSsl(["s_server", "-accept", "5448", "-cert", Path.Combine(pki.Directory, "server-aia.pem"),
        "-key", Path.Combine(pki.Directory, "server-aia.key"), "-www"]);
    await Task.Delay(TimeSpan.FromSeconds(1));
    Console.WriteLine("## H22o the AIA server certificate presented by openssl s_server, client as in the repo");
    start = DateTime.UtcNow;
    Console.WriteLine("H22o billing GET https://localhost:5448/ -> " + await CallAsync("billing", "/", url: "https://localhost:5448"));
    await Task.Delay(TimeSpan.FromSeconds(35));
    PrintHits("H22o", start);
    sServer.Kill();

    // H22: a Kestrel server that sends only its leaf. Kestrel may itself try to download the issuer at start-up.
    aia.Clear();
    var serverStart = DateTime.UtcNow;
    var aiaServerBuilder = WebApplication.CreateSlimBuilder();
    aiaServerBuilder.Logging.ClearProviders();
    aiaServerBuilder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(5447, l => l.UseHttps(pki.LoadWithKey("server-aia"))));
    await using (var aiaServer = aiaServerBuilder.Build())
    {
        aiaServer.MapGet("/whoami", () => "aia server");
        await aiaServer.StartAsync();
        Console.WriteLine($"## H22 server certificate from an unknown CA with AIA and CDP towards the listener (server started in {(DateTime.UtcNow - serverStart).TotalSeconds:0.00} s)");
        PrintHits("H22 start-up", serverStart);
        foreach (var downloads in new[] { false, true })
        {
            aia.Clear();
            var handler = MtlsHandler.Create(pki.LoadWithKey("billing"), [issuing], root);
            handler.SslOptions.CertificateChainPolicy!.DisableCertificateDownloads = !downloads;
            var label = downloads ? "H22b client with downloads ON (control)" : "H22a client as in the repo (downloads off)";
            start = DateTime.UtcNow;
            Console.WriteLine($"{label} GET https://localhost:5447/whoami -> " +
                await CallAsync(null, "/whoami", url: "https://localhost:5447", handler: handler));
            await Task.Delay(TimeSpan.FromSeconds(35));
            PrintHits(label.Split(' ')[0], start);
        }

        await aiaServer.StopAsync();
    }
}

// Two configurations from the documentation, without our CA in the machine store.
await RunDocServerAsync(5445, "H17 Kestrel RequireCertificate, no ClientCertificateValidation callback (documentation sample)",
    https => https.ClientCertificateMode = ClientCertificateMode.RequireCertificate, addHandler: false);
await RunDocServerAsync(5446, "H18 Kestrel AllowAnyClientCertificate + AddCertificate() with default options",
    https =>
    {
        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        https.AllowAnyClientCertificate();
    }, addHandler: true);

async Task RunDocServerAsync(int port, string title, Action<HttpsConnectionAdapterOptions> https, bool addHandler)
{
    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    var serverCertificate = pki.LoadWithKey("server");
    builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, l => l.UseHttps(o =>
    {
        o.ServerCertificate = serverCertificate;
        o.ServerCertificateChain = [issuing];
        https(o);
    })));
    if (addHandler)
    {
        builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme).AddCertificate();
        builder.Services.AddAuthorization();
    }

    await using var app = builder.Build();
    if (addHandler)
    {
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/whoami", (HttpContext http) => http.User.Identity?.Name ?? "(anonymous)").RequireAuthorization();
    }
    else
    {
        app.MapGet("/whoami", (HttpContext http) => http.Connection.ClientCertificate?.Subject ?? "(none)");
    }

    await app.StartAsync();
    var id = title.Split(' ')[0];
    Console.WriteLine("## " + title);
    foreach (var name in new[] { "billing", "billing-rogue" })
    {
        Console.WriteLine($"{id} {name} GET /whoami -> " + await CallAsync(name, "/whoami", url: $"https://localhost:{port}"));
    }

    await app.StopAsync();
}

// Rotation: IHttpClientFactory builds a new primary handler (and loads the current certificate) per handler lifetime.
Console.WriteLine("## R1 rotation without restart: handler lifetime 1 s, certificate switched from billing to billing-next");
var current = "billing";
var services = new ServiceCollection();
services.AddHttpClient("orders", c => c.BaseAddress = new Uri(baseUrl))
    .ConfigurePrimaryHttpMessageHandler(() => MtlsHandler.Create(pki.LoadWithKey(current), [issuing], root))
    .SetHandlerLifetime(TimeSpan.FromSeconds(1));
await using (var provider = services.BuildServiceProvider())
{
    var factory = provider.GetRequiredService<IHttpClientFactory>();
    Console.WriteLine("R1 before -> " + Short(await factory.CreateClient("orders").GetStringAsync("/whoami")));
    current = "billing-next";
    Console.WriteLine("R1 right after the switch -> " + Short(await factory.CreateClient("orders").GetStringAsync("/whoami")));
    await Task.Delay(TimeSpan.FromSeconds(1.5));
    Console.WriteLine("R1 after 1.5 s -> " + Short(await factory.CreateClient("orders").GetStringAsync("/whoami")));
}

// The same checks without the network: the validator's chain status and the identity read from SAN.
Console.WriteLine("## K validator and identity per certificate (no network)");
var validator = new ClientCertificateValidator(root, issuing);
string[] names =
[
    "billing", "billing-next", "reports", "billing-rogue", "billing-selfsigned", "billing-expired", "billing-future",
    "billing-serverauth", "billing-by-leaf", "billing-under-subca", "billing-revoked", "billing-crl-offline",
    "billing-two-uris", "billing-cn-only",
];
foreach (var name in names)
{
    var certificate = pki.LoadPublic(name);
    X509Chain? sent = null;
    if (name is "billing-by-leaf" or "billing-under-subca")
    {
        sent = new X509Chain();
        sent.ChainPolicy.ExtraStore.Add(pki.LoadPublic(name == "billing-by-leaf" ? "billing" : "subca"));
    }

    var watch = Stopwatch.StartNew();
    var result = validator.Validate(certificate, sent);
    Console.WriteLine($"K {name}: chain={(result.IsValid ? "valid" : "invalid")} [{result.Status}] " +
        $"identity={WorkloadIdentity.TryRead(certificate) ?? "(none)"} ({watch.Elapsed.TotalSeconds:0.00} s)");
}

// SPIFFE ID path rules (section 2.2) on raw URI SANs, written byte for byte.
Console.WriteLine("## W identity from raw URI SANs (SPIFFE ID path rules)");
string[] rawUris =
[
    "spiffe://nippysoft.test/billing", "spiffe://nippysoft.test/team-a/billing_v2.1", "spiffe://nippysoft.test/Billing",
    "spiffe://nippysoft.test/...", "spiffe://nippysoft.test/../admin", "spiffe://nippysoft.test/billing/../admin",
    "spiffe://nippysoft.test/./billing", "spiffe://nippysoft.test/billing/.", "spiffe://nippysoft.test/billing?x=1",
    "spiffe://nippysoft.test/billing#admin", "spiffe://nippysoft.test/bill%69ng", "spiffe://nippysoft.test/billing/",
    "spiffe://nippysoft.test//billing", "spiffe://nippysoft.test/billing//x", "spiffe://nippysoft.test/bil ling",
    "spiffe://nippysoft.test/", "SPIFFE://nippysoft.test/billing",
];
foreach (var raw in rawUris)
{
    using var certificate = RawSanCertificate.WithUris(raw);
    Console.WriteLine($"W [{raw}] -> identity={WorkloadIdentity.TryRead(certificate) ?? "(none)"}");
}

// OpenSSL on PATH, as for certs/make-certs.sh.
static Process StartOpenSsl(string[] arguments)
{
    var psi = new ProcessStartInfo("openssl")
    {
        RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
    };
    foreach (var argument in arguments)
    {
        psi.ArgumentList.Add(argument);
    }

    return Process.Start(psi)!;
}

static async Task<string> OpenSslAsync(string[] arguments, string input)
{
    using var process = StartOpenSsl(arguments);
    await process.StandardInput.WriteAsync(input);
    process.StandardInput.Close();
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
    await process.WaitForExitAsync(timeout.Token);
    return await output + await error;
}

static string AlertOf(string openSslOutput)
{
    var index = openSslOutput.IndexOf("alert ", StringComparison.Ordinal);
    return index < 0 ? "no alert" : openSslOutput[index..].Split(':')[0].Trim();
}

static string Short(string text) => text.Length <= 160 ? text : text[..160] + "...";

static string Describe(Exception ex)
{
    var parts = new List<string>();
    for (var e = ex; e is not null; e = e.InnerException)
    {
        parts.Add(e.GetType().Name);
    }

    var innermost = ex;
    while (innermost.InnerException is not null)
    {
        innermost = innermost.InnerException;
    }

    return string.Join(" > ", parts) + ": " + innermost.Message.ReplaceLineEndings(" ");
}
