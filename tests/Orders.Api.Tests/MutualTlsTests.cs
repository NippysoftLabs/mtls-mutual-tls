using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Billing.Client;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Orders.Api.Security;

namespace Orders.Api.Tests;

public sealed class MutualTlsTests(PkiFixture fixture)
{
    private readonly CancellationToken _ct = TestContext.Current.CancellationToken;

    private HttpClient Client(string? certificateName, params X509Certificate2[] extraChain) =>
        Client(certificateName, allowTlsResume: true, extraChain);

    private HttpClient Client(string? certificateName, bool allowTlsResume, params X509Certificate2[] extraChain)
    {
        var certificate = certificateName is null ? null : fixture.Pki.LoadWithKey(certificateName);
        var handler = MtlsHandler.Create(certificate, [fixture.Pki.Issuing, .. extraChain], fixture.Pki.Root);
        handler.SslOptions.AllowTlsResume = allowTlsResume;
        return new HttpClient(handler) { BaseAddress = new Uri(fixture.BaseUrl) };
    }

    [Fact]
    public async Task Billing_reads_orders()
    {
        using var http = Client("billing");
        using var response = await http.GetAsync("/orders", _ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Whoami_reports_the_workload_from_the_uri_san()
    {
        using var http = Client("billing");
        var body = await http.GetStringAsync("/whoami", _ct);
        Assert.Contains("\"workload\":\"spiffe://nippysoft.test/billing\"", body);
    }

    // AllowTlsResume = false gives this handler a TLS credential of its own: with the same options as the
    // handlers above, Windows reused a cached credential that carried their certificate (results/hostile.txt, H1b).
    [Fact]
    public async Task Handshake_refuses_a_client_without_certificate()
    {
        using var http = Client(null, allowTlsResume: false);
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync("/whoami", _ct));
    }

    [Fact]
    public async Task On_windows_a_handler_without_certificate_can_present_a_cached_one()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Observed with SChannel on Windows only.");
        using (var billing = Client("billing"))
        {
            Assert.Equal(HttpStatusCode.OK, (await billing.GetAsync("/whoami", _ct)).StatusCode);
        }

        using var anonymous = Client(null);
        var body = await anonymous.GetStringAsync("/whoami", _ct);
        Assert.Contains("\"workload\":\"spiffe://nippysoft.test/", body);
    }

    [Theory]
    [InlineData("billing-rogue")]
    [InlineData("billing-selfsigned")]
    [InlineData("billing-expired")]
    [InlineData("billing-future")]
    [InlineData("billing-serverauth")]
    [InlineData("billing-revoked")]
    public async Task Handshake_refuses_bad_client_certificates(string certificateName)
    {
        using var http = Client(certificateName);
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync("/whoami", _ct));
    }

    [Fact]
    public async Task Handshake_refuses_a_certificate_signed_by_a_leaf()
    {
        using var http = Client("billing-by-leaf", fixture.Pki.LoadPublic("billing"));
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync("/whoami", _ct));
    }

    [Fact]
    public async Task A_valid_certificate_is_not_permission_to_read_orders()
    {
        using var http = Client("reports");
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/whoami", _ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync("/orders", _ct)).StatusCode);
    }

    [Theory]
    [InlineData("billing-two-uris")]
    [InlineData("billing-cn-only")]
    public async Task Certificates_without_exactly_one_workload_uri_are_forbidden(string certificateName)
    {
        using var http = Client(certificateName);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync("/whoami", _ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync("/orders", _ct)).StatusCode);
    }

    [Fact]
    public async Task Forwarded_certificate_headers_are_ignored()
    {
        using var http = Client("reports");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/orders");
        request.Headers.Add("X-ARR-ClientCert", Convert.ToBase64String(fixture.Pki.LoadPublic("billing").RawData));
        Assert.Equal(HttpStatusCode.Forbidden, (await http.SendAsync(request, _ct)).StatusCode);
    }

    [Fact]
    public async Task Client_refuses_a_server_name_that_is_not_in_the_certificate()
    {
        using var http = Client("billing");
        var ex = await Assert.ThrowsAsync<HttpRequestException>(
            () => http.GetAsync(fixture.BaseUrl.Replace("localhost", "127.0.0.1") + "/whoami", _ct));
        Assert.IsType<AuthenticationException>(ex.InnerException);
    }

    [Fact]
    public async Task Client_refuses_a_server_certificate_from_another_ca()
    {
        var port = PkiFixture.FreePort();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, l => l.UseHttps(fixture.Pki.LoadWithKey("server-rogue"))));
        await using var rogue = builder.Build();
        rogue.MapGet("/", () => "rogue");
        await rogue.StartAsync(_ct);

        using var http = Client("billing");
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync($"https://localhost:{port}/", _ct));
        Assert.IsType<AuthenticationException>(ex.InnerException);
    }

    [Fact]
    public async Task Kestrel_without_a_validation_callback_rejects_a_ca_missing_from_the_machine_store()
    {
        var port = PkiFixture.FreePort();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, l => l.UseHttps(o =>
        {
            o.ServerCertificate = fixture.Pki.LoadWithKey("server");
            o.ServerCertificateChain = [fixture.Pki.Issuing];
            o.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        })));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync(_ct);

        using var http = Client("billing");
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync($"https://localhost:{port}/", _ct));
    }

    [Theory]
    [InlineData("billing", true, "NoError")]
    [InlineData("billing-rogue", false, "NotSignatureValid")]
    [InlineData("billing-selfsigned", false, "UntrustedRoot")]
    [InlineData("billing-expired", false, "NotTimeValid")]
    [InlineData("billing-future", false, "NotTimeValid")]
    [InlineData("billing-serverauth", false, "NotValidForUsage")]
    [InlineData("billing-revoked", false, "Revoked")]
    public void Validator_reports_the_chain_status(string certificateName, bool valid, string status)
    {
        var validator = new ClientCertificateValidator(fixture.Pki.Root, fixture.Pki.Issuing);
        var result = validator.Validate(fixture.Pki.LoadPublic(certificateName));
        Assert.Equal(valid, result.IsValid);
        Assert.Contains(status, result.Status);
    }

    [Fact]
    public void Validator_rejects_a_leaf_used_as_a_ca()
    {
        var validator = new ClientCertificateValidator(fixture.Pki.Root, fixture.Pki.Issuing);
        using var sent = new X509Chain();
        sent.ChainPolicy.ExtraStore.Add(fixture.Pki.LoadPublic("billing"));
        var result = validator.Validate(fixture.Pki.LoadPublic("billing-by-leaf"), sent);
        Assert.False(result.IsValid);
        Assert.Contains("InvalidBasicConstraints", result.Status);
    }

    // AIA: a certificate from an unknown CA names a URL for its issuer. Neither the server nor the client
    // code may download it. (A Windows client still downloads its own certificate's AIA URL while it builds its
    // chain: that request happens on the client's machine, not on the server; results/hostile.txt, H21o and H21.)
    [Fact]
    public async Task Server_code_does_not_download_the_issuer_named_by_a_client_certificate()
    {
        await using var aia = await Demo.Pki.AiaListener.StartAsync();
        using var http = Client("billing-aia");
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync("/whoami", _ct));
        Assert.DoesNotContain(aia.Hits, hit => hit.Process == System.Diagnostics.Process.GetCurrentProcess().ProcessName);
    }

    [Fact]
    public async Task Client_code_does_not_download_the_issuer_named_by_a_server_certificate()
    {
        await using var aia = await Demo.Pki.AiaListener.StartAsync();
        var port = PkiFixture.FreePort();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, l => l.UseHttps(fixture.Pki.LoadWithKey("server-aia"))));
        await using var server = builder.Build();
        server.MapGet("/", () => "aia server");
        await server.StartAsync(_ct);

        aia.Clear(); // Kestrel may try to download its own issuer at start-up; only the call counts here
        var start = DateTime.UtcNow;
        using var http = Client("billing");
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync($"https://localhost:{port}/", _ct));
        Assert.DoesNotContain(aia.Hits, hit => hit.At >= start && hit.Process == System.Diagnostics.Process.GetCurrentProcess().ProcessName);
    }

    // The issuing CA has pathlen:0, yet it signed a CA (subca). The chain must stop at leaf, issuing CA, root.
    [Fact]
    public void Validator_rejects_a_ca_below_the_issuing_ca()
    {
        var validator = new ClientCertificateValidator(fixture.Pki.Root, fixture.Pki.Issuing);
        using var sent = new X509Chain();
        sent.ChainPolicy.ExtraStore.Add(fixture.Pki.LoadPublic("subca"));
        var result = validator.Validate(fixture.Pki.LoadPublic("billing-under-subca"), sent);
        Assert.False(result.IsValid);
        Assert.Contains("UnexpectedChain", result.Status);
    }

    [Fact]
    public async Task Handshake_refuses_a_certificate_issued_below_the_issuing_ca()
    {
        using var http = Client("billing-under-subca", fixture.Pki.LoadPublic("subca"));
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync("/whoami", _ct));
    }

    [Theory]
    [InlineData("billing", 1, "spiffe://nippysoft.test/billing")]
    [InlineData("billing-two-uris", 2, null)]
    [InlineData("billing-cn-only", 0, null)]
    [InlineData("server", 0, null)]
    public void Identity_needs_exactly_one_uri_in_the_trust_domain(string certificateName, int uriCount, string? identity)
    {
        var certificate = fixture.Pki.LoadPublic(certificateName);
        Assert.Equal(uriCount, WorkloadIdentity.ReadUriNames(certificate).Count);
        Assert.Equal(identity, WorkloadIdentity.TryRead(certificate));
    }

    // SPIFFE ID standard, section 2.2. The URIs are written raw, so nothing normalizes them first.
    [Theory]
    [InlineData("spiffe://nippysoft.test/billing", true)]
    [InlineData("spiffe://nippysoft.test/team-a/billing_v2.1", true)]
    [InlineData("spiffe://nippysoft.test/Billing", true)]
    [InlineData("spiffe://nippysoft.test/...", true)]
    [InlineData("spiffe://nippysoft.test/../admin", false)]
    [InlineData("spiffe://nippysoft.test/billing/../admin", false)]
    [InlineData("spiffe://nippysoft.test/./billing", false)]
    [InlineData("spiffe://nippysoft.test/billing/.", false)]
    [InlineData("spiffe://nippysoft.test/billing?x=1", false)]
    [InlineData("spiffe://nippysoft.test/billing#admin", false)]
    [InlineData("spiffe://nippysoft.test/bill%69ng", false)]
    [InlineData("spiffe://nippysoft.test/billing/", false)]
    [InlineData("spiffe://nippysoft.test//billing", false)]
    [InlineData("spiffe://nippysoft.test/billing//x", false)]
    [InlineData("spiffe://nippysoft.test/bil ling", false)]
    [InlineData("spiffe://nippysoft.test/", false)]
    public void Identity_path_follows_the_spiffe_id_rules(string uri, bool accepted)
    {
        using var certificate = Demo.Pki.RawSanCertificate.WithUris(uri);
        Assert.Equal(accepted ? uri : null, WorkloadIdentity.TryRead(certificate));
    }
}
