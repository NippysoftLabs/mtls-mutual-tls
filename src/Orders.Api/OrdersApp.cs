using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using Demo.Pki;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Orders.Api.Security;

namespace Orders.Api;

public static class OrdersApp
{
    public const string WorkloadClaim = "workload";
    public const string BillingWorkload = WorkloadIdentity.TrustDomain + "billing";

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var pki = new PkiFiles(builder.Configuration["Pki:Directory"]
            ?? Path.Combine(builder.Environment.ContentRootPath, "..", "..", "certs", "out"));
        var port = builder.Configuration.GetValue("Mtls:Port", 5443);
        var root = pki.Root;
        var issuing = pki.Issuing;
        var validator = new ClientCertificateValidator(root, issuing);
        ILogger? tlsLogger = null;
        builder.Services.AddSingleton(pki);

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.ListenLocalhost(port, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = pki.LoadWithKey("server");
                https.ServerCertificateChain = [issuing];
                // Request a client certificate in the handshake; no certificate, no connection.
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                // SslStream builds a chain before the callback runs; give it our policy too, so that chain
                // never downloads what the client's certificate points to (AIA). Not supported with HTTP/3.
                https.OnAuthenticate = (_, ssl) => ssl.CertificateChainPolicy = validator.CreatePolicy();
                // Once this callback is set, Kestrel no longer rejects on its own SslPolicyErrors
                // (built against the machine store): the callback alone decides, so it checks our chain.
                https.ClientCertificateValidation = (certificate, chain, _) =>
                {
                    var result = validator.Validate(certificate, chain);
                    tlsLogger?.LogDebug("TLS client certificate check {Serial}: {Status}", certificate.SerialNumber, result.Status);
                    if (!result.IsValid)
                    {
                        tlsLogger?.LogWarning("TLS rejected client certificate {Subject} ({Serial}): {Status}",
                            certificate.Subject, certificate.SerialNumber, result.Status);
                    }

                    return result.IsValid;
                };
            }));
        });

        builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
            .AddCertificate(options =>
            {
                // The handler checks the chain again with the same trust, then maps the certificate to a user.
                options.AllowedCertificateTypes = CertificateTypes.Chained;
                options.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
                options.CustomTrustStore = [root];
                options.AdditionalChainCertificates = [issuing];
                options.RevocationMode = X509RevocationMode.Online;
                options.Events = new CertificateAuthenticationEvents
                {
                    OnCertificateValidated = context =>
                    {
                        var workload = WorkloadIdentity.TryRead(context.ClientCertificate);
                        if (workload is null)
                        {
                            context.Fail($"The certificate must carry exactly one URI SAN under {WorkloadIdentity.TrustDomain}.");
                            return Task.CompletedTask;
                        }

                        context.Principal = new ClaimsPrincipal(new ClaimsIdentity(
                            [new Claim(WorkloadClaim, workload), new Claim(ClaimTypes.Name, workload)],
                            context.Scheme.Name));
                        context.Success();
                        return Task.CompletedTask;
                    },
                };
            });

        // A valid certificate proves who is calling; this policy decides what that caller may do.
        builder.Services.AddAuthorizationBuilder()
            .AddPolicy("orders:read", policy => policy.RequireClaim(WorkloadClaim, BillingWorkload))
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        var app = builder.Build();
        tlsLogger = app.Logger;

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/orders", () => new[] { new Order(1001, 250.00m), new Order(1002, 74.90m) })
            .RequireAuthorization("orders:read");

        app.MapGet("/whoami", (HttpContext http) =>
        {
            var certificate = http.Connection.ClientCertificate;
            return new WhoAmI(
                http.User.FindFirstValue(WorkloadClaim),
                certificate?.SerialNumber,
                certificate?.NotAfter.ToUniversalTime().ToString("O"),
                http.Features.Get<ITlsHandshakeFeature>()?.Protocol.ToString());
        });

        return app;
    }

    public sealed record Order(int Id, decimal Total);

    public sealed record WhoAmI(string? Workload, string? Serial, string? NotAfter, string? Tls);
}
