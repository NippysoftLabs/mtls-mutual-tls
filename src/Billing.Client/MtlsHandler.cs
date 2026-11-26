using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Billing.Client;

public static class MtlsHandler
{
    public static readonly Oid ServerAuthentication = new("1.3.6.1.5.5.7.3.1");

    // clientCertificate: our certificate with its private key; clientChain: the intermediates to send with it.
    // trustedRoot: the only root the server certificate may chain to.
    public static SocketsHttpHandler Create(
        X509Certificate2? clientCertificate, X509Certificate2Collection clientChain, X509Certificate2 trustedRoot)
    {
        // Validate the server against our root instead of turning validation off: SslStream builds the chain
        // with this policy (our root, serverAuth EKU, dates, CRL) and also checks the host name.
        var serverPolicy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(5),
            // Never download an issuer named in the server's certificate (AIA): the server sends its chain.
            DisableCertificateDownloads = true,
        };
        serverPolicy.CustomTrustStore.Add(trustedRoot);
        serverPolicy.ApplicationPolicy.Add(ServerAuthentication);

        return new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificateContext = clientCertificate is null
                    ? null
                    : SslStreamCertificateContext.Create(clientCertificate, clientChain, offline: true),
                CertificateChainPolicy = serverPolicy,
            },
            // A pooled connection keeps the certificate it was opened with; new connections pick up a new handler's one.
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
    }
}
