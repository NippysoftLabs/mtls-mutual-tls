using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Orders.Api.Security;

// The TLS-level check for client certificates. Trust comes only from our root, never from the machine store.
public sealed class ClientCertificateValidator(X509Certificate2 root, X509Certificate2 issuing)
{
    public static readonly Oid ClientAuthentication = new("1.3.6.1.5.5.7.3.2");

    public X509ChainPolicy CreatePolicy()
    {
        var policy = new X509ChainPolicy
        {
            // Chain to our root only.
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            // Check revocation with the CRL named in each certificate; with no CRL for the issuer, the chain fails.
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(5),
            // Never download an issuer named in the client's own certificate (AIA): ours is in ExtraStore.
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.Add(root);
        policy.ExtraStore.Add(issuing);
        // The certificate must allow TLS client authentication: the clientAuth EKU, or no EKU at all.
        policy.ApplicationPolicy.Add(ClientAuthentication);
        return policy;
    }

    // sentChain: the chain SslStream built from what the client sent; only its certificates are reused,
    // as untrusted intermediates. X509Chain checks dates, signatures and CA flags.
    public ValidationResult Validate(X509Certificate2 certificate, X509Chain? sentChain = null)
    {
        using var chain = new X509Chain { ChainPolicy = CreatePolicy() };
        if (sentChain is not null)
        {
            foreach (var element in sentChain.ChainPolicy.ExtraStore)
            {
                chain.ChainPolicy.ExtraStore.Add(element);
            }
        }

        var valid = chain.Build(certificate);
        var problems = chain.ChainStatus
            .Where(s => s.Status != X509ChainStatusFlags.NoError)
            .Select(s => s.Status.ToString())
            .Distinct()
            .ToList();

        // Our PKI has one issuing CA, so the chain must be exactly leaf, issuing CA, root. The issuing CA's
        // pathlen:0 should already stop a CA signed by it; this check does not depend on the platform enforcing it.
        var elements = chain.ChainElements;
        if (elements.Count != 3 || !elements[1].Certificate.RawDataMemory.Span.SequenceEqual(issuing.RawDataMemory.Span))
        {
            valid = false;
            problems.Add($"UnexpectedChain ({elements.Count} certificates)");
        }

        return new ValidationResult(valid, problems.Count == 0 ? "NoError" : string.Join(", ", problems));
    }

    public sealed record ValidationResult(bool IsValid, string Status);
}
