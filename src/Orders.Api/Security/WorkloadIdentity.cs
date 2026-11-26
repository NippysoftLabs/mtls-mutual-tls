using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Orders.Api.Security;

// The caller's identity is the URI in the certificate's Subject Alternative Name (SPIFFE style),
// not the subject common name: any CA we trust could put any text in the CN.
public static class WorkloadIdentity
{
    public const string TrustDomain = "spiffe://nippysoft.test/";

    // Exactly one URI SAN, inside our trust domain, with a non-empty path. Anything else: null.
    public static string? TryRead(X509Certificate2 certificate)
    {
        IReadOnlyList<string> uris;
        try
        {
            uris = ReadUriNames(certificate);
        }
        catch (AsnContentException)
        {
            return null;
        }

        if (uris.Count != 1)
        {
            return null;
        }

        var uri = uris[0];
        return uri.StartsWith(TrustDomain, StringComparison.Ordinal) && uri.Length > TrustDomain.Length ? uri : null;
    }

    // RFC 5280, section 4.2.1.6: GeneralNames is a SEQUENCE; a URI is [6] IA5String.
    public static IReadOnlyList<string> ReadUriNames(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions["2.5.29.17"];
        if (extension is null)
        {
            return [];
        }

        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        var names = reader.ReadSequence();
        reader.ThrowIfNotEmpty();

        var uriTag = new Asn1Tag(TagClass.ContextSpecific, 6);
        var uris = new List<string>();
        while (names.HasData)
        {
            if (names.PeekTag() == uriTag)
            {
                uris.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, uriTag));
            }
            else
            {
                names.ReadEncodedValue();
            }
        }

        return uris;
    }
}
