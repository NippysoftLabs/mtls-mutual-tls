using System.Security.Cryptography.X509Certificates;

namespace Demo.Pki;

// Reads the files that certs/make-certs.sh writes: <name>.pem and <name>.key.
public sealed class PkiFiles(string directory)
{
    public string Directory { get; } = Path.GetFullPath(directory);

    public X509Certificate2 Root => LoadPublic("root");

    public X509Certificate2 Issuing => LoadPublic("issuing");

    public X509Certificate2 LoadPublic(string name) =>
        X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(Directory, name + ".pem")));

    // Certificate plus private key. On Windows, SChannel cannot use the ephemeral key that
    // CreateFromPemFile returns, so the pair goes through a PKCS#12 round trip in memory.
    public X509Certificate2 LoadWithKey(string name)
    {
        var pem = X509Certificate2.CreateFromPemFile(
            Path.Combine(Directory, name + ".pem"), Path.Combine(Directory, name + ".key"));
        if (!OperatingSystem.IsWindows())
        {
            return pem;
        }

        using (pem)
        {
            return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), password: null);
        }
    }
}
