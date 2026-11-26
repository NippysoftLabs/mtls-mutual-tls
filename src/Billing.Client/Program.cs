using Billing.Client;
using Demo.Pki;

// Usage: dotnet run --project src/Billing.Client -- [pki-directory] [base-url]
var pki = new PkiFiles(args.Length > 0 ? args[0] : Path.Combine("certs", "out"));
var baseAddress = new Uri(args.Length > 1 ? args[1] : "https://localhost:5443");

using var http = new HttpClient(MtlsHandler.Create(pki.LoadWithKey("billing"), [pki.Issuing], pki.Root))
{
    BaseAddress = baseAddress,
};

Console.WriteLine(await http.GetStringAsync("/whoami"));
Console.WriteLine(await http.GetStringAsync("/orders"));
