using Demo.Pki;
using Orders.Api;

var app = OrdersApp.Build(args);

// Demo only: this process also publishes the CRLs, standing in for the CA that does it in a real deployment.
await using var crl = await CrlHost.StartAsync(app.Services.GetRequiredService<PkiFiles>());
await app.RunAsync();
