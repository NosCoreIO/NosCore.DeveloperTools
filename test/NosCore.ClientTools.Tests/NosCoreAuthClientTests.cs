using System.Net;
using System.Net.Security;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace NosCore.ClientTools.Tests;

[TestClass]
public class NosCoreAuthClientTests
{
    [TestMethod]
    [DataRow("https://127.0.0.1:7001/", SslPolicyErrors.RemoteCertificateChainErrors, false, true)]
    [DataRow("https://localhost:7001/", SslPolicyErrors.RemoteCertificateNameMismatch, false, true)]
    [DataRow("https://play.example/", SslPolicyErrors.None, false, true)]
    [DataRow("https://play.example/", SslPolicyErrors.RemoteCertificateChainErrors, false, false)]
    [DataRow("https://play.example/", SslPolicyErrors.RemoteCertificateChainErrors, true, true)]
    public void AnUntrustedCertificateIsOnlyTakenFromThisComputer(string address, SslPolicyErrors errors, bool acceptAny, bool accepted)
    {
        Assert.AreEqual(accepted, NosCoreAuthClient.AcceptsCertificate(new Uri(address), errors, acceptAny));
    }

    [TestMethod]
    public async Task TheLogHoldsNeitherThePasswordNorTheCodes()
    {
        var log = new List<string>();
        using var client = new NosCoreAuthClient("http://127.0.0.1", log.Add, new AcceptingServer());

        var result = await client.AuthenticateAsync("player", "s3cret", "EN", "en_US", "123456", CancellationToken.None);

        Assert.AreEqual("login-code", result.AuthCode);
        var text = string.Join('\n', log);
        foreach (var secret in new[] { "s3cret", "123456", "bearer-token", "login-code" })
        {
            Assert.DoesNotContain(secret, text);
        }
    }

    private sealed class AcceptingServer : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"token":"bearer-token","platformGameAccountId":"1","code":"login-code"}"""),
            });
    }
}
