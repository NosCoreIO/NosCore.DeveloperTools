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
}
