using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using NosCore.Archive;
using NosCore.DeveloperTools.Services;

namespace NosCore.ClientTools.Tests;

[TestClass]
public class NosMallUrlPatcherTests
{
    [TestMethod]
    public void PatchingTheUrlKeepsTheOtherLinesByteForByte()
    {
        // 0xB3 and 0xE6 are Polish letters in the client's code page and no valid UTF-8.
        byte[] otherLine = [(byte)'\r', (byte)'1', 0x0B, 0xB3, 0xE6];
        byte[] Content(string url) => [.. otherLine, .. Encoding.ASCII.GetBytes($"\r2553\v{url}?sid=%s\r")];
        var archive = NosArchive.Write([new NosArchive.Entry(0, "conststring.dat", 0, Content("https://old.example/Mall"))]);

        var result = NosMallUrlPatcher.Patch(archive, "http://localhost:5000/Mall");

        Assert.IsNotNull(result.Output, result.Log);
        CollectionAssert.AreEqual(Content("http://localhost:5000/Mall"), NosArchive.Read(result.Output)[0].Content);
    }

    [TestMethod]
    public void AUrlTheFileCannotHoldIsRefused()
    {
        var archive = NosArchive.Write([new NosArchive.Entry(0, "conststring.dat", 0, "\r2553\vhttps://old.example/Mall\r"u8.ToArray())]);

        Assert.IsFalse(NosMallUrlPatcher.Patch(archive, "http://\u0100.example/Mall").Success);
    }
}
