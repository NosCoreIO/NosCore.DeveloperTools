using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace NosCore.ClientTools.Tests;

[TestClass]
public class ClientPatcherTests
{
    private static byte[] WithConstantString(string value, int padding = 16)
    {
        var payload = Encoding.ASCII.GetBytes(value);
        var bytes = new byte[padding + 8 + payload.Length + padding];
        bytes.AsSpan(padding, 4).Fill(0xFF);
        BitConverter.GetBytes(payload.Length).CopyTo(bytes, padding + 4);
        payload.CopyTo(bytes, padding + 8);
        return bytes;
    }

    private static string StringAt(byte[] bytes, int headerOffset)
    {
        var length = BitConverter.ToInt32(bytes, headerOffset + 4);
        return Encoding.ASCII.GetString(bytes, headerOffset + 8, length);
    }

    [TestMethod]
    public void TheServerAddressIsRewrittenWithItsLength()
    {
        var bytes = WithConstantString("79.110.84.250");

        var result = ClientPatcher.PatchServerAddress(bytes, "127.0.0.1");

        Assert.IsTrue(result.Success);
        Assert.AreEqual("127.0.0.1", StringAt(bytes, 16));
        Assert.AreEqual(0, bytes[16 + 8 + "127.0.0.1".Length]);
    }

    [TestMethod]
    public void AnAddressLongerThanEverySlotFailsAndChangesNothing()
    {
        var bytes = WithConstantString("10.0.0.1");
        var before = bytes.ToArray();

        var result = ClientPatcher.PatchServerAddress(bytes, "192.168.100.200");

        Assert.IsFalse(result.Success);
        CollectionAssert.AreEqual(before, bytes);
    }

    [TestMethod]
    public void AStringThatIsNotAnAddressIsLeftAlone()
    {
        var bytes = WithConstantString("version 1.2.3");
        var before = bytes.ToArray();

        var result = ClientPatcher.PatchServerAddress(bytes, "127.0.0.1");

        Assert.IsFalse(result.Success);
        CollectionAssert.AreEqual(before, bytes);
    }

    [TestMethod]
    public void TheGameforgeWrapperImportPointsAtTheStub()
    {
        var bytes = new byte[64];
        Encoding.ASCII.GetBytes("gf_wrapper.dll\0").CopyTo(bytes, 20);

        var result = ClientPatcher.PatchImportName(bytes);

        Assert.IsTrue(result.Success);
        Assert.AreEqual(GfStub.FileName, Encoding.ASCII.GetString(bytes, 20, GfStub.FileName.Length));
        Assert.AreEqual(0, bytes[20 + GfStub.FileName.Length]);
    }

    [TestMethod]
    public void ALaunchWithoutArgumentsJumpsToTheLoginBody()
    {
        var bytes = new byte[256];
        const int argcCheck = 16;
        byte[] argc = [0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x48, 0x0F, 0x8C, 0, 0, 0, 0];
        argc.CopyTo(bytes, argcCheck);
        const int compare = 96;
        byte[] loginCompare =
        [
            0xB9, 0x14, 0, 0, 0, 0xBA, 0x01, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x8B, 0x45, 0xCC, 0xBA, 0, 0, 0, 0,
            0xE8, 0, 0, 0, 0, 0x0F, 0x85
        ];
        loginCompare.CopyTo(bytes, compare);

        var result = ClientPatcher.PatchNoArgToPasswordLogin(bytes);

        Assert.IsTrue(result.Success);
        var jl = argcCheck + 11;
        var target = jl + 6 + BitConverter.ToInt32(bytes, jl + 2);
        Assert.AreEqual(compare + 34, target);
    }

    [TestMethod]
    public void AClientWithoutTheLoginCompareIsNotPatched()
    {
        var bytes = new byte[128];

        var result = ClientPatcher.PatchNoArgToPasswordLogin(bytes);

        Assert.IsFalse(result.Success);
    }
}
