using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class QrCodeServiceTests
{
    [Fact]
    public void MakeQrDataUri_ProducesValidPngBase64()
    {
        var svc = new QrCodeService();
        var uri = svc.MakeQrDataUri("https://example.com/sub/abc123/clash");
        Assert.StartsWith("data:image/png;base64,", uri);

        var b64 = uri["data:image/png;base64,".Length..];
        var bytes = Convert.FromBase64String(b64);
        Assert.True(bytes.Length > 8);
        // PNG magic bytes: 89 50 4E 47
        Assert.Equal(0x89, bytes[0]);
        Assert.Equal((byte)'P', bytes[1]);
        Assert.Equal((byte)'N', bytes[2]);
        Assert.Equal((byte)'G', bytes[3]);
    }
}
