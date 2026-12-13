using QRCoder;

namespace MultiSubManager.Services;

public sealed class QrCodeService
{
    public string MakeQrDataUri(string text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        using var gen = new QRCodeGenerator();
        using var data = gen.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data);
        var bytes = png.GetGraphic(8);
        return "data:image/png;base64," + Convert.ToBase64String(bytes);
    }
}
