using Net.Codecrete.QrCodeGenerator;

namespace MindAttic.Authentication.Services;

/// <summary>
/// Renders text (an otpauth:// URI) as an inline, embeddable SVG QR code fragment -- no XML prolog, so it
/// can go straight into a Razor <see cref="Microsoft.AspNetCore.Components.MarkupString"/> (M.AUTH-T58).
/// </summary>
public static class QrCodeSvg
{
    public static string Render(string text, int pixelSize = 220, int borderModules = 2)
    {
        var qr = QrCode.EncodeText(text, QrCode.Ecc.Medium);
        var svg = qr.ToSvgString(borderModules);

        var tagStart = svg.IndexOf("<svg", StringComparison.Ordinal);
        if (tagStart < 0) return svg;
        var fragment = svg[tagStart..];

        var tagEnd = fragment.IndexOf('>');
        if (tagEnd < 0) return fragment;
        var openTag = fragment[..tagEnd];
        if (!openTag.Contains("width=", StringComparison.Ordinal))
            openTag += $" width=\"{pixelSize}\" height=\"{pixelSize}\"";
        return openTag + fragment[tagEnd..];
    }
}
