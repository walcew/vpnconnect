using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using uniffi.vpnconnect_core;
using WinRT;
using Path = Microsoft.UI.Xaml.Shapes.Path;

namespace VPNConnect;

/// A marca do fabricante num ladrilho, numa cor só, para dizer com qual firewall o Profile conecta. Fica verde
/// no Profile conectado.
static class EngineTile
{
    // As marcas oficiais, as mesmas da casca do macOS: a da Fortinet vem do Simple Icons, e a da Check
    // Point, do logo no site dela.
    const string Fortinet =
        "F1 M0 9.785h6.788v4.454H0zm8.666-6.33h6.668v4.453H8.666zm0 12.637h6.668v4.454H8.666z" +
        "m8.522-6.307H24v4.454h-6.812zM2.792 3.455C1.372 3.814.265 5.404 0 7.425v.506h6.788V3.454z" +
        "M0 16.091v.554c.24 1.926 1.276 3.466 2.624 3.9h4.188v-4.454zm24-8.184v-.506c-.265-1.998-1.372-3.587" +
        "-2.792-3.972h-4.02v4.454H24zM21.376 20.57c1.324-.458 2.36-1.974 2.624-3.9v-.554h-6.812v4.454z";
    const string CheckPoint =
        "F1 M35.2 21.7c-1.8.9-4.1.8-6-.2l-5.2 7.1c.7.8 1 1.7 1.1 2.7 0 .9-.2 1.8-.7 2.6-1.3 2.1-4 2.7-6.1 1.3" +
        "-.2-.1-.4-.3-.6-.5 0 0-.1-.1-.2-.2-.1-.1-.2-.3-.3-.4 0 0 0-.1-.1-.2-.1-.2-.2-.4-.3-.6 0 0 0-.1 0-.2" +
        " 0-.2-.1-.3-.2-.5 0 0 0-.1 0-.2 0-.2 0-.4-.1-.7v-.2c0-.2 0-.4 0-.6h0c0-.4 0-.6.1-.8 0 0 0-.1 0-.2" +
        " 0-.2.2-.5.3-.7l-4.2-3.2-1.3 1.8-4.8-3.7 3.6-4.9 4.8 3.7-1.3 1.8 4.3 3.3c1.3-1.1 3.2-1.4 4.8-.5l5.2-7" +
        "c-2.1-2.1-2.6-5.4-1.1-8.1.3-.5.7-1 1.1-1.4-2.8-2-6.3-3.1-10-3.1C8 7.8 0 15.9 0 25.9c0 10 7.9 18.1" +
        " 17.8 18.1 9.8 0 17.8-8 17.9-18 0-1.5-.2-2.9-.5-4.2z" +
        "M44.2 11.2c-2.3 2.9-6.5 3.4-9.4 1-2.9-2.3-3.3-6.6-1-9.5 2.3-2.9 6.5-3.4 9.4-1 2.9 2.3 3.3 6.6 1 9.5z";

    public static UIElement Create(Engine engine, bool connected) => new Border
    {
        Style = Styles.Get(connected ? "ConnectedTileStyle" : "EngineTileStyle"),
        Child = new Path
        {
            Style = Styles.Get(connected ? "ConnectedMarkStyle" : "EngineMarkStyle"),
            Data = XamlBindingHelper.ConvertValue(typeof(Geometry), engine switch
            {
                Engine.Fortinet => Fortinet,
                Engine.Checkpoint => CheckPoint,
                _ => throw new ArgumentOutOfRangeException(nameof(engine)),
            }).As<Geometry>(),
        },
    };
}
