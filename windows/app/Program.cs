using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.XamlTypeInfo;
using uniffi.vpnconnect_core;

namespace VPNConnect;

static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        // O MSI, antes de apagar o app (installer.wxs): sem janela e sem chamar o que já estiver aberto.
        if (args is ["--unregister-notifications"])
        {
            Notifications.Forget();
            return;
        }
        if (!SingleInstance.Claim(VpnconnectCoreMethods.DataDir()))
            return;
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(_ =>
        {
            SynchronizationContext.SetSynchronizationContext(
                new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
            new App();
        });
    }
}

/// O que o compilador de XAML geraria: quem dá ao WinUI os metadados dos controles. Sem o `partial`, o
/// Native AOT compila, mas o app morre ao abrir.
sealed partial class App : Application, IXamlMetadataProvider
{
    readonly XamlControlsXamlMetaDataProvider controls = new();
    MainWindow? window;

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        Resources.MergedDictionaries.Add(new XamlControlsResources());
        Resources.MergedDictionaries.Add(Styles.Load());
        // Sem a tarja que o contraste alto põe atrás de cada texto e que corta o realce das linhas e dos botões: todas
        // as cores daqui já são as do tema.
        HighContrastAdjustment = ApplicationHighContrastAdjustment.None;
        window = new MainWindow();
        window.Activate();
    }

    public IXamlType GetXamlType(Type type) => controls.GetXamlType(type);
    public IXamlType GetXamlType(string fullName) => controls.GetXamlType(fullName);
    public XmlnsDefinition[] GetXmlnsDefinitions() => controls.GetXmlnsDefinitions();
}
