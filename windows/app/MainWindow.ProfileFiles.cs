using Microsoft.Windows.Storage.Pickers;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Os seletores do Arquivo de Profile e, na importação, também do .ovpn, que são da casca. Quem o lê e o grava é o Rust: daqui
/// só sai o caminho.
sealed partial class MainWindow
{
    /// Até o primeiro aparecer, um segundo clique abriria outro.
    bool picking;

    void ImportProfile() => Pick(
        async () =>
        {
            var picker = new FileOpenPicker(AppWindow.Id);
            var types = VpnconnectCoreMethods.ImportFileTypes();
            // Um tipo só, com todas: separadas, a lista abriria sem mostrar os .ovpn.
            picker.FileTypeChoices.Add(
                string.Join(", ", types.Select(type => type.Label)), types.Select(type => "." + type.Extension).ToList());
            return (await picker.PickSingleFileAsync())?.Path;
        },
        facade.ImportProfile);

    void ExportProfile(string profileId, string fileName) => Pick(
        async () =>
        {
            var type = VpnconnectCoreMethods.ProfileFileType();
            var picker = new FileSavePicker(AppWindow.Id) { SuggestedFileName = fileName, DefaultFileExtension = "." + type.Extension };
            picker.FileTypeChoices.Add(type.Label, new List<string> { "." + type.Extension });
            return (await picker.PickSaveFileAsync())?.Path;
        },
        path => facade.ExportProfile(profileId, path));

    async void Pick(Func<Task<string?>> pick, Action<string> picked)
    {
        if (picking)
            return;
        picking = true;
        try
        {
            if (await pick() is { Length: > 0 } path)
                picked(path);
        }
        finally
        {
            picking = false;
        }
    }
}
