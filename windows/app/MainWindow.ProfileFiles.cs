using Microsoft.Windows.Storage.Pickers;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Os seletores do Arquivo de Profile, que são da casca. Quem o lê e o grava é o Rust: daqui só sai o caminho.
sealed partial class MainWindow
{
    /// Até o primeiro aparecer, um segundo clique abriria outro.
    bool picking;

    void ImportProfile() => Pick(
        async type =>
        {
            var picker = new FileOpenPicker(AppWindow.Id);
            picker.FileTypeChoices.Add(type.Label, new List<string> { "." + type.Extension });
            return (await picker.PickSingleFileAsync())?.Path;
        },
        facade.ImportProfile);

    void ExportProfile(string profileId, string fileName) => Pick(
        async type =>
        {
            var picker = new FileSavePicker(AppWindow.Id) { SuggestedFileName = fileName, DefaultFileExtension = "." + type.Extension };
            picker.FileTypeChoices.Add(type.Label, new List<string> { "." + type.Extension });
            return (await picker.PickSaveFileAsync())?.Path;
        },
        path => facade.ExportProfile(profileId, path));

    async void Pick(Func<ProfileFileType, Task<string?>> pick, Action<string> picked)
    {
        if (picking)
            return;
        picking = true;
        try
        {
            if (await pick(VpnconnectCoreMethods.ProfileFileType()) is { Length: > 0 } path)
                picked(path);
        }
        finally
        {
            picking = false;
        }
    }
}
