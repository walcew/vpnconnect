using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using uniffi.vpnconnect_core;
using Windows.System;

namespace VPNConnect;

/// Um atalho da janela principal e como ele aparece. O rótulo, o comando e quando ele vale são do Rust; a tecla é da
/// casca.
sealed record Shortcut(string Keys, VirtualKey Key, VirtualKeyModifiers Modifiers = VirtualKeyModifiers.None)
{
    const VirtualKeyModifiers Ctrl = VirtualKeyModifiers.Control;

    public static readonly Shortcut NewProfile = new("Ctrl+N", VirtualKey.N, Ctrl);
    public static readonly Shortcut Connect = new("Ctrl+K", VirtualKey.K, Ctrl);
    public static readonly Shortcut Disconnect = new("Ctrl+Shift+K", VirtualKey.K, Ctrl | VirtualKeyModifiers.Shift);
    public static readonly Shortcut Edit = new("Ctrl+I", VirtualKey.I, Ctrl);
    public static readonly Shortcut Delete = new("Del", VirtualKey.Delete);
    public static readonly Shortcut ShowLog = new("Ctrl+L", VirtualKey.L, Ctrl);
    // A vírgula, que o `VirtualKey` não nomeia.
    public static readonly Shortcut Settings = new("Ctrl+,", (VirtualKey)188, Ctrl);
    public static readonly Shortcut Help = new("F1", VirtualKey.F1);

    /// O de um botão da janela, que age sobre o Profile selecionado.
    public static Shortcut? Of(Command command) => command switch
    {
        Command.NewProfile => NewProfile,
        Command.Connect => Connect,
        Command.Disconnect => Disconnect,
        Command.EditProfile { FocusNetworks: false } => Edit,
        Command.ShowLog => ShowLog,
        _ => null,
    };

    /// Diz o atalho na dica do botão e ao leitor de tela.
    public static void Describe(Button button, string label, Shortcut? shortcut)
    {
        ToolTipService.SetToolTip(button, shortcut is null ? null : $"{label} ({shortcut.Keys})");
        AutomationProperties.SetAcceleratorKey(button, shortcut?.Keys ?? "");
    }

    /// Diz o atalho ao lado do item do menu.
    public void Describe(MenuFlyoutItem item)
    {
        item.KeyboardAcceleratorTextOverride = Keys;
        AutomationProperties.SetAcceleratorKey(item, Keys);
    }
}

/// Os atalhos valem na janela principal inteira, com o painel, Settings ou o editor à vista, esteja o foco onde
/// estiver.
sealed partial class MainWindow
{
    AppCommands? commands;
    /// A última tecla é a repetição de uma segurada.
    bool held;

    void SetUpShortcuts(DialogSlot slot)
    {
        // As dicas são as dos botões, e não uma na janela toda.
        root.KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
        root.PreviewKeyDown += (_, e) => held = e.KeyStatus.WasKeyDown;
        // Dentro do menu More, as teclas não passam por aqui, e a marca da anterior engoliria o atalho.
        root.PreviewKeyUp += (_, _) => held = false;

        void On(Shortcut shortcut, Func<bool> act)
        {
            var accelerator = new KeyboardAccelerator { Key = shortcut.Key, Modifiers = shortcut.Modifiers };
            accelerator.Invoked += (_, e) =>
            {
                var again = held;
                held = false;
                // Com um diálogo, a janela espera a resposta dele; o menu de uma linha é de um Profile que pode não ser
                // o selecionado. Uma tecla segurada age uma vez só: o F1 abriria um navegador atrás do outro.
                e.Handled = !slot.Busy && !sidebar.MenuIsOpen && (again || act());
            };
            root.KeyboardAccelerators.Add(accelerator);
        }
        bool Run(PanelButton? button)
        {
            if (button is not { Enabled: true })
                return false;
            ClosePopups();
            Perform(button.Command);
            return true;
        }
        // O menu More, e a dica do botão sob o mouse, que ficaria na tela com ele já escondido.
        void ClosePopups()
        {
            foreach (var popup in VisualTreeHelper.GetOpenPopupsForXamlRoot(root.XamlRoot))
                popup.IsOpen = false;
        }
        // Com o painel escondido, nenhum Profile está marcado na janela.
        PanelButton? OfSelected(PanelButton? button) => panel.Visibility == Visibility.Visible ? button : null;

        On(Shortcut.NewProfile, () => Run(commands?.NewProfile));
        On(Shortcut.Connect, () => Run(OfSelected(commands?.Connect)));
        On(Shortcut.Disconnect, () => Run(commands?.Disconnect));
        On(Shortcut.Edit, () => Run(OfSelected(commands?.Edit)));
        On(Shortcut.Delete, () => Run(OfSelected(commands?.Delete)));
        On(Shortcut.ShowLog, () => Run(commands?.ShowLog));
        On(Shortcut.Settings, () =>
        {
            ClosePopups();
            ShowSettings();
            return true;
        });
        On(Shortcut.Help, () =>
        {
            ClosePopups();
            OpenUrl(VpnconnectCoreMethods.AppMenuTexts().HelpUrl);
            return true;
        });
    }
}
