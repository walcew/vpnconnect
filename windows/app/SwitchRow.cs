using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;

namespace VPNConnect;

/// Um interruptor com o rótulo e a explicação. O estado em palavras fica antes dele, como nas Configurações do
/// Windows.
sealed partial class SwitchRow : Grid
{
    readonly TextBlock label = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly TextBlock help = new() { Style = Styles.Get("SecondaryCaptionStyle") };
    /// O que o snapshot diz, ou o que a pessoa acabou de escolher, até chegar o próximo.
    bool on;

    /// A margem tira a folga que ele guarda para o próprio texto, que aqui vai à esquerda.
    public ToggleSwitch Switch { get; } = new() { MinWidth = 0, Margin = new Thickness(0, 0, -12, 0), VerticalAlignment = VerticalAlignment.Center };

    public SwitchRow(Action<bool>? changed = null)
    {
        var (onWord, offWord) = (Switch.OnContent, Switch.OffContent);
        (Switch.OnContent, Switch.OffContent) = (null, null);
        var state = new ContentPresenter { VerticalAlignment = VerticalAlignment.Center };
        void ShowState() => state.Content = Switch.IsOn ? onWord : offWord;
        Switch.Toggled += (_, _) =>
        {
            ShowState();
            // O valor que veio do Rust não volta para ele.
            if (Switch.IsOn != on)
            {
                on = Switch.IsOn;
                changed?.Invoke(on);
            }
        };
        ShowState();
        // O leitor já diz o estado do interruptor.
        AutomationProperties.SetAccessibilityView(state, AccessibilityView.Raw);
        var texts = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { label, help } };
        ColumnSpacing = 12;
        ColumnDefinitions.Add(new ColumnDefinition());
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        SetColumn(state, 1);
        SetColumn(Switch, 2);
        Children.Add(texts);
        Children.Add(state);
        Children.Add(Switch);
    }

    public void Describe(string name, string explanation)
    {
        label.Text = name;
        help.Text = explanation;
        AutomationProperties.SetName(Switch, name);
        AutomationProperties.SetHelpText(Switch, explanation);
    }

    public void Render(uniffi.vpnconnect_core.Switch row)
    {
        Describe(row.Label, row.Help);
        // Também devolve o interruptor quando a gravação é recusada.
        on = row.On;
        Switch.IsOn = row.On;
    }
}
