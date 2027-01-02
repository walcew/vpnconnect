using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using uniffi.vpnconnect_core;

namespace VPNConnect;

/// Os pedidos de login do snapshot na vaga de diálogo, um por vez.
sealed class LoginDialogs(DialogSlot slot, Facade facade)
{
    /// O que está aberto. Fechando, já não é este: o pedido que chegar abre outro.
    LoginDialog? shown;
    /// O último pedido que abriu: respondido, ele não reabre com um snapshot de antes da resposta.
    ulong last;

    public void Render(Snapshot snapshot)
    {
        if (snapshot.Request is { } request)
        {
            // O novo código ocupa o diálogo do recusado; um certificado pede outro diálogo.
            if (shown is not null && (request.Id == last || shown.Checking && request.Input is LoginInput.Code))
                shown.Render(request);
            else if (request.Id != last)
                Show(request);
            last = request.Id;
        }
        // O gateway ainda pode recusar o código: o diálogo espera aberto.
        else if (snapshot.CheckingCode is { } checking)
            shown?.Check(checking);
        else if (shown is not null)
        {
            slot.Close(shown.View);
            shown = null;
        }
    }

    void Show(LoginRequest request)
    {
        var dialog = shown = new LoginDialog(request, facade);
        dialog.View.Closing += (_, _) =>
        {
            if (shown == dialog)
                shown = null;
        };
        slot.ShowLogin(dialog.View);
    }
}

/// O que um login pede à pessoa: um código, a confiança num certificado ou a opção de login. Quem o fecha é a pessoa, com um botão,
/// ou o Rust, que desiste do pedido.
sealed class LoginDialog
{
    readonly Facade facade;
    readonly TextBlock message = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly TextBox code = new()
    {
        CharacterSpacing = 140,
        // O que se digita aqui não vai para o corretor nem para o dicionário.
        IsSpellCheckEnabled = false,
        IsTextPredictionEnabled = false,
    };
    /// No lugar do `code` quando o código não pode aparecer enquanto se digita.
    readonly PasswordBox hiddenCode = new() { CharacterSpacing = 140 };
    /// Sob o campo: o que há de errado no código, ou que ele está sendo conferido.
    readonly TextBlock note = new() { Visibility = Visibility.Collapsed };
    LoginRequest request;

    public ContentDialog View { get; }

    bool Hidden => request.Input is LoginInput.Code { Hidden: true };
    string Typed => Hidden ? hiddenCode.Password : code.Text;
    Control Field => Hidden ? hiddenCode : code;

    /// O código saiu, e o gateway ainda o confere.
    public bool Checking { get; private set; }

    public LoginDialog(LoginRequest request, Facade facade)
    {
        this.request = request;
        this.facade = facade;
        AutomationProperties.SetLiveSetting(message, AutomationLiveSetting.Polite);
        AutomationProperties.SetLiveSetting(note, AutomationLiveSetting.Assertive);
        // Com a margem do ContentDialog, os 448 do desenho.
        var content = new StackPanel { Width = 398, Spacing = 16, Children = { message } };
        View = new ContentDialog { Title = request.Title, Content = content, CloseButtonText = request.Cancel };
        View.CloseButtonClick += (_, _) => facade.CancelRequest(this.request.Id);
        switch (request.Input)
        {
            case LoginInput.Code:
                code.TextChanged += (_, _) => RenderCode();
                hiddenCode.PasswordChanged += (_, _) => RenderCode();
                content.Children.Add(new StackPanel { Spacing = 6, Children = { code, hiddenCode, note } });
                View.DefaultButton = ContentDialogButton.Primary;
                View.PrimaryButtonClick += (_, e) =>
                {
                    // Aberto até o Rust responder: o código pode ser recusado.
                    e.Cancel = true;
                    facade.SubmitCode(this.request.Id, Typed);
                };
                break;
            case LoginInput.Certificate input:
                content.Children.Add(new Border
                {
                    Style = Styles.Get("CardStyle"),
                    Padding = new Thickness(16, 12, 16, 12),
                    Child = new StackPanel
                    {
                        Spacing = 4,
                        Children =
                        {
                            new TextBlock { Style = Styles.Get("SecondaryCaptionStyle"), Text = input.Label },
                            new TextBlock { Style = Styles.Get("FingerprintStyle"), Text = input.Fingerprint },
                        },
                    },
                });
                // Enter cancela: confiar é sempre um clique, ou o botão escolhido com o teclado.
                View.DefaultButton = ContentDialogButton.Close;
                View.PrimaryButtonClick += (_, _) => facade.TrustCertificate(this.request.Id);
                break;
            case LoginInput.Choice input:
                var options = new RadioButtons();
                AutomationProperties.SetName(options, input.Label);
                foreach (var option in input.Options)
                    options.Items.Add(Option(option));
                options.SelectedIndex = 0;
                // O gateway pode oferecer muitas: a lista rola, e os botões seguem à vista. Nesta altura, a última
                // aparece cortada e mostra que há mais.
                content.Children.Add(new ScrollViewer { MaxHeight = 230, Content = options });
                View.DefaultButton = ContentDialogButton.Primary;
                View.PrimaryButtonClick += (_, _) => facade.ChooseLoginOption(this.request.Id, input.Options[options.SelectedIndex].Id);
                break;
        }
        Render(request);
    }

    /// O nome e, embaixo, o id, que é o que o administrador costuma informar.
    static RadioButton Option(LoginOption option)
    {
        var button = new RadioButton
        {
            Content = new StackPanel
            {
                Children =
                {
                    new TextBlock { Text = option.Name, TextWrapping = TextWrapping.Wrap },
                    new TextBlock { Style = Styles.Get("SecondaryCaptionStyle"), Text = option.Id, TextWrapping = TextWrapping.Wrap },
                },
            },
        };
        AutomationProperties.SetName(button, $"{option.Name}, {option.Id}");
        // O `RadioButtons` troca o foco pelas setas sem rolar a lista.
        button.GotFocus += (_, _) => button.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false });
        return button;
    }

    /// O pedido como está agora ou, com o código recusado, o que o gateway fez no lugar dele, com o campo vazio.
    public void Render(LoginRequest request)
    {
        this.request = request;
        View.Title = request.Title;
        View.PrimaryButtonText = request.Confirm;
        Tell(message, request.Message);
        if (request.Input is LoginInput.Code input)
        {
            code.Header = hiddenCode.Header = input.Label;
            code.PlaceholderText = hiddenCode.PlaceholderText = input.Placeholder;
            code.Visibility = input.Hidden ? Visibility.Collapsed : Visibility.Visible;
            hiddenCode.Visibility = input.Hidden ? Visibility.Visible : Visibility.Collapsed;
        }
        if (Checking)
        {
            Checking = false;
            code.IsReadOnly = false;
            code.Text = hiddenCode.Password = "";
            // O campo que acabou de aparecer só aceita o foco depois do layout.
            Field.UpdateLayout();
            Field.Focus(FocusState.Programmatic);
        }
        if (request.Input is LoginInput.Code)
            RenderCode();
    }

    public void Check(string text)
    {
        // Um controle desabilitado passa o foco ao Cancel, e um segundo Enter desistiria do login: o foco sai do
        // Continue antes, e o campo só fica para leitura. O de senha não tem esse modo: o que se digitar nele se perde.
        if (!Checking)
            Field.Focus(FocusState.Programmatic);
        Checking = true;
        code.IsReadOnly = true;
        View.IsPrimaryButtonEnabled = false;
        ShowNote(text, "SecondaryCaptionStyle");
    }

    void RenderCode()
    {
        if (Checking)
            return;
        var check = VpnconnectCoreMethods.CheckCode(Typed);
        View.IsPrimaryButtonEnabled = check.Ready;
        ShowNote(check.Problem ?? request.Error ?? "", "CriticalCaptionStyle");
    }

    void ShowNote(string text, string style)
    {
        note.Style = Styles.Get(style);
        note.Visibility = text == "" ? Visibility.Collapsed : Visibility.Visible;
        Tell(note, text);
    }

    /// Troca o texto, e o Narrator o diz sem o foco sair do campo.
    public static void Tell(TextBlock block, string text)
    {
        if (block.Text == text)
            return;
        block.Text = text;
        // Vazio, ele está escondido, e sem o objeto de acessibilidade.
        if (text != "")
            FrameworkElementAutomationPeer.CreatePeerForElement(block).RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
