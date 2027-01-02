using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using uniffi.vpnconnect_core;
using Windows.System;
using Windows.UI.ViewManagement;
using WinRT;
using DispatcherQueuePriority = Microsoft.UI.Dispatching.DispatcherQueuePriority;

namespace VPNConnect;

/// Criar ou editar um Profile, numa página no lugar do painel. Os campos que valem e os textos vêm do Rust. O que
/// a pessoa digita fica nos controles até o Save e some com a página: cada editor do snapshot tem a sua, e o
/// `Render` nunca mexe nos campos.
sealed partial class EditorPage : Grid
{
    /// Onde os campos param de crescer com a janela.
    const double FormWidth = 560;

    readonly Facade facade;
    /// Como o editor abriu e, daí em diante, o que não é texto: o Engine, o sign-in e os certificados. O resto sai
    /// do `Typed`.
    ProfileDraft draft;
    TrustedCertificate[] saved = [];
    bool busy;
    /// O do último snapshot.
    ProfileEditor shown;
    /// O campo de onde saiu o Save, ou o Delete, se foi uma exclusão.
    Control? savedFrom;
    /// A última recusa mostrada.
    ulong attempt;
    /// O digest que não entrou, até ele mudar.
    string? refusedCertificate;
    /// Falso numa página aberta para excluir, até algo nela receber o foco.
    bool focused;

    readonly InfoBar notice = new() { Severity = InfoBarSeverity.Informational, IsClosable = false };
    readonly StackPanel signIn;
    readonly RadioButtons signIns = new() { MaxColumns = 2 };
    readonly TextBlock signInHelp = Caption();
    /// Os campos, ou o pedido do arquivo de que o Engine escolhido precisa.
    readonly StackPanel fields;
    readonly MessagePanel filePrompt;
    readonly TextBox name;
    readonly Grid gateway;
    readonly TextBox host;
    readonly TextBox port;
    readonly TextBox username;
    readonly PasswordBox password = new();
    readonly Grid credentials;
    readonly CheckBox otp = new();
    readonly Expander advanced;
    readonly TextBox loginOption;
    readonly TextBox dnsDomains;
    readonly TextBox networks;
    readonly StackPanel trusted;
    readonly TextBlock noCertificates = new() { Style = Styles.Get("SecondaryBodyStyle") };
    readonly StackPanel certificates = new() { Spacing = 4 };
    readonly List<string> listed = [];
    readonly TextBox certificate;
    readonly TextBlock certificateNote = new() { Style = Styles.Get("CriticalCaptionStyle"), Visibility = Visibility.Collapsed };
    readonly SwitchRow autoTrust = new();
    readonly ScrollViewer scroller;
    // Não é um InfoBar: o dele só quebra entre palavras, e o fim de uma lista colada sem espaços ficaria cortado.
    readonly TextBlock error = new() { Style = Styles.Get("BodyTextBlockStyle") };
    readonly ScrollViewer errorArea;
    /// Desabilitado, ainda recebe o foco: o leitor diz o motivo, e o foco não passa a um vizinho, onde um Enter
    /// salvaria.
    readonly Button delete = new() { AllowFocusWhenDisabled = true, Resources = Styles.Destructive() };
    readonly TextBlock deleteHint = Caption();
    /// No lugar do Delete, que só existe na edição.
    readonly CommandButton import;
    readonly Button save = new() { Style = Styles.Get("AccentButtonStyle"), MinWidth = 96, AllowFocusWhenDisabled = true };
    readonly Button cancel = new() { MinWidth = 96 };
    readonly Grid footer;

    public ulong Id { get; }
    public ulong Fills { get; }

    public EditorPage(ProfileEditor editor, Facade facade, Action<Command> perform)
    {
        this.facade = facade;
        (Id, Fills) = (editor.Id, editor.Fills);
        shown = editor;
        draft = editor.Draft;
        var form = VpnconnectCoreMethods.ProfileForm(editor, draft);

        name = Box(draft.Name, Save);
        host = Box(draft.Host, Save);
        port = Box(draft.Port, Save);
        username = Box(draft.Username, Save);
        loginOption = Box(draft.LoginOption, Save);
        dnsDomains = ListBox(draft.DnsDomains, Save);
        networks = ListBox(draft.Networks, Save);
        certificate = ListBox("", () => AddTyped());
        OnEnter(password, Save);
        otp.IsChecked = draft.OtpRequired;
        autoTrust.Switch.IsOn = draft.AutoTrust;

        signIns.Header = form.SignInLabel;
        foreach (var option in form.SignIns)
            signIns.Items.Add(Option(option.Label));
        signIns.SelectedIndex = Array.FindIndex(form.SignIns, option => option.AuthType == draft.AuthType);
        signIns.SelectionChanged += (_, _) =>
        {
            if (signIns.SelectedIndex < 0)
                return;
            draft = draft with { AuthType = form.SignIns[signIns.SelectedIndex].AuthType };
            RenderForm();
        };

        gateway = Columns(new GridLength(96), host, port);
        signIn = new StackPanel { Children = { signIns, signInHelp } };
        credentials = Columns(new GridLength(1, GridUnitType.Star), username, password);
        // A senha do arquivo só vale com o usuário dele: o texto do campo dela o acompanha.
        username.TextChanged += (_, _) => password.PlaceholderText = Form().Password?.Placeholder ?? "";
        trusted = Certificates(form);
        advanced = new Expander
        {
            Header = form.Advanced,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            IsExpanded = editor.Advanced,
            Content = new StackPanel
            {
                Spacing = 16,
                Children = { loginOption, dnsDomains, networks, trusted, autoTrust },
            },
        };
        fields = new StackPanel { Spacing = 16, Children = { name } };
        var file = editor.FromFile;
        if (file is not null)
            foreach (var field in new[] { file.Gateway, file.Authority, file.SignIn })
                fields.Children.Add(Fixed(field.Label, field.Value, field.Help));
        foreach (var field in new UIElement[] { gateway, signIn, credentials, otp, advanced })
            fields.Children.Add(field);
        if (file?.Unused is not null)
        {
            var unused = Caption();
            unused.Text = file.Unused;
            fields.Children.Add(unused);
        }
        filePrompt = new MessagePanel(perform, EngineTile.Large(Engine.Openvpn)) { Margin = new Thickness(0, 8, 0, 0) };
        var scripts = new InfoBar
        {
            Severity = InfoBarSeverity.Warning,
            IsClosable = false,
            Title = file?.Scripts?.Title ?? "",
            Message = file?.Scripts?.Text ?? "",
            IsOpen = file?.Scripts is not null,
            Visibility = file?.Scripts is null ? Visibility.Collapsed : Visibility.Visible,
        };
        scroller = new ScrollViewer
        {
            Content = Narrow(new StackPanel
            {
                Margin = new Thickness(32, 8, 32, 24),
                Spacing = 16,
                Children =
                {
                    notice,
                    scripts,
                    EngineField(form),
                    fields,
                    filePrompt,
                },
            }),
        };
        // Um erro enorme, como o de uma lista colada com outro separador, rola: os botões seguem à vista.
        var errorContent = new Grid
        {
            ColumnSpacing = 12,
            ColumnDefinitions = { new ColumnDefinition { Width = GridLength.Auto }, new ColumnDefinition() },
            Children = { new FontIcon { Style = Styles.Get("CriticalIconStyle"), Glyph = "\uEB90", VerticalAlignment = VerticalAlignment.Top }, error },
        };
        SetColumn(error, 1);
        errorArea = new ScrollViewer
        {
            MaxHeight = 140,
            Margin = new Thickness(0, 0, 0, 16),
            Content = Narrow(new Border
            {
                Style = Styles.Get("CriticalStyle"),
                Margin = new Thickness(32, 0, 32, 0),
                Child = errorContent,
            }),
            Visibility = Visibility.Collapsed,
            UseSystemFocusVisuals = true,
        };
        // Só com o que rolar ele entra no Tab, e aí as setas o rolam.
        errorArea.RegisterPropertyChangedCallback(ScrollViewer.ScrollableHeightProperty, (_, _) => errorArea.IsTabStop = errorArea.ScrollableHeight > 0);
        AutomationProperties.SetLabeledBy(errorArea, error);

        AutomationProperties.SetLiveSetting(error, AutomationLiveSetting.Assertive);

        var title = new TextBlock
        {
            Style = Styles.Get("SubtitleTextBlockStyle"),
            Text = editor.Title,
            Margin = new Thickness(32, 16, 32, 8),
        };
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        save.Click += (_, _) =>
        {
            savedFrom = null;
            Save();
        };
        cancel.Click += (_, _) => facade.CloseEditor(Id);
        delete.Click += (_, _) => facade.AskDeleteProfile(Id);
        import = new CommandButton(perform);
        footer = new Grid
        {
            ColumnSpacing = 8,
            ColumnDefinitions =
            {
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition(),
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition { Width = GridLength.Auto },
            },
            RowDefinitions = { new RowDefinition { Height = GridLength.Auto }, new RowDefinition { Height = GridLength.Auto } },
            Children = { import, delete, deleteHint, save, cancel },
        };
        SetColumn(save, 2);
        SetColumn(cancel, 3);
        footer.SizeChanged += (_, _) => PlaceHint();
        var bar = new Border { Style = Styles.Get("SidebarFooterStyle"), Padding = new Thickness(32, 16, 32, 16), Child = footer };

        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition());
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        foreach (var (i, part) in new FrameworkElement[] { title, scroller, errorArea, bar }.Index())
        {
            SetRow(part, i);
            Children.Add(part);
        }
        RenderForm();

        KeyDown += (_, e) =>
        {
            // Um Esc segurado para fechar um diálogo não descarta o que está digitado aqui.
            if (e.Key != VirtualKey.Escape || e.KeyStatus.WasKeyDown || !cancel.IsEnabled)
                return;
            e.Handled = true;
            facade.CloseEditor(Id);
        };
        GotFocus += (_, _) => focused = true;
        // Depois do evento, quando o Expander já trocou de estado.
        advanced.Expanding += (_, _) => DispatcherQueue.TryEnqueue(DispatcherQueuePriority.High, StopMovement);
        advanced.Collapsed += (_, _) => DispatcherQueue.TryEnqueue(DispatcherQueuePriority.High, StopMovement);
        Loaded += (_, _) =>
        {
            // Aberta para excluir, o foco é da confirmação: num campo daqui, um Enter salvaria.
            if (editor.DeleteConfirmation is not null)
                return;
            if (editor.FocusNetworks)
                Reveal(networks);
            else
                name.Focus(FocusState.Programmatic);
        };
    }

    /// O que muda com a página aberta. Os campos são da pessoa.
    public void Render(ProfileEditor editor)
    {
        notice.Message = editor.Notice ?? "";
        notice.Visibility = editor.Notice is null ? Visibility.Collapsed : Visibility.Visible;
        notice.IsOpen = editor.Notice is not null;
        shown = editor;
        saved = editor.Certificates;
        RenderCertificates();
        // Antes de devolver o foco a ele.
        delete.IsEnabled = editor.Delete?.Enabled ?? false;
        if (editor.DeleteConfirmation is not null)
            savedFrom = delete;

        // Durante um Save os campos não mudam, e o foco espera no Save: no Cancel, um segundo Enter desistiria.
        if (editor.Busy && !busy)
            save.Focus(FocusState.Programmatic);
        scroller.IsEnabled = !editor.Busy;
        save.Content = editor.Save;
        RenderFilePrompt(Form().FilePrompt);
        // Recusado, ele volta ao campo.
        if (busy && !editor.Busy)
            savedFrom?.Focus(FocusState.Programmatic);
        busy = editor.Busy;
        cancel.Content = editor.Cancel;
        cancel.IsEnabled = editor.CanCancel;
        delete.Visibility = editor.Delete is null ? Visibility.Collapsed : Visibility.Visible;
        delete.Content = editor.Delete?.Label;
        if (editor.Import is not null)
            import.Render(editor.Import);
        deleteHint.Text = editor.Delete?.Hint ?? "";
        AutomationProperties.SetHelpText(delete, deleteHint.Text);
        PlaceHint();

        errorArea.Visibility = editor.Error is null ? Visibility.Collapsed : Visibility.Visible;
        error.Text = editor.Error?.Reason ?? "";
        // A cada recusa o Narrator diz o motivo, também o mesmo de novo.
        if (editor.Error is { } refusal && refusal.Attempt != attempt)
        {
            attempt = refusal.Attempt;
            FrameworkElementAutomationPeer.CreatePeerForElement(error).RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
    }

    /// A vaga de diálogo esvaziou. Se o Rust retirou a confirmação sem fechar uma página aberta para excluir, nada
    /// nela tem o foco, e o Esc não chegaria aqui. Com a confirmação ainda no snapshot, foi a pessoa que respondeu.
    public void TakeFocus()
    {
        // Atrás da devolução do foco que o diálogo faz ao fechar.
        if (!focused && shown.DeleteConfirmation is null)
            DispatcherQueue.TryEnqueue(DispatcherQueuePriority.Low, () => name.Focus(FocusState.Programmatic));
    }

    /// O que perguntar antes de sair, ou `null` se o Save não gravaria nada de novo.
    public Confirmation? QuitQuestion() => VpnconnectCoreMethods.QuitConfirmation(shown, Typed(), password.Password);

    ProfileForm Form() => VpnconnectCoreMethods.ProfileForm(shown, Typed());

    /// O Expander se move mesmo sem as animações do Windows: vai direto ao fim.
    void StopMovement()
    {
        if (new UISettings().AnimationsEnabled || VisualTreeHelper.GetChildrenCount(advanced) == 0)
            return;
        foreach (var group in VisualStateManager.GetVisualStateGroups(VisualTreeHelper.GetChild(advanced, 0).As<FrameworkElement>()))
            group.CurrentState?.Storyboard?.SkipToFill();
    }

    /// Leva o foco a um campo do Advanced, que pode ter acabado de abrir. O foco não basta: ele rola até onde o campo
    /// aparece, e o Advanced ainda desce na animação de abrir. O `ActualOffset` já é o do fim dela.
    void Reveal(TextBox field)
    {
        void Later(Action action) => DispatcherQueue.TryEnqueue(DispatcherQueuePriority.Low, () => action());
        Later(() =>
        {
            field.Focus(FocusState.Programmatic);
            Later(() =>
            {
                // Com a altura nova, ou o limite da rolagem ainda seria o do Advanced fechado.
                UpdateLayout();
                var top = 0f;
                for (UIElement? at = field; at is not null && at != scroller; at = VisualTreeHelper.GetParent(at)?.As<UIElement>())
                    top += at.ActualOffset.Y;
                scroller.ChangeView(null, top - (scroller.ViewportHeight - field.ActualHeight) / 2, null, true);
            });
        });
    }

    /// O rascunho com o que está nos campos agora: o `TextChanged` chega depois da tecla, e o Save o perderia.
    ProfileDraft Typed() => draft with
    {
        Name = name.Text,
        Host = host.Text,
        Port = port.Text,
        Username = username.Text,
        OtpRequired = otp.IsChecked == true,
        LoginOption = loginOption.Text,
        DnsDomains = dnsDomains.Text,
        Networks = networks.Text,
        Certificate = certificate.Text,
        AutoTrust = autoTrust.Switch.IsOn,
    };

    /// O que ficou no campo do certificado entra antes. Recusado, o motivo aparece junto dele e nada é salvo.
    void Save()
    {
        if (AddTyped())
            facade.SaveProfile(Id, Typed(), password.Password);
    }

    bool AddTyped()
    {
        var added = VpnconnectCoreMethods.AddCertificate(Typed());
        draft = added.Draft;
        refusedCertificate = added.Error is null ? null : certificate.Text;
        if (certificate.Text != draft.Certificate)
            certificate.Text = draft.Certificate;
        certificateNote.Visibility = added.Error is null ? Visibility.Collapsed : Visibility.Visible;
        // Vazio antes, ou o Narrator calaria a mesma recusa de novo.
        certificateNote.Text = "";
        LoginDialog.Tell(certificateNote, added.Error ?? "");
        RenderCertificates();
        if (added.Error is null)
            return true;
        advanced.IsExpanded = true;
        Reveal(certificate);
        return false;
    }

    /// Os campos que valem para o Engine e o sign-in escolhidos.
    void RenderForm()
    {
        var form = Form();
        RenderFilePrompt(form.FilePrompt);
        Describe(name, form.Name);
        gateway.Visibility = form.Host is null ? Visibility.Collapsed : Visibility.Visible;
        Describe(host, form.Host);
        Describe(port, form.Port);
        foreach (var (option, button) in form.SignIns.Zip(signIns.Items))
            button.As<RadioButton>().Content = option.Label;
        signIn.Visibility = form.SignIns.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        signInHelp.Text = form.SignInHelp ?? "";
        signInHelp.Visibility = form.SignInHelp is null ? Visibility.Collapsed : Visibility.Visible;
        AutomationProperties.SetHelpText(signIns, signInHelp.Text);
        credentials.Visibility = form.Username is null ? Visibility.Collapsed : Visibility.Visible;
        Describe(username, form.Username);
        if (form.Password is not null)
        {
            password.Header = form.Password.Label;
            password.PlaceholderText = form.Password.Placeholder;
        }
        otp.Content = form.Otp;
        otp.Visibility = form.Otp is null ? Visibility.Collapsed : Visibility.Visible;
        Describe(loginOption, form.LoginOption);
        Describe(dnsDomains, form.DnsDomains);
        Describe(networks, form.Networks);
        trusted.Visibility = form.Certificate is null ? Visibility.Collapsed : Visibility.Visible;
        autoTrust.Visibility = form.AutoTrust is null ? Visibility.Collapsed : Visibility.Visible;
        if (form.AutoTrust is not null)
            autoTrust.Describe(form.AutoTrust.Label, form.AutoTrust.Help ?? "");
    }

    /// Sem o arquivo de que o Engine precisa, não há campo nem o que salvar, e quem o abre é o botão do pedido.
    void RenderFilePrompt(FilePrompt? prompt)
    {
        fields.Visibility = prompt is null ? Visibility.Visible : Visibility.Collapsed;
        filePrompt.Visibility = prompt is null ? Visibility.Collapsed : Visibility.Visible;
        if (prompt is not null)
            filePrompt.Render(prompt.Title, prompt.Text, prompt.Button);
        save.IsEnabled = !shown.Busy && prompt is null;
        import.Visibility = shown.Import is null || prompt is not null ? Visibility.Collapsed : Visibility.Visible;
    }

    /// O Engine: a escolha na criação e, depois dela, só o nome.
    FrameworkElement EngineField(ProfileForm form)
    {
        if (form.Engine is not EngineField.Choice choice)
            return Fixed(form.EngineLabel, ((EngineField.Fixed)form.Engine).Text, null);
        var engines = new RadioButtons { Header = form.EngineLabel, MaxColumns = 3 };
        foreach (var option in choice.Options)
            engines.Items.Add(Option(option.Label));
        engines.SelectedIndex = Array.FindIndex(choice.Options, option => option.Engine == draft.Engine);
        engines.SelectionChanged += (_, _) =>
        {
            if (engines.SelectedIndex < 0)
                return;
            draft = VpnconnectCoreMethods.ChangeEngine(Typed(), choice.Options[engines.SelectedIndex].Engine);
            port.Text = draft.Port;
            signIns.SelectedIndex = Array.FindIndex(form.SignIns, option => option.AuthType == draft.AuthType);
            RenderForm();
        };
        return engines;
    }

    StackPanel Certificates(ProfileForm form)
    {
        noCertificates.Text = form.NoCertificates;
        certificate.PlaceholderText = form.Certificate?.Placeholder ?? "";
        certificate.FontFamily = new FontFamily("Cascadia Mono, Consolas");
        AutomationProperties.SetName(certificate, form.Certificate?.Label ?? "");
        AutomationProperties.SetLiveSetting(certificateNote, AutomationLiveSetting.Assertive);
        certificate.TextChanged += (_, _) =>
        {
            // O aviso do que foi digitado antes da recusa ainda pode chegar depois dela.
            if (certificate.Text != refusedCertificate)
                certificateNote.Visibility = Visibility.Collapsed;
        };
        var add = new Button { Content = form.AddCertificate, VerticalAlignment = VerticalAlignment.Top };
        AutomationProperties.SetName(add, $"{form.AddCertificate} {form.Certificate?.Label}");
        add.Click += (_, _) => AddTyped();
        var entry = Columns(GridLength.Auto, certificate, add);
        entry.ColumnSpacing = 8;
        return new StackPanel
        {
            Spacing = 4,
            Children = { new TextBlock { Text = form.CertificatesLabel }, noCertificates, certificates, entry, certificateNote },
        };
    }

    /// Só as linhas que mudaram, para um botão com o foco não o perder.
    void RenderCertificates()
    {
        var now = VpnconnectCoreMethods.DraftCertificates(draft, saved);
        for (var i = listed.Count - 1; i >= 0; i--)
            if (now.All(shown => shown.Digest != listed[i]))
                RemoveRow(i);
        foreach (var (i, shown) in now.Index())
            if (i == listed.Count || listed[i] != shown.Digest)
            {
                listed.Insert(i, shown.Digest);
                certificates.Children.Insert(i, CertificateRow(shown));
            }
        while (listed.Count > now.Length)
            RemoveRow(listed.Count - 1);
        noCertificates.Visibility = now.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        certificates.Visibility = now.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    void RemoveRow(int i)
    {
        listed.RemoveAt(i);
        certificates.Children.RemoveAt(i);
    }

    Grid CertificateRow(TrustedCertificate shown)
    {
        var form = Form();
        var text = new TextBlock
        {
            Style = Styles.Get("FingerprintStyle"),
            IsTextSelectionEnabled = false,
            Text = shown.Short,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
        ToolTipService.SetToolTip(text, shown.Fingerprint);
        var remove = new Button { Content = form.RemoveCertificate };
        AutomationProperties.SetName(remove, $"{form.RemoveCertificate} {shown.Short}");
        // Inteiro também sem o mouse, que é quem abre a dica.
        AutomationProperties.SetHelpText(remove, shown.Fingerprint);
        remove.Click += (_, _) =>
        {
            // O botão sai da tela com o foco.
            certificate.Focus(FocusState.Programmatic);
            draft = VpnconnectCoreMethods.RemoveCertificate(draft, saved, shown.Digest);
            RenderCertificates();
        };
        return Columns(GridLength.Auto, text, remove);
    }

    /// Sem largura para o motivo ao lado do Delete, ele desce.
    void PlaceHint()
    {
        deleteHint.Visibility = deleteHint.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        var beside = footer.ActualWidth - delete.ActualWidth - save.ActualWidth - cancel.ActualWidth - 3 * footer.ColumnSpacing >= 120;
        SetRow(deleteHint, beside ? 0 : 1);
        SetColumn(deleteHint, beside ? 1 : 0);
        SetColumnSpan(deleteHint, beside ? 1 : 4);
        deleteHint.VerticalAlignment = VerticalAlignment.Center;
        deleteHint.Margin = new Thickness(beside ? 4 : 0, beside ? 0 : 8, 0, 0);
    }

    TextBox Box(string text, Action onEnter)
    {
        var box = new TextBox
        {
            Text = text,
            // O que se digita aqui não vai para o corretor nem para o dicionário.
            IsSpellCheckEnabled = false,
            IsTextPredictionEnabled = false,
        };
        OnEnter(box, onEnter);
        return box;
    }

    /// Um campo de lista. Quebra e cresce com o texto, e aceita colar várias linhas: num campo de uma linha, o
    /// WinUI descarta sem aviso tudo depois da primeira.
    TextBox ListBox(string text, Action onEnter)
    {
        var box = Box("", onEnter);
        box.AcceptsReturn = true;
        box.TextWrapping = TextWrapping.Wrap;
        box.Text = text;
        return box;
    }

    /// Antes do campo, que faria do Enter uma linha nova. A repetição do Enter que abriu a página não conta.
    void OnEnter(Control field, Action action)
    {
        field.PreviewKeyDown += (_, e) =>
        {
            if (e.Key != VirtualKey.Enter)
                return;
            e.Handled = true;
            if (e.KeyStatus.WasKeyDown || busy)
                return;
            savedFrom = field;
            action();
        };
    }

    /// Um campo que não vale some.
    static void Describe(TextBox box, FormField? field)
    {
        box.Visibility = field is null ? Visibility.Collapsed : Visibility.Visible;
        if (field is null)
            return;
        box.Header = field.Label;
        box.PlaceholderText = field.Placeholder;
        if (AutomationProperties.GetHelpText(box) == (field.Help ?? ""))
            return;
        AutomationProperties.SetHelpText(box, field.Help ?? "");
        var help = Caption();
        help.Text = field.Help ?? "";
        box.Description = field.Help is null ? null : help;
    }

    /// Um dado que se lê e não se edita.
    static StackPanel Fixed(string label, string value, string? help)
    {
        var field = new StackPanel
        {
            Spacing = 4,
            Children =
            {
                new TextBlock { Text = label },
                new TextBlock { Style = Styles.Get("BodyStrongTextBlockStyle"), IsTextSelectionEnabled = true, Text = value },
            },
        };
        if (help is not null)
        {
            var caption = Caption();
            caption.Text = help;
            field.Children.Add(caption);
        }
        return field;
    }

    /// Com folga à direita: sem ela, o rótulo encosta no botão da opção seguinte.
    static RadioButton Option(string label) => new() { Content = label, Margin = new Thickness(0, 0, 16, 0) };

    static TextBlock Caption() => new() { Style = Styles.Get("SecondaryCaptionStyle") };

    /// Com as margens dentro, para a barra de rolagem ficar na borda do painel.
    static Grid Narrow(FrameworkElement content) => new()
    {
        ColumnDefinitions = { new ColumnDefinition { MaxWidth = FormWidth + 2 * 32 } },
        Children = { content },
    };

    static Grid Columns(GridLength second, FrameworkElement left, FrameworkElement right)
    {
        SetColumn(right, 1);
        return new Grid
        {
            ColumnSpacing = 12,
            ColumnDefinitions = { new ColumnDefinition(), new ColumnDefinition { Width = second } },
            Children = { left, right },
        };
    }
}
