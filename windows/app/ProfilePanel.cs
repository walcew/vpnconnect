using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using uniffi.vpnconnect_core;
using Windows.System;
using Panel = uniffi.vpnconnect_core.Panel;

namespace VPNConnect;

/// O painel: a barra com o nome do Profile e, abaixo, o que rola: o aviso do Helper e o Profile selecionado
/// (o estado, a Sessão dele, se está no ar, e os dados), ou a mensagem de quando não há um.
sealed partial class ProfilePanel : Grid
{
    readonly TextBlock title = new()
    {
        Style = Styles.Get("SubtitleTextBlockStyle"),
        TextWrapping = TextWrapping.NoWrap,
        VerticalAlignment = VerticalAlignment.Center,
    };
    readonly CommandButton edit;
    readonly CommandButton showLog;
    readonly CommandMenuItem delete;
    readonly NoticeBar helperNotice;
    readonly PanelHeaderView header;
    readonly StackPanel details;
    readonly SessionNoticeView sessionNotice;
    readonly InfoSectionView session = new();
    readonly ThroughputSection throughput = new();
    readonly InfoSectionView data = new();
    readonly MessagePanel message;

    public ProfilePanel(Action<Command> perform)
    {
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        edit = new CommandButton(perform, "\uE70F") { Style = Styles.Get("ToolbarButtonStyle") };
        showLog = new CommandButton(perform, "\uE8E4") { Style = Styles.Get("ToolbarButtonStyle") };
        // O botão mostra o atalho no tooltip, e sem poder ser clicado o atalho também não vale.
        showLog.KeyboardAccelerators.Add(new KeyboardAccelerator { Key = VirtualKey.L, Modifiers = VirtualKeyModifiers.Control });
        delete = new CommandMenuItem(perform);
        // Vale com o menu fechado, e não com o comando desabilitado, como com o editor ou um pedido no ar. Com Settings
        // no lugar do painel nenhum Profile está marcado, e o acelerador de um painel escondido ainda dispara.
        var deleteKey = new KeyboardAccelerator { Key = VirtualKey.Delete };
        deleteKey.Invoked += (_, e) => e.Handled = Visibility == Visibility.Collapsed;
        delete.KeyboardAccelerators.Add(deleteKey);
        var texts = VpnconnectCoreMethods.AppMenuTexts();
        var help = new MenuFlyoutItem { Text = texts.Help };
        help.Click += (_, _) => MainWindow.OpenUrl(texts.HelpUrl);
        var more = new Button
        {
            Style = Styles.Get("ToolbarButtonStyle"),
            Content = new FontIcon { Glyph = "\uE712", FontSize = 16 },
            Flyout = new MenuFlyout { Placement = FlyoutPlacementMode.BottomEdgeAlignedRight, Items = { delete, help } },
        };
        AutomationProperties.SetName(more, texts.More);
        ToolTipService.SetToolTip(more, texts.More);
        var commands = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, Children = { edit, showLog, more } };
        SetColumn(commands, 1);
        var toolbar = new Grid
        {
            Padding = new Thickness(32, 16, 20, 8),
            ColumnSpacing = 4,
            ColumnDefinitions = { new ColumnDefinition(), new ColumnDefinition { Width = GridLength.Auto } },
            Children = { title, commands },
        };

        helperNotice = new NoticeBar(perform) { Margin = new Thickness(0, 0, 0, 16) };
        header = new PanelHeaderView(perform);
        sessionNotice = new SessionNoticeView(perform);
        details = new StackPanel { Spacing = 16, Children = { header, sessionNotice, session, throughput, data } };
        message = new MessagePanel(perform);
        SetRow(details, 1);
        SetRow(message, 1);
        var body = new Grid
        {
            Padding = new Thickness(32, 8, 32, 16),
            RowDefinitions = { new RowDefinition { Height = GridLength.Auto }, new RowDefinition() },
            Children = { helperNotice, details, message },
        };
        var scroller = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        // Para a mensagem ficar no meio do que sobra.
        scroller.SizeChanged += (_, e) => body.MinHeight = e.NewSize.Height;
        SetRow(scroller, 1);
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition());
        Children.Add(toolbar);
        Children.Add(scroller);
    }

    public void Render(Snapshot snapshot)
    {
        title.Text = snapshot.Title;
        // O nome pode estar cortado.
        ToolTipService.SetToolTip(title, snapshot.Title);
        edit.Render(snapshot.Edit);
        edit.Visibility = snapshot.SelectedId is null ? Visibility.Collapsed : Visibility.Visible;
        showLog.Render(snapshot.Commands.ShowLog);
        delete.Render(snapshot.Commands.Delete);
        helperNotice.Render(snapshot.HelperNotice);
        var profile = snapshot.Panel as Panel.Profile;
        var empty = snapshot.Panel as Panel.Message;
        details.Visibility = profile is null ? Visibility.Collapsed : Visibility.Visible;
        message.Visibility = empty is null ? Visibility.Collapsed : Visibility.Visible;
        if (profile is not null)
            header.Render(profile.Header);
        sessionNotice.Render(profile?.Session?.Notice);
        session.Render(profile?.Session?.Section);
        throughput.Visibility = profile?.Session is null ? Visibility.Collapsed : Visibility.Visible;
        data.Render(profile?.Section);
        if (empty is not null)
            message.Render(empty);
    }

    /// `false` sem um Profile selecionado, ou com o Edit desabilitado.
    public bool FocusEdit() => edit.Focus(FocusState.Programmatic);

    public void RenderThroughput(Throughput reading) => throughput.Render(reading);
}
