using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media.Animation;
using uniffi.vpnconnect_core;
using Windows.ApplicationModel.DataTransfer;
using WinRT;

namespace VPNConnect;

/// A janela de Log. As linhas ficam no Rust; aqui, só as que estão na lista, que desenha as que estão à vista.
sealed partial class LogWindow : Window
{
    /// "Scroll to newest" é só visual: vale enquanto o app está aberto, também depois de fechar a janela.
    static bool follow = true;

    readonly Facade facade;
    readonly TitleBar titleBar;
    readonly ListView list = new()
    {
        SelectionMode = ListViewSelectionMode.None,
        Padding = new Thickness(0, 12, 0, 12),
        // Nada anima: numa rajada, cada linha que entra ou sai moveria as outras.
        ItemContainerTransitions = new TransitionCollection(),
    };
    readonly TextBlock empty = new()
    {
        Style = Styles.Get("SecondaryBodyStyle"),
        HorizontalAlignment = HorizontalAlignment.Center,
        VerticalAlignment = VerticalAlignment.Center,
    };
    // Com o foco, o botão que se desabilita fica com ele.
    readonly Button copy = new() { AllowFocusWhenDisabled = true };
    readonly Button clear = new() { AllowFocusWhenDisabled = true };
    /// O número da primeira linha na lista e o da próxima a pedir.
    ulong first, next;

    public LogWindow(Facade facade, Window main)
    {
        this.facade = facade;
        var texts = VpnconnectCoreMethods.LogTexts();
        titleBar = this.DressUp(texts.Title);
        empty.Text = texts.Empty;
        AutomationProperties.SetName(list, texts.Title);
        list.ItemTemplate = Application.Current.Resources["LogLineTemplate"].As<DataTemplate>();
        list.ItemContainerStyle = Styles.Get("LogItemStyle");
        list.ContainerContentChanging += (_, e) =>
        {
            if (!e.InRecycleQueue)
                Draw(e.ItemContainer, (LogLine)e.Item);
        };
        // Antes de entrar na janela não há o que rolar; e outro tamanho refaz as quebras.
        list.Loaded += (_, _) => Follow();
        list.SizeChanged += (_, _) => Follow();

        var following = new CheckBox { Content = texts.Follow, IsChecked = follow };
        following.Click += (_, _) =>
        {
            follow = following.IsChecked == true;
            Follow();
        };
        copy.Content = Commands.IconAndText("\uE8C8", texts.Copy, 8);
        AutomationProperties.SetName(copy, texts.Copy);
        copy.Click += (_, _) => Copy();
        clear.Content = Commands.IconAndText("\uE74D", texts.Clear, 8);
        AutomationProperties.SetName(clear, texts.Clear);
        clear.Click += (_, _) => facade.ClearLog();
        Grid.SetColumn(copy, 1);
        Grid.SetColumn(clear, 2);
        var toolbar = new Grid
        {
            Padding = new Thickness(16, 8, 16, 12),
            ColumnSpacing = 8,
            ColumnDefinitions =
            {
                new ColumnDefinition(),
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition { Width = GridLength.Auto },
            },
            Children = { following, copy, clear },
        };
        var box = new Border { Style = Styles.Get("LogBoxStyle"), Child = new Grid { Children = { list, empty } } };
        Grid.SetRow(toolbar, 1);
        Grid.SetRow(box, 2);
        var root = new Grid
        {
            RowDefinitions =
            {
                new RowDefinition { Height = GridLength.Auto },
                new RowDefinition { Height = GridLength.Auto },
                new RowDefinition(),
            },
            Children = { titleBar, toolbar, box },
        };
        Content = root;
        this.Place(main, 760, 480);
        this.KeepMinimumSize(root, 420, 280);
        Read();
    }

    /// Lê o que falta. Até esta leitura, o Rust não avisa de novo: uma rajada chega numa leitura só.
    public void Read()
    {
        var page = facade.LogSince(next);
        // Saem as que o limite ou o Clear levaram. A lista mantém à vista o que estava, e a posição não muda.
        var gone = (int)Math.Min(page.First - first, (ulong)list.Items.Count);
        if (gone == list.Items.Count)
            list.Items.Clear();
        else
            for (; gone > 0; gone--)
                list.Items.RemoveAt(0);
        foreach (var line in page.Lines)
            list.Items.Add(line);
        (first, next) = (page.First, page.Next);
        titleBar.Subtitle = page.Count;
        empty.Visibility = page.Empty ? Visibility.Visible : Visibility.Collapsed;
        copy.IsEnabled = clear.IsEnabled = !page.Empty;
        Follow();
    }

    static void Draw(Control container, LogLine line)
    {
        // Sem isto, o Narrator leria o registro inteiro.
        AutomationProperties.SetName(container, line.Stamp + line.Text);
        var block = container.As<ListViewItem>().ContentTemplateRoot.As<TextBlock>();
        block.Style = Styles.Get(line.Warning ? "LogWarningStyle" : "LogLineStyle");
        // O primeiro trecho é a hora, apagada; no aviso ela vai junto, na cor dele.
        block.Inlines[0].As<Run>().Text = line.Warning ? "" : line.Stamp;
        block.Inlines[1].As<Run>().Text = line.Warning ? line.Stamp + line.Text : line.Text;
    }

    void Follow()
    {
        // Neste modo a lista continua no fim quando a altura de uma linha só é conhecida depois, como a de uma
        // comprida; no outro, o que está à vista não se move.
        if (list.ItemsPanelRoot?.As<ItemsStackPanel>() is { } panel)
            panel.ItemsUpdatingScrollMode = follow
                ? ItemsUpdatingScrollMode.KeepLastItemInView
                : ItemsUpdatingScrollMode.KeepItemsInView;
        if (follow && list.Items.Count > 0)
            list.ScrollIntoView(list.Items[^1]);
    }

    void Copy()
    {
        // O Clear é assíncrono: um Copy logo depois não pode trocar por nada o que a pessoa já tinha.
        var text = facade.LogText();
        if (text.Length == 0)
            return;
        var data = new DataPackage();
        data.SetText(text);
        try
        {
            Clipboard.SetContent(data);
            // Continua lá depois de o app sair.
            Clipboard.Flush();
        }
        // Outro programa está com a área de transferência aberta: fica para o próximo clique.
        catch (COMException) { }
    }
}
