using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace VPNConnect;

/// Um ícone, o texto e, à direita, o que dá para fazer. Sem largura para o texto ao lado, as ações descem: senão ele
/// vira uma coluna fina.
sealed partial class TrailingRow : Grid
{
    /// A largura mínima do texto para as ações ficarem ao lado dele.
    const double TextWidth = 200;

    public TrailingRow(FrameworkElement icon, FrameworkElement text, FrameworkElement actions)
    {
        ColumnSpacing = 12;
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition());
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        text.VerticalAlignment = VerticalAlignment.Center;
        actions.HorizontalAlignment = HorizontalAlignment.Left;
        actions.VerticalAlignment = VerticalAlignment.Center;
        SetColumn(text, 1);
        Children.Add(icon);
        Children.Add(text);
        Children.Add(actions);
        void Place()
        {
            var beside = ActualWidth - icon.ActualWidth - actions.ActualWidth - 2 * ColumnSpacing >= TextWidth;
            SetRow(actions, beside ? 0 : 1);
            SetColumn(actions, beside ? 2 : 1);
            SetColumnSpan(actions, beside ? 1 : 2);
            actions.Margin = new Thickness(0, beside ? 0 : 12, 0, 0);
        }
        SizeChanged += (_, _) => Place();
        actions.SizeChanged += (_, _) => Place();
        Place();
    }
}

/// Uma falha, com o ícone. Pode ser longa: quebra a linha e dá para copiar.
sealed partial class ErrorLine : Grid
{
    readonly TextBlock text = new() { Style = Styles.Get("BodyTextBlockStyle"), IsTextSelectionEnabled = true };

    public ErrorLine()
    {
        ColumnSpacing = 8;
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition());
        SetColumn(text, 1);
        Children.Add(new FontIcon { Style = Styles.Get("CriticalIconStyle"), Glyph = "\uEB90", VerticalAlignment = VerticalAlignment.Top });
        Children.Add(text);
        Visibility = Visibility.Collapsed;
    }

    public void Render(string? error)
    {
        text.Text = error ?? "";
        Visibility = error is null ? Visibility.Collapsed : Visibility.Visible;
    }
}
