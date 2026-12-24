using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using uniffi.vpnconnect_core;
using Point = Windows.Foundation.Point;

namespace VPNConnect;

/// A banda da Sessão: as velocidades, o gráfico do último minuto e os totais.
sealed partial class ThroughputSection : StackPanel
{
    /// O que a maior escala, como "1023.9 KB/s", ocupa.
    const double ScaleWidth = 72;

    readonly TextBlock heading = InfoSectionView.Heading();
    readonly TextBlock downLabel = Text("SecondaryBodyStyle");
    readonly TextBlock down = Speed();
    readonly TextBlock upLabel = Text("SecondaryBodyStyle");
    readonly TextBlock up = Speed();
    readonly TextBlock scale = Text("SecondaryCaptionStyle");
    readonly TextBlock totals = Text("SecondaryCaptionStyle");
    readonly BandwidthChart chart = new();
    Throughput? latest;

    public ThroughputSection()
    {
        Spacing = 8;
        scale.HorizontalAlignment = HorizontalAlignment.Right;
        scale.VerticalAlignment = VerticalAlignment.Center;
        // A escala já vai na descrição do gráfico.
        AutomationProperties.SetAccessibilityView(scale, AccessibilityView.Raw);
        totals.IsTextSelectionEnabled = true;
        var legend = new Grid
        {
            ColumnSpacing = 16,
            ColumnDefinitions =
            {
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition { Width = GridLength.Auto },
                new ColumnDefinition(),
            },
        };
        var downSpeed = Legend(BandwidthChart.DownLine(), downLabel, down);
        var upSpeed = Legend(BandwidthChart.UpLine(), upLabel, up);
        Grid.SetColumn(upSpeed, 1);
        Grid.SetColumn(scale, 2);
        legend.Children.Add(downSpeed);
        legend.Children.Add(upSpeed);
        legend.Children.Add(scale);
        legend.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        legend.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        // Sem largura para a escala ao lado, ela desce, em vez de quebrar ao meio.
        void PlaceScale(object sender, SizeChangedEventArgs args)
        {
            var below = legend.ActualWidth - downSpeed.ActualWidth - upSpeed.ActualWidth - 2 * legend.ColumnSpacing < ScaleWidth;
            Grid.SetRow(scale, below ? 1 : 0);
            Grid.SetColumn(scale, below ? 0 : 2);
            Grid.SetColumnSpan(scale, below ? 3 : 1);
        }
        legend.SizeChanged += PlaceScale;
        downSpeed.SizeChanged += PlaceScale;
        upSpeed.SizeChanged += PlaceScale;
        Children.Add(heading);
        Children.Add(new Border
        {
            Style = Styles.Get("CardStyle"),
            Padding = new Thickness(16, 12, 16, 12),
            Child = new StackPanel { Spacing = 8, Children = { legend, chart, totals } },
        });
        Loaded += (_, _) =>
        {
            XamlRoot.Changed -= OnHostChanged;
            XamlRoot.Changed += OnHostChanged;
            Draw();
        };
    }

    public void Render(Throughput throughput)
    {
        latest = throughput;
        Draw();
    }

    void OnHostChanged(XamlRoot root, XamlRootChangedEventArgs args) => Draw();

    /// Com a janela minimizada ou escondida a leitura só fica guardada, e é desenhada quando a janela volta.
    void Draw()
    {
        if (latest is null || XamlRoot?.IsHostVisible != true)
            return;
        heading.Text = latest.Title;
        downLabel.Text = latest.DownLabel;
        down.Text = latest.Down;
        upLabel.Text = latest.UpLabel;
        up.Text = latest.Up;
        scale.Text = latest.Scale;
        // Numa Sessão parada os totais não mudam, e reescrever o mesmo texto tiraria a seleção.
        if (totals.Text != latest.Totals)
            totals.Text = latest.Totals;
        chart.Render(latest);
    }

    static StackPanel Legend(Shape sample, TextBlock label, TextBlock speed) => new()
    {
        Orientation = Orientation.Horizontal,
        Spacing = 8,
        Children = { sample, label, speed },
    };

    static TextBlock Text(string style) => new() { Style = Styles.Get(style) };

    static TextBlock Speed()
    {
        var speed = Text("BodyStrongTextBlockStyle");
        // Os algarismos da mesma largura, para a legenda não balançar a cada leitura.
        Typography.SetNumeralAlignment(speed, FontNumeralAlignment.Tabular);
        return speed;
    }
}

/// O último minuto: a descida cheia, com área, e a subida tracejada. Para o leitor de tela é uma imagem com a
/// descrição do Rust, sem anúncio a cada leitura. Sem animação: cada leitura troca o desenho de uma vez.
sealed partial class BandwidthChart : Grid
{
    // As coleções são sempre as mesmas, para horas de leituras não deixarem objetos do WinUI para trás.
    readonly PointCollection area = [];
    readonly PointCollection down = [];
    readonly PointCollection up = [];
    Throughput? shown;

    public BandwidthChart()
    {
        Height = 64;
        foreach (var at in new[] { VerticalAlignment.Top, VerticalAlignment.Center, VerticalAlignment.Bottom })
            Children.Add(new Rectangle { Style = Styles.Get("ChartGridStyle"), VerticalAlignment = at });
        var downLine = new Polyline { Style = Styles.Get("DownStrokeStyle"), Points = down };
        var upLine = new Polyline { Style = Styles.Get("UpStrokeStyle"), Points = up, StrokeDashArray = Dashes() };
        // Num Canvas, os pontos não mudam o tamanho que o gráfico pede.
        Children.Add(new Canvas
        {
            Children = { new Polygon { Style = Styles.Get("ChartAreaStyle"), Points = area }, downLine, upLine },
        });
        AutomationProperties.SetAutomationControlType(this, AutomationControlType.Image);
        SizeChanged += (_, _) => Draw();
    }

    /// O traço da legenda é o do gráfico, que se distingue também sem a cor.
    public static Shape DownLine() => Sample("DownStrokeStyle");

    public static Shape UpLine()
    {
        var line = Sample("UpStrokeStyle");
        line.StrokeDashArray = Dashes();
        return line;
    }

    public void Render(Throughput throughput)
    {
        shown = throughput;
        AutomationProperties.SetName(this, throughput.SpokenLabel);
        Draw();
    }

    protected override AutomationPeer OnCreateAutomationPeer() => new FrameworkElementAutomationPeer(this);

    void Draw()
    {
        if (shown is null)
            return;
        Plot(down, shown.DownLine);
        Plot(up, shown.UpLine);
        Plot(area, shown.DownLine);
        // A área desce até a base.
        if (area.Count > 0)
        {
            area.Add(new Point(area[^1].X, ActualHeight));
            area.Add(new Point(area[0].X, ActualHeight));
        }
    }

    void Plot(PointCollection points, ChartPoint[] line)
    {
        points.Clear();
        foreach (var point in line)
            points.Add(new Point(point.X * ActualWidth, (1 - point.Y) * ActualHeight));
    }

    /// Em múltiplos da espessura do traço.
    static DoubleCollection Dashes() => [3, 2];

    static Line Sample(string style) => new()
    {
        Style = Styles.Get(style),
        X2 = 20,
        Y1 = 4,
        Y2 = 4,
        Width = 20,
        Height = 8,
        VerticalAlignment = VerticalAlignment.Center,
    };
}
