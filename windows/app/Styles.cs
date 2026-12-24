using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Markup;
using uniffi.vpnconnect_core;
using WinRT;

namespace VPNConnect;

/// Os estilos com as cores do tema. Um pincel lido em C# fica parado na cor da hora; o `ThemeResource` de um
/// estilo troca sozinho entre claro, escuro e contraste alto. É lido na execução: não passa pelo compilador
/// de XAML.
static class Styles
{
    public static ResourceDictionary Load() => XamlReader.Load("""
        <ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                            xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
          <!-- O que vai sobre a cor de um estado. No contraste alto essa cor é a do texto, e o pincel do WinUI
               para o texto invertido é a mesma: sumiria. Com StaticResource aqui, a cor não trocaria com o tema.
               A linha de Down é a cor de destaque; no contraste alto o pincel de destaque do WinUI some no fundo, e a
               grade, da cor do texto, esconderia a de Up. A área lá sairia opaca, por cima de tudo: fica transparente. -->
          <ResourceDictionary.ThemeDictionaries>
            <ResourceDictionary x:Key="Light">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource TextFillColorInverse}"/>
              <SolidColorBrush x:Key="ChartDownBrush" Color="{ThemeResource SystemAccentColorDark1}"/>
              <SolidColorBrush x:Key="ChartGridBrush" Color="{ThemeResource DividerStrokeColorDefault}"/>
              <SolidColorBrush x:Key="ChartAreaBrush" Color="{ThemeResource SystemAccentColorDark1}" Opacity="0.16"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="Dark">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource TextFillColorInverse}"/>
              <SolidColorBrush x:Key="ChartDownBrush" Color="{ThemeResource SystemAccentColorLight2}"/>
              <SolidColorBrush x:Key="ChartGridBrush" Color="{ThemeResource DividerStrokeColorDefault}"/>
              <SolidColorBrush x:Key="ChartAreaBrush" Color="{ThemeResource SystemAccentColorLight2}" Opacity="0.16"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="HighContrast">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource SystemColorWindowColor}"/>
              <SolidColorBrush x:Key="ChartDownBrush" Color="{ThemeResource SystemColorHighlightColor}"/>
              <SolidColorBrush x:Key="ChartGridBrush" Color="{ThemeResource SystemColorGrayTextColor}"/>
              <SolidColorBrush x:Key="ChartAreaBrush" Color="Transparent"/>
              <!-- A linha selecionada da lista travada: o texto dela segue na cor de cima do realce, e no fundo do
                   WinUI sumiria. -->
              <SolidColorBrush x:Key="ListViewItemBackgroundSelectedDisabled" Color="{ThemeResource SystemColorHighlightColor}"/>
              <!-- A contagem de linhas na barra do Log: a do WinUI é a cor de cima do realce, sobre o fundo da janela. -->
              <SolidColorBrush x:Key="TitleBarSubtitleForegroundBrush" Color="{ThemeResource SystemColorWindowTextColor}"/>
            </ResourceDictionary>
          </ResourceDictionary.ThemeDictionaries>
          <Style x:Key="PanelStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource LayerFillColorDefaultBrush}"/>
            <Setter Property="BorderBrush" Value="{ThemeResource CardStrokeColorDefaultBrush}"/>
            <Setter Property="BorderThickness" Value="1,1,0,0"/>
            <Setter Property="CornerRadius" Value="8,0,0,0"/>
          </Style>
          <Style x:Key="SidebarFooterStyle" TargetType="Border">
            <Setter Property="BorderBrush" Value="{ThemeResource CardStrokeColorDefaultBrush}"/>
            <Setter Property="BorderThickness" Value="0,1,0,0"/>
            <Setter Property="Padding" Value="4"/>
          </Style>
          <Style x:Key="EngineTileStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource ControlAltFillColorQuarternaryBrush}"/>
            <Setter Property="CornerRadius" Value="{ThemeResource ControlCornerRadius}"/>
            <Setter Property="Width" Value="32"/>
            <Setter Property="Height" Value="32"/>
          </Style>
          <Style x:Key="EngineMarkStyle" TargetType="Path">
            <Setter Property="Fill" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
            <Setter Property="Stretch" Value="Uniform"/>
            <Setter Property="Width" Value="20"/>
            <Setter Property="Height" Value="20"/>
          </Style>
          <Style x:Key="ConnectedTileStyle" TargetType="Border" BasedOn="{StaticResource EngineTileStyle}">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorSuccessBrush}"/>
          </Style>
          <Style x:Key="ConnectedMarkStyle" TargetType="Path" BasedOn="{StaticResource EngineMarkStyle}">
            <Setter Property="Fill" Value="{ThemeResource OnToneBrush}"/>
          </Style>
          <Style x:Key="ToneOffStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorSolidNeutralBrush}"/>
          </Style>
          <Style x:Key="ToneBusyStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorCautionBrush}"/>
          </Style>
          <Style x:Key="ToneConnectedStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorSuccessBrush}"/>
          </Style>
          <Style x:Key="ToneFailedStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorCriticalBrush}"/>
          </Style>
          <Style x:Key="ToneIconStyle" TargetType="FontIcon">
            <Setter Property="Foreground" Value="{ThemeResource OnToneBrush}"/>
            <Setter Property="FontSize" Value="20"/>
          </Style>
          <Style x:Key="CardStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource CardBackgroundFillColorDefaultBrush}"/>
            <Setter Property="BorderBrush" Value="{ThemeResource CardStrokeColorDefaultBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="{ThemeResource ControlCornerRadius}"/>
            <Setter Property="Padding" Value="16,14"/>
          </Style>
          <Style x:Key="CautionStyle" TargetType="Border" BasedOn="{StaticResource CardStyle}">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorCautionBackgroundBrush}"/>
            <Setter Property="Padding" Value="16,10,12,10"/>
          </Style>
          <Style x:Key="CautionIconStyle" TargetType="FontIcon">
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCautionBrush}"/>
            <Setter Property="FontSize" Value="18"/>
          </Style>
          <Style x:Key="CriticalStyle" TargetType="Border" BasedOn="{StaticResource CautionStyle}">
            <Setter Property="Background" Value="{ThemeResource SystemFillColorCriticalBackgroundBrush}"/>
          </Style>
          <Style x:Key="CriticalIconStyle" TargetType="FontIcon" BasedOn="{StaticResource CautionIconStyle}">
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}"/>
          </Style>
          <Style x:Key="ChartGridStyle" TargetType="Rectangle">
            <Setter Property="Fill" Value="{ThemeResource ChartGridBrush}"/>
            <Setter Property="Height" Value="1"/>
          </Style>
          <Style x:Key="ChartAreaStyle" TargetType="Shape">
            <Setter Property="Fill" Value="{ThemeResource ChartAreaBrush}"/>
          </Style>
          <Style x:Key="DownStrokeStyle" TargetType="Shape">
            <Setter Property="Stroke" Value="{ThemeResource ChartDownBrush}"/>
            <Setter Property="StrokeThickness" Value="2"/>
            <Setter Property="StrokeLineJoin" Value="Round"/>
          </Style>
          <Style x:Key="UpStrokeStyle" TargetType="Shape">
            <Setter Property="Stroke" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
            <Setter Property="StrokeThickness" Value="1.5"/>
            <Setter Property="StrokeLineJoin" Value="Round"/>
          </Style>
          <Style x:Key="ToolbarButtonStyle" TargetType="Button" BasedOn="{StaticResource SubtleButtonStyle}">
            <Setter Property="MinHeight" Value="32"/>
            <Setter Property="Padding" Value="10,0"/>
          </Style>
          <!-- A página aberta no rodapé da lista. A marca usa a cor de destaque que aparece também no contraste alto. -->
          <Style x:Key="SelectedButtonStyle" TargetType="Button" BasedOn="{StaticResource SubtleButtonStyle}">
            <Setter Property="Background" Value="{ThemeResource SubtleFillColorSecondaryBrush}"/>
          </Style>
          <Style x:Key="SelectionMarkStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource ChartDownBrush}"/>
            <Setter Property="Width" Value="3"/>
            <Setter Property="Height" Value="16"/>
            <Setter Property="CornerRadius" Value="2"/>
            <Setter Property="HorizontalAlignment" Value="Left"/>
          </Style>
          <Style x:Key="SecondaryBodyStyle" TargetType="TextBlock" BasedOn="{StaticResource BodyTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
          </Style>
          <Style x:Key="SecondaryCaptionStyle" TargetType="TextBlock" BasedOn="{StaticResource CaptionTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
          </Style>
          <Style x:Key="ConnectedCaptionStyle" TargetType="TextBlock" BasedOn="{StaticResource CaptionTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorSuccessBrush}"/>
          </Style>
          <Style x:Key="CriticalCaptionStyle" TargetType="TextBlock" BasedOn="{StaticResource CaptionTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}"/>
          </Style>
          <Style x:Key="FingerprintStyle" TargetType="TextBlock">
            <Setter Property="FontFamily" Value="Cascadia Mono, Consolas"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="LineHeight" Value="20"/>
            <Setter Property="IsTextSelectionEnabled" Value="True"/>
          </Style>
          <Style x:Key="LogBoxStyle" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource CardBackgroundFillColorDefaultBrush}"/>
            <Setter Property="BorderBrush" Value="{ThemeResource CardStrokeColorDefaultBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="{ThemeResource ControlCornerRadius}"/>
            <Setter Property="Margin" Value="16,0,16,16"/>
          </Style>
          <Style x:Key="LogItemStyle" TargetType="ListViewItem" BasedOn="{StaticResource DefaultListViewItemStyle}">
            <Setter Property="MinHeight" Value="0"/>
            <Setter Property="Padding" Value="12,0"/>
            <!-- A linha não tem folga em cima: ali o anel de foco vai para fora, sem passar sobre o texto. -->
            <Setter Property="FocusVisualMargin" Value="1,-2,1,1"/>
          </Style>
          <Style x:Key="LogLineStyle" TargetType="TextBlock">
            <Setter Property="FontFamily" Value="Cascadia Mono, Consolas"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="LineHeight" Value="20"/>
            <Setter Property="TextWrapping" Value="Wrap"/>
            <Setter Property="IsTextSelectionEnabled" Value="True"/>
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorPrimaryBrush}"/>
          </Style>
          <!-- O peso marca o aviso onde a cor não chega, como no contraste alto. -->
          <Style x:Key="LogWarningStyle" TargetType="TextBlock" BasedOn="{StaticResource LogLineStyle}">
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCautionBrush}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
          </Style>
          <!-- A hora e o texto da linha. A cor da hora está aqui porque um Run não tem estilo. -->
          <DataTemplate x:Key="LogLineTemplate">
            <TextBlock><Run Foreground="{ThemeResource TextFillColorSecondaryBrush}"/><Run/></TextBlock>
          </DataTemplate>
          <Style x:Key="EmptyIconStyle" TargetType="FontIcon">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorTertiaryBrush}"/>
            <Setter Property="FontSize" Value="48"/>
          </Style>
        </ResourceDictionary>
        """).As<ResourceDictionary>();

    /// O vermelho de um botão que apaga, também sob o mouse. São os pincéis que o modelo do botão pede, e por isso vão
    /// nos recursos dele. No contraste alto e desabilitado, valem os do sistema.
    public static ResourceDictionary Destructive() => XamlReader.Load("""
        <ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                            xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
          <ResourceDictionary.ThemeDictionaries>
            <ResourceDictionary x:Key="Light">
              <SolidColorBrush x:Key="ButtonForeground" Color="{ThemeResource SystemFillColorCritical}"/>
              <SolidColorBrush x:Key="ButtonForegroundPointerOver" Color="{ThemeResource SystemFillColorCritical}"/>
              <SolidColorBrush x:Key="ButtonForegroundPressed" Color="{ThemeResource SystemFillColorCritical}"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="Dark">
              <SolidColorBrush x:Key="ButtonForeground" Color="{ThemeResource SystemFillColorCritical}"/>
              <SolidColorBrush x:Key="ButtonForegroundPointerOver" Color="{ThemeResource SystemFillColorCritical}"/>
              <SolidColorBrush x:Key="ButtonForegroundPressed" Color="{ThemeResource SystemFillColorCritical}"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="HighContrast"/>
          </ResourceDictionary.ThemeDictionaries>
        </ResourceDictionary>
        """).As<ResourceDictionary>();

    /// A cor de um estado como fundo de um `Border`. Nunca é o único sinal: vai sempre com o texto do estado.
    public static Style Tone(Tone tone) => Get($"Tone{tone}Style");

    /// Um estilo daqui ou do WinUI, pelo nome. O `As`, e não um cast, que falha no Native AOT com o que o
    /// WinRT devolve.
    public static Style Get(string key) => Application.Current.Resources[key].As<Style>();
}
