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
               para o texto invertido é a mesma: sumiria. Com StaticResource aqui, a cor não trocaria com o tema. -->
          <ResourceDictionary.ThemeDictionaries>
            <ResourceDictionary x:Key="Light">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource TextFillColorInverse}"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="Dark">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource TextFillColorInverse}"/>
            </ResourceDictionary>
            <ResourceDictionary x:Key="HighContrast">
              <SolidColorBrush x:Key="OnToneBrush" Color="{ThemeResource SystemColorWindowColor}"/>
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
            <!-- Sem a tarja que o contraste alto põe atrás do texto: esta cor já contrasta com o fundo. -->
            <Setter Property="HighContrastAdjustment" Value="None"/>
          </Style>
          <Style x:Key="ToolbarButtonStyle" TargetType="Button" BasedOn="{StaticResource SubtleButtonStyle}">
            <Setter Property="Height" Value="32"/>
            <Setter Property="Padding" Value="10,0"/>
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
          <Style x:Key="EmptyIconStyle" TargetType="FontIcon">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorTertiaryBrush}"/>
            <Setter Property="FontSize" Value="48"/>
          </Style>
        </ResourceDictionary>
        """).As<ResourceDictionary>();

    /// A cor de um estado como fundo de um `Border`. Nunca é o único sinal: vai sempre com o texto do estado.
    public static Style Tone(Tone tone) => Get($"Tone{tone}Style");

    /// Um estilo daqui ou do WinUI, pelo nome. O `As`, e não um cast, que falha no Native AOT com o que o
    /// WinRT devolve.
    public static Style Get(string key) => Application.Current.Resources[key].As<Style>();
}
