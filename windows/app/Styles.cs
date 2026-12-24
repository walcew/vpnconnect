using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Markup;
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
          <Style x:Key="SecondaryBodyStyle" TargetType="TextBlock" BasedOn="{StaticResource BodyTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
          </Style>
          <Style x:Key="SecondaryCaptionStyle" TargetType="TextBlock" BasedOn="{StaticResource CaptionTextBlockStyle}">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorSecondaryBrush}"/>
          </Style>
          <Style x:Key="EmptyIconStyle" TargetType="FontIcon">
            <Setter Property="Foreground" Value="{ThemeResource TextFillColorTertiaryBrush}"/>
            <Setter Property="FontSize" Value="48"/>
          </Style>
        </ResourceDictionary>
        """).As<ResourceDictionary>();

    /// Um estilo daqui ou do WinUI, pelo nome. O `As`, e não um cast, que falha no Native AOT com o que o
    /// WinRT devolve.
    public static Style Get(string key) => Application.Current.Resources[key].As<Style>();
}
