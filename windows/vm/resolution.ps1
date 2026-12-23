# Resolução da VM vpnconnect-windows em 1920x1080, gravada no registro: o driver virtio-gpu começa
# em 1024x768. Precisa da sessão do usuário, por isso o vm.sh a roda pelo open.
Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class Screen {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DevMode {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string device;
        public short specVersion, driverVersion, size, driverExtra;
        public int fields, x, y, orientation, fixedOutput;
        public short color, duplex, yResolution, ttOption, collate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string form;
        public short logPixels;
        public int bitsPerPel, width, height, flags, frequency;
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettings(string device, int mode, ref DevMode dm);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int ChangeDisplaySettings(ref DevMode dm, int flags);
    public static int Set(int width, int height) {
        var dm = new DevMode();
        dm.size = (short)Marshal.SizeOf(dm);
        EnumDisplaySettings(null, -1, ref dm);
        dm.width = width;
        dm.height = height;
        dm.fields = 0x180000; // DM_PELSWIDTH | DM_PELSHEIGHT
        return ChangeDisplaySettings(ref dm, 1); // CDS_UPDATEREGISTRY
    }
}
'@
[Screen]::Set(1920, 1080) | Out-Null
