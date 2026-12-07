using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Nava.Core;

internal static class WindowsNetwork
{
    public static string? FindDirectInterface()
    {
        // Ask Windows before Nava installs its routes. A VPN may own the /1
        // internet routes while sing-box's default-interface monitor sees /0.
        if (GetBestInterface(0x01010101, out var index) != 0) return null;
        var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(x =>
            x.OperationalStatus == OperationalStatus.Up &&
            x.Supports(NetworkInterfaceComponent.IPv4) && x.GetIPProperties().GetIPv4Properties().Index == index);
        if (adapter?.Name.StartsWith("Nava-", StringComparison.OrdinalIgnoreCase) == true)
            throw new InvalidOperationException("Another Nava tunnel already owns the internet route. Disconnect it before connecting this instance.");
        return adapter?.Name;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestInterface(uint destination, out uint interfaceIndex);
}
