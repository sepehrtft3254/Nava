using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nava.Core;

public static class WindowsProtection
{
    [StructLayout(LayoutKind.Sequential)] private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptProtectData(ref Blob input, string description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    public static string Protect(string text) => Convert.ToBase64String(Transform(Encoding.UTF8.GetBytes(text), true));
    public static string Unprotect(string text) => Encoding.UTF8.GetString(Transform(Convert.FromBase64String(text), false));
    private static byte[] Transform(byte[] bytes, bool protect)
    {
        var input = new Blob { Length = bytes.Length, Data = Marshal.AllocHGlobal(bytes.Length) };
        var output = new Blob();
        try
        {
            Marshal.Copy(bytes, 0, input.Data, bytes.Length);
            var ok = protect ? CryptProtectData(ref input, "Nava profile", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows could not unlock the profile for this account.");
            var result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally { Marshal.FreeHGlobal(input.Data); if (output.Data != IntPtr.Zero) LocalFree(output.Data); System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }
    public static void SecureDirectory(string path)
    {
        Directory.CreateDirectory(path);
        var sid = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("Cannot determine the Windows account.");
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(sid);
        foreach (var identity in new[] { sid, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            acl.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(acl);
    }
}

public sealed class SecureStore
{
    public string DirectoryPath { get; }
    public string FilePath => Path.Combine(DirectoryPath, "settings.json");
    public SecureStore(string? directory = null) => DirectoryPath = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Nava");

    public AppState Load()
    {
        if (!File.Exists(FilePath)) return new();
        var root = JsonNode.Parse(File.ReadAllText(FilePath))?.AsObject() ?? throw new FormatException("Saved settings are not valid JSON.");
        var state = new AppState
        {
            Settings = root["settings"]?.Deserialize<AppSettings>() ?? new(),
            Apps = root["apps"]?.Deserialize<List<AppRule>>() ?? AppState.DefaultApps(),
            Rules = root["rules"]?.Deserialize<List<DestinationRule>>() ?? [],
            Profiles = [], Subscriptions = []
        };
        // Earlier versions always used proxy DNS in All traffic mode, regardless
        // of the stored toggle. Preserve that behavior when enabling the toggle.
        if ((root["version"]?.GetValue<int>() ?? 1) < 2 && state.Settings.RoutingMode == RoutingMode.All)
            state.Settings.ProxyDns = true;
        if (!Enum.IsDefined(state.Settings.RoutingMode) || !Enum.IsDefined(state.Settings.TunnelMode) || state.Settings.ProxyPort is < 1024 or > 65535)
            throw new FormatException("Saved tunnel settings are invalid. Existing settings were kept.");
        foreach (var node in root["profiles"]?.AsArray() ?? [])
        {
            var profile = node?.Deserialize<ProxyProfile>() ?? throw new FormatException("Invalid saved profile.");
            profile.OutboundJson = WindowsProtection.Unprotect(node!["protectedOutbound"]!.GetValue<string>());
            profile.Source = WindowsProtection.Unprotect(node["protectedSource"]!.GetValue<string>());
            state.Profiles.Add(profile);
        }
        foreach (var node in root["subscriptions"]?.AsArray() ?? [])
        {
            var subscription = node?.Deserialize<Subscription>() ?? throw new FormatException("Invalid saved subscription.");
            subscription.Url = WindowsProtection.Unprotect(node!["protectedUrl"]!.GetValue<string>());
            state.Subscriptions.Add(subscription);
        }
        return state;
    }

    public void Save(AppState state)
    {
        WindowsProtection.SecureDirectory(DirectoryPath);
        var profiles = new JsonArray();
        foreach (var profile in state.Profiles)
        {
            var obj = JsonSerializer.SerializeToNode(profile)!.AsObject();
            obj["protectedOutbound"] = WindowsProtection.Protect(profile.OutboundJson);
            obj["protectedSource"] = WindowsProtection.Protect(profile.Source);
            profiles.Add(obj);
        }
        var subscriptions = new JsonArray();
        foreach (var subscription in state.Subscriptions)
        {
            var obj = JsonSerializer.SerializeToNode(subscription)!.AsObject();
            obj["protectedUrl"] = WindowsProtection.Protect(subscription.Url);
            subscriptions.Add(obj);
        }
        var root = new JsonObject { ["version"] = 2, ["settings"] = JsonSerializer.SerializeToNode(state.Settings), ["apps"] = JsonSerializer.SerializeToNode(state.Apps),
            ["rules"] = JsonSerializer.SerializeToNode(state.Rules), ["profiles"] = profiles, ["subscriptions"] = subscriptions };
        var temporary = FilePath + ".tmp";
        File.WriteAllText(temporary, root.ToJsonString(ConfigurationBuilder.Pretty), new UTF8Encoding(false));
        if (File.Exists(FilePath)) File.Copy(FilePath, FilePath + ".bak", true);
        File.Move(temporary, FilePath, true);
    }
}
