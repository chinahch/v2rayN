using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace ServiceLib.Manager;

/// <summary>
/// Manages local official yamabiko sidecar process(es) for EConfigType.Tsubasa nodes.
/// Downloads official AFK-in-RL/yamabiko binary on first use (keeps release ZIP license-clean).
/// </summary>
public sealed class YamabikoManager
{
    public const string DefaultYamabikoVersion = "v310.34";
    public const string DefaultWindowsAmd64ZipUrl = "https://github.com/AFK-in-RL/yamabiko/releases/download/v310.34/yamabiko-310.34-windows-amd64.zip";

    private static readonly Lazy<YamabikoManager> _instance = new(() => new());
    public static YamabikoManager Instance => _instance.Value;

    private const string _tag = "YamabikoManager";
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly ConcurrentDictionary<string, int> _portMap = new();
    private Process? _process;
    private string? _activeIndexId;
    private int _activePort;
    private int _activeCtrlPort;

    public int ActivePort => _activePort;
    public string? ActiveIndexId => _activeIndexId;

    public static string GetExecutablePath()
    {
        return Utils.GetBinPath(Utils.GetExeName("yamabiko"), "yamabiko");
    }

    public int GetLocalPort(string? indexId)
    {
        if (indexId.IsNotEmpty() && _portMap.TryGetValue(indexId, out var port) && port > 0)
        {
            return port;
        }
        return _activePort > 0 ? _activePort : 1080;
    }

    public int AllocateLocalPort(string indexId)
    {
        if (indexId.IsNotEmpty() && _portMap.TryGetValue(indexId, out var existing) && existing > 0)
        {
            return existing;
        }
        var port = FindFreeTcpPort();
        if (indexId.IsNotEmpty())
        {
            _portMap[indexId] = port;
        }
        return port;
    }

    public async Task<(bool Success, int LocalPort, string Message)> EnsureStartedAsync(
        ProfileItem node,
        Func<bool, string, Task>? updateFunc = null)
    {
        await _lock.WaitAsync();
        try
        {
            var exePath = GetExecutablePath();
            if (!File.Exists(exePath))
            {
                var downloaded = await DownloadYamabikoAsync(exePath, updateFunc);
                if (!downloaded.Success)
                {
                    return (false, 0, downloaded.Message);
                }
            }

            StopProcessLocked();

            var socksPort = AllocateLocalPort(node.IndexId ?? string.Empty);
            if (!IsPortFree(socksPort))
            {
                socksPort = FindFreeTcpPort();
                if (node.IndexId.IsNotEmpty())
                {
                    _portMap[node.IndexId] = socksPort;
                }
            }
            var ctrlPort = FindFreeTcpPort();

            var tomlContent = RenderClientToml(node, socksPort, ctrlPort);
            var safeId = new string((node.IndexId ?? "active").Where(char.IsLetterOrDigit).ToArray());
            if (safeId.IsNullOrEmpty())
            {
                safeId = "active";
            }
            var tomlPath = Utils.GetBinConfigPath($"yamabiko_{safeId}.toml");
            var configDir = Path.GetDirectoryName(tomlPath);
            if (configDir.IsNotEmpty())
            {
                Directory.CreateDirectory(configDir);
            }
            await File.WriteAllTextAsync(tomlPath, tomlContent, new UTF8Encoding(false));

            var args = $"-config \"{tomlPath}\"";
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = args,
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };

            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            var recentErr = new ConcurrentQueue<string>();
            proc.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    _ = updateFunc?.Invoke(false, $"[yamabiko] {e.Data}");
                }
            };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    recentErr.Enqueue(e.Data);
                    while (recentErr.Count > 10)
                    {
                        recentErr.TryDequeue(out string? _);
                    }
                    _ = updateFunc?.Invoke(false, $"[yamabiko] {e.Data}");
                }
            };

            if (!proc.Start())
            {
                proc.Dispose();
                return (false, 0, "Failed to start yamabiko process.");
            }
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            _process = proc;
            _activeIndexId = node.IndexId;
            _activePort = socksPort;
            _activeCtrlPort = ctrlPort;

            var ready = await WaitForLocalTcpPortAsync(socksPort, proc, TimeSpan.FromSeconds(6));
            if (!ready)
            {
                var detail = recentErr.Count > 0 ? string.Join(" | ", recentErr) : "timeout waiting for SOCKS port";
                StopProcessLocked();
                return (false, 0, $"yamabiko failed to listen on 127.0.0.1:{socksPort}: {detail}");
            }

            _ = updateFunc?.Invoke(false, $"[yamabiko] listening on 127.0.0.1:{socksPort} ({node.Remarks})");
            return (true, socksPort, "OK");
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            StopProcessLocked();
            return (false, 0, $"yamabiko error: {ex.Message}");
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task StopAsync()
    {
        await _lock.WaitAsync();
        try
        {
            StopProcessLocked();
        }
        finally
        {
            _lock.Release();
        }
    }

    private void StopProcessLocked()
    {
        if (_process != null)
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(1500);
                }
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
            }
            finally
            {
                _process.Dispose();
                _process = null;
            }
        }
        _activeIndexId = null;
        _activePort = 0;
        _activeCtrlPort = 0;
    }

    public static string RenderClientToml(ProfileItem node, int socksPort, int ctrlPort)
    {
        var extra = node.GetProtocolExtra();
        var host = node.Address.TrimEx();
        var exitAddr = host.Contains(':') && !host.StartsWith('[')
            ? $"[{host}]:{node.Port}"
            : $"{host}:{node.Port}";

        var tag = new string((node.Remarks ?? "node").Where(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-').ToArray());
        if (tag.IsNullOrEmpty())
        {
            tag = "VPS";
        }

        var transport = (extra.TsubasaTransport ?? node.Network ?? "udp").Trim().ToLowerInvariant();
        if (!Global.TsubasaTransports.Contains(transport))
        {
            transport = "udp";
        }

        var paths = extra.TsubasaPaths is >= 1 ? Math.Clamp(extra.TsubasaPaths.Value, 1, 16) : 4;
        if (transport is "faketcp" or "faketcp-auto" or "tcp")
        {
            paths = 1;
        }

        var look = (extra.TsubasaLook ?? node.StreamSecurity ?? string.Empty).Trim().ToLowerInvariant();
        var sni = (extra.TsubasaLookName ?? node.Sni ?? string.Empty).Trim();
        if (sni.IsNullOrEmpty() && look is "quic" or "tls")
        {
            sni = "www.bing.com";
        }

        // Enforce valid look <-> transport pairings matching official yamabiko
        if (look is "quic" or "tls")
        {
            look = transport is "tcp" or "faketcp" ? "tls" : "quic";
        }

        var fecEnabled = extra.TsubasaFec ?? true;
        var obfsEnabled = look is not ("quic" or "tls") && (extra.TsubasaObfs ?? false);
        var obfsPrefix = (extra.TsubasaObfsPrefix ?? "tls").Trim();
        var streamsTcp = extra.TsubasaStreamsTcp ?? true;

        var lines = new List<string>
        {
            $"password = \"{EscapeToml(node.Password ?? string.Empty)}\"",
            $"exits = [\"{EscapeToml(tag)}={EscapeToml(exitAddr)}\"]",
            $"transport = \"{EscapeToml(transport)}\"",
            $"socks-listen = \"127.0.0.1:{socksPort}\"",
            $"control = \"127.0.0.1:{ctrlPort}\"",
        };

        if (transport is not "tcp")
        {
            lines.Add($"paths = {paths}");
            lines.Add("reorder = true");
        }

        var maxRate = (extra.TsubasaMaxRate ?? string.Empty).Trim();
        if (maxRate.IsNotEmpty())
        {
            if (maxRate.All(char.IsDigit))
            {
                maxRate += "M";
            }
            lines.Add($"max-rate = \"{EscapeToml(maxRate)}\"");
        }

        var window = (extra.TsubasaWindow ?? string.Empty).Trim();
        if (window.IsNotEmpty())
        {
            lines.Add($"window = \"{EscapeToml(window)}\"");
        }

        var hop = (extra.TsubasaHop ?? string.Empty).Trim();
        if (transport is not "tcp" && hop.IsNotEmpty())
        {
            lines.Add($"hop = \"{EscapeToml(hop)}\"");
        }

        if (look is "quic" or "tls")
        {
            lines.Add($"look = \"{look}\"");
            lines.Add($"look-name = \"{EscapeToml(sni)}\"");
        }

        lines.Add(string.Empty);
        lines.Add("[fec]");
        lines.Add($"enabled = {(fecEnabled ? "true" : "false")}");
        if (extra.TsubasaFecTarget is > 0)
        {
            lines.Add($"target = {extra.TsubasaFecTarget.Value.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture)}");
        }

        lines.Add(string.Empty);
        lines.Add("[obfs]");
        lines.Add($"enabled = {(obfsEnabled ? "true" : "false")}");
        if (obfsEnabled && obfsPrefix.IsNotEmpty())
        {
            lines.Add($"prefix = \"{EscapeToml(obfsPrefix)}\"");
        }

        lines.Add(string.Empty);
        lines.Add("[streams]");
        lines.Add($"tcp = {(streamsTcp ? "true" : "false")}");
        lines.Add("udp = false");

        return string.Join("\n", lines) + "\n";
    }

    /// <summary>
    /// Returns CIDR prefixes (/32 or /128) for a Tsubasa server address so TUN excludes it automatically.
    /// </summary>
    public static async Task<List<string>> ResolveBypassCidrsAsync(string? address)
    {
        var result = new List<string>();
        var raw = (address ?? string.Empty).Trim().Trim('[', ']');
        if (raw.IsNullOrEmpty())
        {
            return result;
        }
        if (IPAddress.TryParse(raw, out var ip))
        {
            result.Add(ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"{ip}/128" : $"{ip}/32");
            return result;
        }
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var ips = await Dns.GetHostAddressesAsync(raw, cts.Token);
            foreach (var resolved in ips.Distinct())
            {
                if (resolved.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    result.Add($"{resolved}/128");
                }
                else if (resolved.AddressFamily == AddressFamily.InterNetwork)
                {
                    result.Add($"{resolved}/32");
                }
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        return result;
    }

    private static async Task<(bool Success, string Message)> DownloadYamabikoAsync(
        string targetExePath,
        Func<bool, string, Task>? updateFunc)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return (false, $"yamabiko binary not found at {targetExePath}. Please download official yamabiko ({DefaultYamabikoVersion}) there.");
        }

        try
        {
            var dir = Path.GetDirectoryName(targetExePath)!;
            Directory.CreateDirectory(dir);
            var tmpZip = Path.Combine(dir, $"yamabiko-{Guid.NewGuid():N}.zip");

            _ = updateFunc?.Invoke(false, $"[yamabiko] downloading {DefaultYamabikoVersion} from GitHub...");
            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = true,
                AutomaticDecompression = DecompressionMethods.All,
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("v2rayN-tsubasa/1.0");

            await using (var resp = await client.GetStreamAsync(DefaultWindowsAmd64ZipUrl))
            await using (var fs = File.Create(tmpZip))
            {
                await resp.CopyToAsync(fs);
            }

            using (var archive = ZipFile.OpenRead(tmpZip))
            {
                var entry = archive.Entries.FirstOrDefault(e =>
                    string.Equals(Path.GetFileName(e.FullName), "yamabiko.exe", StringComparison.OrdinalIgnoreCase));
                if (entry == null)
                {
                    return (false, "Downloaded archive does not contain yamabiko.exe");
                }
                var tmpExe = targetExePath + ".tmp";
                entry.ExtractToFile(tmpExe, overwrite: true);
                File.Move(tmpExe, targetExePath, overwrite: true);

                // Extract WinDivert sidecar files if present (required for faketcp on Windows)
                foreach (var helperName in new[] { "WinDivert.dll", "WinDivert64.sys" })
                {
                    var hEntry = archive.Entries.FirstOrDefault(e =>
                        string.Equals(Path.GetFileName(e.FullName), helperName, StringComparison.OrdinalIgnoreCase));
                    if (hEntry != null)
                    {
                        var dst = Path.Combine(dir, helperName);
                        if (!File.Exists(dst))
                        {
                            hEntry.ExtractToFile(dst, overwrite: true);
                        }
                    }
                }
            }

            try { File.Delete(tmpZip); } catch { /* ignore */ }
            _ = updateFunc?.Invoke(false, $"[yamabiko] installed to {targetExePath}");
            return (true, "OK");
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            return (false, $"Failed to auto-download yamabiko ({DefaultYamabikoVersion}): {ex.Message}. You can manually place yamabiko.exe at {targetExePath}.");
        }
    }

    private static async Task<bool> WaitForLocalTcpPortAsync(int port, Process proc, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (proc.HasExited)
            {
                return false;
            }
            try
            {
                using var tcp = new TcpClient();
                using var cts = new CancellationTokenSource(250);
                await tcp.ConnectAsync(IPAddress.Loopback, port, cts.Token);
                return true;
            }
            catch
            {
                await Task.Delay(120);
            }
        }
        return false;
    }

    private static int FindFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static bool IsPortFree(int port)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string EscapeToml(string value)
    {
        return value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", string.Empty).Replace("\n", string.Empty);
    }
}
