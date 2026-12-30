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
/// Supports both a persistent active sidecar and temporary sidecars for RealPing/Speedtest.
/// </summary>
public sealed class YamabikoManager
{
    public const string DefaultYamabikoVersion = "v313.71";
    public const string DefaultWindowsAmd64ZipUrl = "https://github.com/AFK-in-RL/yamabiko/releases/download/v313.71/yamabiko-313.71-windows-amd64.zip";
    public const string DefaultWindowsAmd64ZipSha256 = "54285a1c118ee951324ae11985c6669513e28f9c4c8cab111677dd50c6f68ab7";

    private static readonly Lazy<YamabikoManager> _instance = new(() => new());
    public static YamabikoManager Instance => _instance.Value;

    private const string _tag = "YamabikoManager";
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly SemaphoreSlim _downloadLock = new(1, 1);
    private readonly ConcurrentDictionary<string, int> _portMap = new();
    private bool _versionChecked;
    private Process? _process;
    private string? _activeIndexId;
    private string? _activeConfigHash;
    private int _activePort;
    private int _activeCtrlPort;

    public int ActivePort => _activePort;
    public string? ActiveIndexId => _activeIndexId;

    public bool NeedsReload(ProfileItem? node)
    {
        if (node == null || node.ConfigType != EConfigType.Tsubasa)
        {
            return false;
        }
        if (_process is not { HasExited: false })
        {
            return false;
        }
        var nextHash = ComputeConfigHash(node);
        return !string.Equals(_activeConfigHash, nextHash, StringComparison.Ordinal);
    }

    private static string ComputeConfigHash(ProfileItem node)
    {
        var canonical = RenderClientToml(node, 0, 0);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    public static string GetEndpointKey(ProfileItem node)
    {
        var extra = node.GetProtocolExtra();
        var host = (node.Address ?? string.Empty).Trim().Trim('[', ']').ToLowerInvariant();
        var transport = (extra.TsubasaTransport ?? node.Network ?? "udp").Trim().ToLowerInvariant();
        if (transport == "auto")
        {
            transport = "faketcp-auto";
        }
        var look = (extra.TsubasaLook ?? node.StreamSecurity ?? string.Empty).Trim().ToLowerInvariant();
        var sni = (extra.TsubasaLookName ?? node.Sni ?? string.Empty).Trim().ToLowerInvariant();
        var key = string.Join('|',
            host,
            node.Port,
            node.Password ?? string.Empty,
            transport,
            look,
            sni,
            extra.TsubasaPaths ?? 4,
            extra.TsubasaHop ?? string.Empty,
            extra.TsubasaFec ?? true,
            extra.TsubasaFecTarget?.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty,
            extra.TsubasaObfs ?? false,
            extra.TsubasaObfsPrefix ?? string.Empty,
            extra.TsubasaMaxRate ?? string.Empty,
            extra.TsubasaWindow ?? string.Empty,
            extra.TsubasaStreamsTcp ?? true);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(key)));
    }

    public async Task<(bool Success, int SocksPort, TempSidecarHandle? Handle, string Message)> StartSingleForSpeedtestAsync(
        ProfileItem node,
        Func<bool, string, Task>? updateFunc = null,
        TimeSpan? timeout = null)
    {
        var exeResult = await EnsureExecutableAsync(updateFunc);
        if (!exeResult.Success)
        {
            return (false, 0, null, exeResult.Message);
        }

        if (_process is { HasExited: false } && _activePort > 0
            && string.Equals(_activeConfigHash, ComputeConfigHash(node), StringComparison.Ordinal))
        {
            return (true, _activePort, null, "REUSED");
        }

        var socksPort = FindFreeTcpPort();
        var ctrlPort = FindFreeTcpPort();
        var tomlPath = Utils.GetBinConfigPath($"yamabiko_test_{Guid.NewGuid():N}.toml");
        var started = await SpawnSidecarAsync(
            exeResult.ExePath,
            node,
            socksPort,
            ctrlPort,
            tomlPath,
            updateFunc,
            waitForSocksFirst: true,
            timeout: timeout ?? TimeSpan.FromMilliseconds(2500));

        if (started.Success && started.Process != null && started.SocksReady)
        {
            return (true, socksPort, new TempSidecarHandle([(started.Process, tomlPath)]), "OK");
        }

        try
        {
            if (started.Process != null)
            {
                if (!started.Process.HasExited)
                {
                    started.Process.Kill(entireProcessTree: true);
                }
                started.Process.Dispose();
            }
        }
        catch { /* ignore */ }
        try { if (File.Exists(tomlPath)) File.Delete(tomlPath); } catch { /* ignore */ }

        return (false, 0, null, started.Success ? "handshake timeout" : started.Message);
    }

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
            var exeResult = await EnsureExecutableAsync(updateFunc);
            if (!exeResult.Success)
            {
                return (false, 0, exeResult.Message);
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

            var safeId = new string((node.IndexId ?? "active").Where(char.IsLetterOrDigit).ToArray());
            if (safeId.IsNullOrEmpty())
            {
                safeId = "active";
            }
            var tomlPath = Utils.GetBinConfigPath($"yamabiko_{safeId}.toml");
            var started = await SpawnSidecarAsync(exeResult.ExePath, node, socksPort, ctrlPort, tomlPath, updateFunc, waitForSocksFirst: true);
            if (!started.Success)
            {
                return (false, 0, started.Message);
            }

            _process = started.Process;
            _activeIndexId = node.IndexId;
            _activeConfigHash = ComputeConfigHash(node);
            _activePort = socksPort;
            _activeCtrlPort = ctrlPort;

            _ = updateFunc?.Invoke(false, $"[yamabiko] active for {node.Remarks} (socks=127.0.0.1:{socksPort}, ctrl=127.0.0.1:{ctrlPort})");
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

    public sealed class TempSidecarHandle : IDisposable
    {
        private readonly List<(Process Proc, string TomlPath)> _items;
        private int _disposed;

        internal TempSidecarHandle(List<(Process Proc, string TomlPath)> items)
        {
            _items = items;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }
            foreach (var (proc, tomlPath) in _items)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(1000);
                    }
                }
                catch { /* ignore */ }
                finally
                {
                    proc.Dispose();
                }
                try
                {
                    if (File.Exists(tomlPath))
                    {
                        File.Delete(tomlPath);
                    }
                }
                catch { /* ignore */ }
            }
        }
    }

    /// <summary>
    /// Starts temporary yamabiko sidecar(s) for RealPing / Speedtest nodes.
    /// Caller disposes the returned handle when the speedtest core process exits.
    /// </summary>
    public async Task<TempSidecarHandle?> StartTemporaryForSpeedtestAsync(
        IEnumerable<ProfileItem> nodes,
        Func<bool, string, Task>? updateFunc = null)
    {
        var tsubasaNodes = nodes
            .Where(n => n != null && n.ConfigType == EConfigType.Tsubasa && n.IndexId.IsNotEmpty())
            .GroupBy(n => n.IndexId)
            .Select(g => g.First())
            .ToList();

        if (tsubasaNodes.Count == 0)
        {
            return null;
        }

        var exeResult = await EnsureExecutableAsync(updateFunc);
        if (!exeResult.Success)
        {
            _ = updateFunc?.Invoke(false, exeResult.Message);
            return null;
        }

        var spawned = new List<(Process Proc, string TomlPath)>();
        var lockObj = new object();

        var tasks = tsubasaNodes.Select(async node =>
        {
            // Reuse active persistent sidecar if already running for this node
            if (_process is { HasExited: false } && _activeIndexId == node.IndexId && _activePort > 0)
            {
                _portMap[node.IndexId] = _activePort;
                return;
            }

            var socksPort = FindFreeTcpPort();
            var ctrlPort = FindFreeTcpPort();
            var tomlPath = Utils.GetBinConfigPath($"yamabiko_test_{Guid.NewGuid():N}.toml");

            // Store the allocated port immediately so speedtest config generation uses it.
            _portMap[node.IndexId] = socksPort;

            var started = await SpawnSidecarAsync(exeResult.ExePath, node, socksPort, ctrlPort, tomlPath, updateFunc, waitForSocksFirst: true, timeout: TimeSpan.FromMilliseconds(2500));
            if (started.Success && started.Process != null && started.SocksReady)
            {
                lock (lockObj)
                {
                    spawned.Add((started.Process, tomlPath));
                }
            }
            else
            {
                try
                {
                    if (started.Process != null)
                    {
                        if (!started.Process.HasExited)
                        {
                            started.Process.Kill(entireProcessTree: true);
                        }
                        started.Process.Dispose();
                    }
                }
                catch { /* ignore */ }
                try { if (File.Exists(tomlPath)) File.Delete(tomlPath); } catch { /* ignore */ }
                _ = updateFunc?.Invoke(false, $"[yamabiko-test] {node.Remarks}: {(started.Success ? "handshake timeout" : started.Message)}");
            }
        });

        await Task.WhenAll(tasks);
        return spawned.Count > 0 ? new TempSidecarHandle(spawned) : null;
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

    private async Task<(bool Success, Process? Process, bool SocksReady, string Message)> SpawnSidecarAsync(
        string exePath,
        ProfileItem node,
        int socksPort,
        int ctrlPort,
        string tomlPath,
        Func<bool, string, Task>? updateFunc,
        bool waitForSocksFirst,
        TimeSpan? timeout = null)
    {
        var tomlContent = RenderClientToml(node, socksPort, ctrlPort);
        var configDir = Path.GetDirectoryName(tomlPath);
        if (configDir.IsNotEmpty())
        {
            Directory.CreateDirectory(configDir);
        }
        await File.WriteAllTextAsync(tomlPath, tomlContent, new UTF8Encoding(false));

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = $"-config \"{tomlPath}\"",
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
            return (false, null, false, "Failed to start yamabiko process.");
        }
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        // yamabiko v310.34 binds control immediately (<1s), and only binds socks-listen after the
        // first successful server handshake. For active mode wait for ctrl (or socks); for speedtest
        // wait briefly for socks (falling back to ctrl if handshake takes longer).
        var waitTimeout = timeout ?? TimeSpan.FromSeconds(5);
        var (ready, socksReady) = waitForSocksFirst
            ? await WaitForPortsAsync(socksPort, ctrlPort, proc, waitTimeout, requireSocks: true)
            : await WaitForPortsAsync(socksPort, ctrlPort, proc, waitTimeout, requireSocks: false);

        if (!ready && proc.HasExited)
        {
            var detail = recentErr.Count > 0 ? string.Join(" | ", recentErr) : "process exited";
            proc.Dispose();
            return (false, null, false, $"yamabiko exited: {detail}");
        }

        return (true, proc, socksReady, "OK");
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
        _activeConfigHash = null;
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
        if (transport == "auto")
        {
            transport = "faketcp-auto";
        }
        if (!Global.TsubasaTransports.Contains(transport))
        {
            transport = "udp";
        }

        // yamabiko 313.05 supports paths > 1 on udp, faketcp, and faketcp-auto.
        var paths = extra.TsubasaPaths is >= 1 ? Math.Clamp(extra.TsubasaPaths.Value, 1, 16) : 4;

        var look = (extra.TsubasaLook ?? node.StreamSecurity ?? string.Empty).Trim().ToLowerInvariant();
        var sni = (extra.TsubasaLookName ?? node.Sni ?? string.Empty).Trim();
        if (sni.IsNullOrEmpty() && look is "quic" or "tls")
        {
            sni = "www.bing.com";
        }

        if (look is "quic" or "tls")
        {
            look = transport == "faketcp" ? "tls" : "quic";
        }

        var fecEnabled = extra.TsubasaFec ?? true;
        var obfsEnabled = look is not ("quic" or "tls") && (extra.TsubasaObfs ?? false);
        // yamabiko 313.05: omit prefix = "tls" under [obfs] so UDP packets do not share a 17 03 03 fingerprint.
        var obfsPrefix = (extra.TsubasaObfsPrefix ?? string.Empty).Trim();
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
        if (obfsEnabled && obfsPrefix.IsNotEmpty() && !string.Equals(obfsPrefix, "tls", StringComparison.OrdinalIgnoreCase))
        {
            lines.Add($"prefix = \"{EscapeToml(obfsPrefix)}\"");
        }

        lines.Add(string.Empty);
        lines.Add("[streams]");
        lines.Add($"tcp = {(streamsTcp ? "true" : "false")}");
        lines.Add("udp = false");

        return string.Join("\n", lines) + "\n";
    }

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

    private async Task<(bool Success, string ExePath, string Message)> EnsureExecutableAsync(Func<bool, string, Task>? updateFunc)
    {
        var exePath = GetExecutablePath();
        if (File.Exists(exePath) && _versionChecked)
        {
            return (true, exePath, "OK");
        }

        await _downloadLock.WaitAsync();
        try
        {
            if (File.Exists(exePath) && _versionChecked)
            {
                return (true, exePath, "OK");
            }

            if (File.Exists(exePath))
            {
                var currentVer = await ReadInstalledVersionAsync(exePath);
                var expectedVer = DefaultYamabikoVersion.TrimStart('v');
                if (IsVersionAtLeast(currentVer, expectedVer))
                {
                    _versionChecked = true;
                    return (true, exePath, "OK");
                }
                if (_process is { HasExited: false })
                {
                    _versionChecked = true;
                    return (true, exePath, "OK");
                }
                _ = updateFunc?.Invoke(false, $"[yamabiko] upgrading {currentVer ?? "unknown"} -> {DefaultYamabikoVersion}...");
                var upg = await DownloadYamabikoAsync(exePath, updateFunc);
                _versionChecked = true;
                if (!upg.Success)
                {
                    Logging.SaveLog($"{_tag}: upgrade to {DefaultYamabikoVersion} failed, keeping existing binary: {upg.Message}");
                }
                return (true, exePath, "OK");
            }

            var res = await DownloadYamabikoAsync(exePath, updateFunc);
            if (res.Success)
            {
                _versionChecked = true;
            }
            return (res.Success, exePath, res.Message);
        }
        finally
        {
            _downloadLock.Release();
        }
    }

    private static bool IsVersionAtLeast(string? current, string expected)
    {
        if (string.IsNullOrWhiteSpace(current))
        {
            return false;
        }
        var curTrim = current.Trim().TrimStart('v');
        var expTrim = expected.Trim().TrimStart('v');
        if (Version.TryParse(curTrim, out var curV) && Version.TryParse(expTrim, out var expV))
        {
            return curV >= expV;
        }
        return string.Equals(curTrim, expTrim, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string?> ReadInstalledVersionAsync(string exePath)
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = "-version",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                },
            };
            if (!proc.Start())
            {
                return null;
            }
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var stdout = await proc.StandardOutput.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);
            // Example: "yamabiko 313.05 (wire protocol 2; go1.27.5 windows/amd64; fec gfni)"
            var parts = stdout.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return parts.Length >= 2 && string.Equals(parts[0], "yamabiko", StringComparison.OrdinalIgnoreCase)
                ? parts[1].TrimStart('v')
                : null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<(bool Success, string Message)> DownloadYamabikoAsync(
        string targetExePath,
        Func<bool, string, Task>? updateFunc)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return (false, $"yamabiko binary not found at {targetExePath}. Please download official yamabiko ({DefaultYamabikoVersion}) there.");
        }

        var dir = Path.GetDirectoryName(targetExePath)!;
        Directory.CreateDirectory(dir);
        var tmpZip = Path.Combine(dir, $"yamabiko-{Guid.NewGuid():N}.zip");

        var proxies = new List<IWebProxy?> { HttpClient.DefaultProxy };
        foreach (var candidatePort in new[] { 10808, 1086, 1083, 1080 })
        {
            if (!IsPortFree(candidatePort))
            {
                proxies.Add(new WebProxy($"socks5://127.0.0.1:{candidatePort}"));
            }
        }
        proxies.Add(null); // direct fallback

        Exception? lastError = null;
        try
        {
            _ = updateFunc?.Invoke(false, $"[yamabiko] downloading {DefaultYamabikoVersion} from GitHub...");
            var downloaded = false;
            foreach (var proxy in proxies)
            {
                try
                {
                    using var handler = new HttpClientHandler
                    {
                        AllowAutoRedirect = true,
                        AutomaticDecompression = DecompressionMethods.All,
                        UseProxy = proxy != null,
                        Proxy = proxy,
                    };
                    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(2) };
                    client.DefaultRequestHeaders.UserAgent.ParseAdd("v2rayN-tsubasa/1.0");
                    await using var resp = await client.GetStreamAsync(DefaultWindowsAmd64ZipUrl);
                    await using var fs = File.Create(tmpZip);
                    await resp.CopyToAsync(fs);
                    downloaded = true;
                    break;
                }
                catch (Exception ex)
                {
                    lastError = ex;
                    try { if (File.Exists(tmpZip)) File.Delete(tmpZip); } catch { /* ignore */ }
                }
            }

            if (!downloaded)
            {
                return (false, $"Failed to auto-download yamabiko ({DefaultYamabikoVersion}): {lastError?.Message}. You can manually place yamabiko.exe at {targetExePath}.");
            }

            if (DefaultWindowsAmd64ZipSha256.IsNotEmpty())
            {
                await using var checkStream = File.OpenRead(tmpZip);
                var actualHash = Convert.ToHexString(await SHA256.HashDataAsync(checkStream)).ToLowerInvariant();
                if (!string.Equals(actualHash, DefaultWindowsAmd64ZipSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return (false, $"Downloaded yamabiko ({DefaultYamabikoVersion}) SHA-256 mismatch (got {actualHash}).");
                }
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

            _ = updateFunc?.Invoke(false, $"[yamabiko] installed to {targetExePath}");
            return (true, "OK");
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            return (false, $"Failed to install yamabiko ({DefaultYamabikoVersion}): {ex.Message}.");
        }
        finally
        {
            try { if (File.Exists(tmpZip)) File.Delete(tmpZip); } catch { /* ignore */ }
        }
    }

    private static async Task<(bool Ready, bool SocksReady)> WaitForPortsAsync(int socksPort, int ctrlPort, Process proc, TimeSpan timeout, bool requireSocks)
    {
        var deadline = DateTime.UtcNow + timeout;
        var ctrlUp = false;
        while (DateTime.UtcNow < deadline)
        {
            if (proc.HasExited)
            {
                return (false, false);
            }
            if (await TryConnectAsync(socksPort))
            {
                return (true, true);
            }
            if (!ctrlUp && await TryConnectAsync(ctrlPort))
            {
                ctrlUp = true;
                if (!requireSocks)
                {
                    return (true, false);
                }
            }
            await Task.Delay(50);
        }
        return (ctrlUp, false);
    }

    private static async Task<bool> TryConnectAsync(int port)
    {
        try
        {
            using var tcp = new TcpClient();
            using var cts = new CancellationTokenSource(100);
            await tcp.ConnectAsync(IPAddress.Loopback, port, cts.Token);
            return true;
        }
        catch
        {
            return false;
        }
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
