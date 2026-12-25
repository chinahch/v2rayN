using System.Net;
using System.Web;

namespace ServiceLib.Handler.Fmt;

public class TsubasaFmt : BaseFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var raw = str.TrimEx();
        if (!raw.StartsWith(Global.ProtocolShares[EConfigType.Tsubasa], StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, "tsubasa", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var host = uri.Host;
        if (host.IsNullOrEmpty())
        {
            return null;
        }
        // Strip brackets from IPv6 literals for ProfileItem.Address convention
        if (host.StartsWith('[') && host.EndsWith(']'))
        {
            host = host[1..^1];
        }

        var port = uri.Port;
        if (port is < 1 or > 65535)
        {
            return null;
        }

        var userInfo = uri.UserInfo;
        if (userInfo.IsNullOrEmpty())
        {
            return null;
        }
        var password = string.Join(":", userInfo.Split(':', 2).Select(Uri.UnescapeDataString));
        if (password.IsNullOrEmpty())
        {
            return null;
        }

        var query = HttpUtility.ParseQueryString(uri.Query);
        var transport = (query["transport"] ?? "udp").Trim().ToLowerInvariant();
        if (!Global.TsubasaTransports.Contains(transport))
        {
            transport = "udp";
        }

        var look = (query["look"] ?? string.Empty).Trim().ToLowerInvariant();
        var sni = (query["sni"] ?? query["look-name"] ?? query["look_name"] ?? string.Empty).Trim();
        var obfsRaw = (query["obfs"] ?? string.Empty).Trim().ToLowerInvariant();
        bool obfs = false;
        string? obfsPrefix = null;
        if (obfsRaw is "1" or "true" or "yes" or "on")
        {
            obfs = true;
            obfsPrefix = "tls";
        }
        else if (obfsRaw.IsNotEmpty() && obfsRaw is not ("0" or "false" or "no" or "off" or "none"))
        {
            obfs = true;
            obfsPrefix = obfsRaw;
        }

        // Default look-name when look=quic/tls
        if (look is "quic" or "tls")
        {
            obfs = false;
            if (sni.IsNullOrEmpty())
            {
                sni = "www.bing.com";
            }
        }

        var fecRaw = (query["fec"] ?? "1").Trim().ToLowerInvariant();
        var fec = fecRaw is not ("0" or "false" or "no" or "off");

        double? fecTarget = null;
        if (double.TryParse(query["fec-target"] ?? query["fec_target"], System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var parsedTarget) && parsedTarget > 0)
        {
            fecTarget = parsedTarget;
        }

        var paths = 4;
        if (int.TryParse(query["paths"], out var parsedPaths) && parsedPaths >= 1)
        {
            paths = Math.Clamp(parsedPaths, 1, 16);
        }

        var hop = (query["hop"] ?? string.Empty).Trim();
        if (hop.IsNullOrEmpty() && transport == "udp")
        {
            hop = "10m";
        }

        var maxRate = (query["max-rate"] ?? query["max_rate"] ?? string.Empty).Trim();
        var window = (query["window"] ?? string.Empty).Trim();

        var streamsRaw = (query["streams"] ?? "1").Trim().ToLowerInvariant();
        var streamsTcp = streamsRaw is not ("0" or "false" or "no" or "off");

        var via = (query["via"] ?? string.Empty).Trim();

        var remarks = uri.Fragment.Length > 1 ? Uri.UnescapeDataString(uri.Fragment[1..]) : $"{host}:{port}";

        var item = new ProfileItem
        {
            ConfigType = EConfigType.Tsubasa,
            Address = host,
            Port = port,
            Password = password,
            Remarks = remarks,
            Sni = sni,
            Network = transport,
            StreamSecurity = look,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            TsubasaTransport = transport,
            TsubasaLook = look,
            TsubasaLookName = sni.NullIfEmpty(),
            TsubasaFec = fec,
            TsubasaFecTarget = fecTarget,
            TsubasaObfs = obfs,
            TsubasaObfsPrefix = obfsPrefix,
            TsubasaPaths = paths,
            TsubasaHop = hop.NullIfEmpty(),
            TsubasaMaxRate = maxRate.NullIfEmpty(),
            TsubasaWindow = window.NullIfEmpty(),
            TsubasaStreamsTcp = streamsTcp,
            TsubasaVia = via.NullIfEmpty(),
        });

        msg = string.Empty;
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null || item.Address.IsNullOrEmpty() || item.Password.IsNullOrEmpty())
        {
            return null;
        }

        var extra = item.GetProtocolExtra();
        var transport = (extra.TsubasaTransport ?? item.Network ?? "udp").Trim().ToLowerInvariant();
        if (!Global.TsubasaTransports.Contains(transport))
        {
            transport = "udp";
        }
        var look = (extra.TsubasaLook ?? item.StreamSecurity ?? string.Empty).Trim().ToLowerInvariant();
        var sni = (extra.TsubasaLookName ?? item.Sni ?? string.Empty).Trim();
        var obfs = extra.TsubasaObfs == true;
        var obfsPrefix = (extra.TsubasaObfsPrefix ?? "tls").Trim();

        var query = new List<string>();
        if (transport != "udp")
        {
            query.Add($"transport={Uri.EscapeDataString(transport)}");
        }
        if (look is "quic" or "tls")
        {
            query.Add($"look={Uri.EscapeDataString(look)}");
            if (sni.IsNotEmpty())
            {
                query.Add($"sni={Uri.EscapeDataString(sni)}");
            }
        }
        else if (obfs)
        {
            query.Add($"obfs={Uri.EscapeDataString(obfsPrefix.IsNotEmpty() ? obfsPrefix : "tls")}");
        }
        if (extra.TsubasaFec == false)
        {
            query.Add("fec=0");
        }
        if (extra.TsubasaFecTarget is > 0)
        {
            query.Add($"fec-target={extra.TsubasaFecTarget.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)}");
        }
        if (transport == "udp" && extra.TsubasaPaths is > 0 and not 4)
        {
            query.Add($"paths={extra.TsubasaPaths.Value}");
        }
        if (transport == "udp" && extra.TsubasaHop.IsNotEmpty() && extra.TsubasaHop != "10m")
        {
            query.Add($"hop={Uri.EscapeDataString(extra.TsubasaHop)}");
        }
        if (extra.TsubasaMaxRate.IsNotEmpty())
        {
            query.Add($"max-rate={Uri.EscapeDataString(extra.TsubasaMaxRate)}");
        }
        if (extra.TsubasaWindow.IsNotEmpty())
        {
            query.Add($"window={Uri.EscapeDataString(extra.TsubasaWindow)}");
        }
        if (extra.TsubasaStreamsTcp == false)
        {
            query.Add("streams=0");
        }
        if (extra.TsubasaVia.IsNotEmpty())
        {
            query.Add($"via={Uri.EscapeDataString(extra.TsubasaVia)}");
        }

        var userInfo = string.Join(":", item.Password.Split(':', 2).Select(Uri.EscapeDataString));
        var host = item.Address.Contains(':') && !item.Address.StartsWith('[')
            ? $"[{item.Address}]"
            : item.Address;
        var qs = query.Count > 0 ? "?" + string.Join("&", query) : string.Empty;
        var frag = item.Remarks.IsNotEmpty() ? "#" + Uri.EscapeDataString(item.Remarks) : string.Empty;

        return $"{Global.ProtocolShares[EConfigType.Tsubasa]}{userInfo}@{host}:{item.Port}{qs}{frag}";
    }
}
