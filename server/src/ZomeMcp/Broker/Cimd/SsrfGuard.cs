using System.Net;
using System.Net.Sockets;

namespace ZomeMcp.Broker.Cimd;

/// <summary>Defesa SSRF do CIMD: classificacao de enderecos de uso especial (RFC 6890 e equivalentes IPv6) e validacao do URL do client_id (draft-ietf-oauth-client-id-metadata-document).</summary>
public static class SsrfGuard
{
    /// <summary>true = endereco que o servidor NAO pode contactar (loopback, privado, link-local incl. 169.254.169.254, CGNAT, multicast, reservado, documentacao, benchmarking, e tuneis IPv6 que embrulham IPv4).</summary>
    public static bool IsSpecialUse(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] == 0 || b[0] == 10 || b[0] == 127
                || (b[0] == 100 && (b[1] & 0xC0) == 64)                    // 100.64/10 CGNAT
                || (b[0] == 169 && b[1] == 254)                            // link-local, metadata cloud
                || (b[0] == 172 && (b[1] & 0xF0) == 16)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)                 // 192.0.0/24
                || (b[0] == 192 && b[1] == 0 && b[2] == 2)                 // TEST-NET-1
                || (b[0] == 192 && b[1] == 88 && b[2] == 99)               // 6to4 relay
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 198 && (b[1] & 0xFE) == 18)                    // 198.18/15
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)              // TEST-NET-2
                || (b[0] == 203 && b[1] == 0 && b[2] == 113)               // TEST-NET-3
                || b[0] >= 224;                                            // multicast + reservado + broadcast
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any)) return true;
            if ((b[0] & 0xFE) == 0xFC) return true;                        // fc00::/7 ULA
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;        // fe80::/10 link-local
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return true;        // fec0::/10 site-local
            if (b[0] == 0xFF) return true;                                 // multicast
            if (b[0] == 0x20 && b[1] == 0x02) return true;                 // 2002::/16 6to4 (embrulha IPv4)
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0) return true;   // 2001::/32 Teredo
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return true; // documentacao
            if (b[0] == 0 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B) return true;    // 64:ff9b::/96 NAT64
            if (b[0] == 0x01 && b[1] == 0 && b.Take(8).Skip(2).All(x => x == 0)) return true; // 100::/64 discard
            if (b.Take(12).All(x => x == 0)) return true;                  // ::a.b.c.d (IPv4-compatible)
            return false;
        }
        return true;
    }

    /// <summary>client_id CIMD: https, host DNS (nao IP literal, nem localhost), sem userinfo/porta/query/fragmento, caminho != "/" e sem "."/"..", <= 512 caracteres, comparacao por string (sem normalizar).</summary>
    public static bool TryValidateClientIdUrl(string? clientId, out Uri? uri, out string error)
    {
        uri = null; error = "";
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 512) { error = "client_id vazio ou demasiado longo"; return false; }
        if (clientId.Any(c => c < 0x21 || c > 0x7E)) { error = "client_id com caracteres invalidos"; return false; }
        if (!clientId.StartsWith("https://", StringComparison.Ordinal)) { error = "client_id tem de ser um URL https"; return false; }
        if (clientId.Contains('#') || clientId.Contains('?') || clientId.Contains('@') || clientId.Contains('\\')) { error = "client_id nao pode ter fragmento, query, userinfo ou barra invertida"; return false; }
        if (!Uri.TryCreate(clientId, UriKind.Absolute, out var u)) { error = "client_id nao e um URL"; return false; }
        var rest = clientId["https://".Length..];
        var slash = rest.IndexOf('/');
        if (slash <= 0) { error = "client_id sem caminho"; return false; }
        var authority = rest[..slash];
        var path = rest[slash..];
        if (authority.Contains(':')) { error = "client_id com porta/IP literal nao suportado"; return false; }
        if (path == "/") { error = "client_id sem caminho"; return false; }
        if (path.Split('/').Any(s => s == "." || s == "..")) { error = "client_id com segmentos '.' ou '..'"; return false; }
        if (IPAddress.TryParse(authority, out _) || authority.Equals("localhost", StringComparison.OrdinalIgnoreCase) || authority.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || !authority.Contains('.') || authority.EndsWith('.')) { error = "host do client_id nao permitido"; return false; }
        if (!string.Equals(u.Host, authority, StringComparison.OrdinalIgnoreCase)) { error = "host do client_id ambiguo"; return false; }
        uri = u; return true;
    }
}
