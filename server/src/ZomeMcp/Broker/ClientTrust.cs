using System.Net;

namespace ZomeMcp.Broker;

/// <summary>Politica de confianca: que client_id (CIMD) e que redirect_uris (CIMD/DCR) sao aceites. Sem loopback (Claude Code / VS Code fora de ambito).</summary>
public sealed class ClientTrust
{
    private readonly TrustOptions _t;
    public ClientTrust(BrokerConfig cfg) { _t = cfg.Options.Trust; }
    public bool AllowUnknown => _t.AllowUnknownClients;
    public bool TreatPrivateKeyJwtAsPublic => _t.TreatPrivateKeyJwtAsPublic;

    public bool ClientIdHostAllowed(string host) => _t.AllowUnknownClients || _t.AllowedClientIdHosts.Contains(host, StringComparer.OrdinalIgnoreCase);

    /// <summary>https absoluto, sem fragmento/userinfo/query, host NUNCA loopback/IP; host na allowlist (e caminho no prefixo permitido). Comparacao de redirect na autorizacao e sempre exacta.</summary>
    public bool RedirectAllowed(string uri, out string why)
    {
        why = "";
        if (uri.Length > 1024 || uri.Any(c => c < 0x21 || c > 0x7E) || uri.Contains('\\')) { why = "formato"; return false; }
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) { why = "so https"; return false; }
        if (uri.Contains('#') || !string.IsNullOrEmpty(u.UserInfo) || uri.Contains('@')) { why = "fragmento ou userinfo"; return false; }
        if (!uri.StartsWith("https://" + u.Host + "/", StringComparison.OrdinalIgnoreCase)) { why = "porta ou host ambiguo"; return false; }
        if (u.IsLoopback || IPAddress.TryParse(u.Host, out _) || u.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || !u.Host.Contains('.')) { why = "host"; return false; }
        if (!_t.AllowUnknownClients)
        {
            if (!_t.AllowedRedirectHosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase)) { why = "host fora da allowlist"; return false; }
            if (_t.AllowedRedirectPaths.Length > 0 && !_t.AllowedRedirectPaths.Any(p => PathMatches(u.AbsolutePath, p))) { why = "caminho fora da allowlist"; return false; }
        }
        return true;
    }

    private static bool PathMatches(string path, string rule) =>
        rule.EndsWith('/') ? path.StartsWith(rule, StringComparison.Ordinal) && path.Length > rule.Length : path == rule || path.StartsWith(rule + "/", StringComparison.Ordinal);
}
