using System.Collections.Concurrent;
using ZomeMcp.Broker.Cimd;

namespace ZomeMcp.Broker;

public enum ClientStatus { Ok, Invalid, NotAllowed, Blocked, Unavailable }
public sealed record ClientResolution(ClientStatus Status, ClientRecord? Client, string Reason)
{
    public static ClientResolution Fail(ClientStatus s, string reason) => new(s, null, reason);
}

/// <summary>Resolve o cliente a partir do client_id: CIMD (URL https, via fetch SSRF-safe + cache em BD) ou cliente registado (DCR/static). Aplica a politica de confianca.</summary>
public sealed class ClientRegistry
{
    private readonly BrokerConfig _cfg;
    private readonly IOAuthStore _store;
    private readonly ICimdFetcher _fetcher;
    private readonly ClientTrust _trust;
    private readonly ILogger<ClientRegistry> _log;
    private readonly SemaphoreSlim _gate;
    private readonly ConcurrentDictionary<string, DateTime> _lastFetch = new();

    public ClientRegistry(BrokerConfig cfg, IOAuthStore store, ICimdFetcher fetcher, ClientTrust trust, ILogger<ClientRegistry> log)
    {
        _cfg = cfg; _store = store; _fetcher = fetcher; _trust = trust; _log = log;
        _gate = new SemaphoreSlim(Math.Max(1, cfg.Options.Cimd.MaxConcurrentFetches));
    }

    /// <param name="forAuthorize">true: cliente novo/expirado e obtido (CIMD). false (token): usa o registo guardado; so reobtem se expirou.</param>
    public async Task<ClientResolution> ResolveAsync(string? clientId, string? ip, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 512 || clientId.Any(c => c < 0x21 || c > 0x7E)) return ClientResolution.Fail(ClientStatus.Invalid, "client_id em falta ou invalido");
        if (clientId.StartsWith("https://", StringComparison.Ordinal)) return await ResolveCimdAsync(clientId, ip, ct);
        var row = await _store.GetClientAsync(clientId, ct);
        if (row is null || row.Origem == "cimd") return ClientResolution.Fail(ClientStatus.Invalid, "cliente desconhecido");
        return row.Blocked ? ClientResolution.Fail(ClientStatus.Blocked, "cliente bloqueado") : new ClientResolution(ClientStatus.Ok, row, "");
    }

    private async Task<ClientResolution> ResolveCimdAsync(string clientId, string? ip, CancellationToken ct)
    {
        if (!_cfg.Options.EnableCimd) return ClientResolution.Fail(ClientStatus.Invalid, "CIMD desactivado");
        if (!SsrfGuard.TryValidateClientIdUrl(clientId, out var uri, out var err)) return ClientResolution.Fail(ClientStatus.Invalid, err);
        if (!_trust.ClientIdHostAllowed(uri!.Host)) return ClientResolution.Fail(ClientStatus.NotAllowed, "host do client_id fora da allowlist");

        var row = await _store.GetClientAsync(clientId, ct);
        if (row is { Blocked: true }) return ClientResolution.Fail(ClientStatus.Blocked, "cliente bloqueado");
        if (row is { Origem: "cimd", DocExpiraEm: { } exp } && exp > DateTime.UtcNow) return new ClientResolution(ClientStatus.Ok, row, "");

        // fetch: limite por URL e concorrencia global
        var now = DateTime.UtcNow;
        if (_lastFetch.TryGetValue(clientId, out var last) && (now - last).TotalSeconds < _cfg.Options.Cimd.MinSecondsBetweenFetches)
            return ClientResolution.Fail(ClientStatus.Unavailable, "fetch recente; tente mais tarde");
        _lastFetch[clientId] = now;
        if (_lastFetch.Count > 5000) foreach (var k in _lastFetch.Where(x => (now - x.Value).TotalMinutes > 10).Select(x => x.Key).ToList()) _lastFetch.TryRemove(k, out _);
        if (!await _gate.WaitAsync(TimeSpan.FromSeconds(2), ct)) return ClientResolution.Fail(ClientStatus.Unavailable, "demasiados fetches em curso");
        CimdFetchResult res;
        try { res = await _fetcher.FetchAsync(uri, ct); }
        finally { _gate.Release(); }

        if (!res.Ok)
        {
            await _store.AuditAsync("cimd_fetch_falhou", clientId, null, Tokens.IpHash(ip), new { motivo = res.Error, transitorio = res.Transient });
            return ClientResolution.Fail(res.Transient ? ClientStatus.Unavailable : ClientStatus.Invalid, "documento do cliente indisponivel");
        }
        if (!CimdDocument.TryParse(res.Body!, clientId, _trust, out var parsed, out var perr))
        {
            await _store.AuditAsync("cimd_invalido", clientId, null, Tokens.IpHash(ip), new { motivo = perr });
            if (row is not null) await _store.RevokeSessionsOfClientAsync(clientId, "cimd_invalido", ct);   // documento deixou de validar: terminal
            return ClientResolution.Fail(ClientStatus.Invalid, "documento do cliente invalido");
        }
        var ttl = TimeSpan.FromMinutes(Math.Clamp((res.MaxAge ?? TimeSpan.FromHours(1)).TotalMinutes, _cfg.Options.Cimd.MinCacheMinutes, _cfg.Options.Cimd.MaxCacheHours * 60.0));
        var rec = new ClientRecord(clientId, "cimd", parsed!.Name, parsed.RedirectUris, false, null, parsed.Sha256);
        var changed = await _store.UpsertClientAsync(rec, null, DateTime.UtcNow + ttl, ct);
        await _store.AuditAsync(row is null ? "cimd_registado" : "cimd_actualizado", clientId, null, Tokens.IpHash(ip),
            new { redirects = parsed.RedirectUris, auth = parsed.DeclaredAuth, mudou_redirects = changed });
        return new ClientResolution(ClientStatus.Ok, rec with { DocExpiraEm = DateTime.UtcNow + ttl }, "");
    }
}
