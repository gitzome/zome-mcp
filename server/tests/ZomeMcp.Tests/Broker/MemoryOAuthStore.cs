using System.Xml.Linq;
using ZomeMcp.Broker;

namespace ZomeMcp.Tests.Broker;

/// <summary>Store em memoria (sem BD) com a mesma semantica do SqlOAuthStore: tokens so em hash, code/refresh de uso unico, reutilizacao revoga a sessao. Para testes.</summary>
public sealed class MemoryOAuthStore : IOAuthStore
{
    public sealed class Cli { public ClientRecord Rec = null!; public string? IpHash; public DateTime Criado; public DateTime? Usado; }
    public sealed class Sess { public Guid Id; public string ClientId = ""; public Guid Oid, Tid; public string Email = "", Resource = "", Scope = ""; public DateTime Expira; public DateTime? Revogada; public string? Motivo; }
    public sealed class Tok { public string Tipo = ""; public Guid Sessao; public DateTime Expira; public DateTime? Usado, Revogado; public string? RedirectUri, Challenge; }
    public sealed record Audit(string Tipo, string? ClientId, Guid? Oid, string? IpHash, string Detalhe);

    private readonly object _g = new();
    public Func<DateTime> Now { get; set; } = () => DateTime.UtcNow;
    public readonly Dictionary<string, Cli> Clients = new(StringComparer.Ordinal);
    public readonly Dictionary<Guid, Sess> Sessions = new();
    public readonly Dictionary<string, Tok> Tokens = new(StringComparer.Ordinal);      // chave = hash em hex: nunca o token em claro
    public readonly HashSet<(Guid, string)> Consents = new();
    public readonly List<Audit> AuditLog = new();
    public readonly List<(string Name, XElement Xml)> DpKeys = new();
    public int PruneCalls;

    private static string K(byte[] h) => Convert.ToHexString(h);

    // ---- helpers de teste (equivalentes aos UPDATE directos na BD) ----
    public void ExpireToken(byte[] hash) { lock (_g) Tokens[K(hash)].Expira = Now().AddSeconds(-1); }
    public void ExpireSessionOf(byte[] tokenHash) { lock (_g) Sessions[Tokens[K(tokenHash)].Sessao].Expira = Now().AddSeconds(-1); }
    public void SetSessionResource(byte[] tokenHash, string resource) { lock (_g) Sessions[Tokens[K(tokenHash)].Sessao].Resource = resource; }
    public void BlockClient(string clientId, bool blocked = true) { lock (_g) { var c = Clients[clientId]; c.Rec = c.Rec with { Blocked = blocked }; } }
    public bool HasTokenHash(byte[] hash) { lock (_g) return Tokens.ContainsKey(K(hash)); }
    public int AuditCount(string tipo) { lock (_g) return AuditLog.Count(a => a.Tipo == tipo); }
    public int SessionCount { get { lock (_g) return Sessions.Count; } }
    public int ClientCount(string origem) { lock (_g) return Clients.Values.Count(c => c.Rec.Origem == origem); }

    public Task<ClientRecord?> GetClientAsync(string clientId, CancellationToken ct) { lock (_g) return Task.FromResult(Clients.TryGetValue(clientId, out var c) ? c.Rec : null); }

    public Task<bool> UpsertClientAsync(ClientRecord c, string? ipHash, DateTime? docExpira, CancellationToken ct)
    {
        lock (_g)
        {
            var rec = c with { DocExpiraEm = docExpira };
            if (!Clients.TryGetValue(c.ClientId, out var cur))
            {
                Clients[c.ClientId] = new Cli { Rec = rec, IpHash = ipHash, Criado = Now() };
                return Task.FromResult(false);
            }
            var changed = !cur.Rec.RedirectUris.OrderBy(x => x, StringComparer.Ordinal).SequenceEqual(c.RedirectUris.OrderBy(x => x, StringComparer.Ordinal));
            cur.Rec = cur.Rec with { Name = c.Name, RedirectUris = c.RedirectUris, DocSha256 = c.DocSha256, DocExpiraEm = docExpira };
            if (changed) Consents.RemoveWhere(x => x.Item2 == c.ClientId);
            return Task.FromResult(changed);
        }
    }

    public Task TouchClientAsync(string clientId, CancellationToken ct) { lock (_g) { if (Clients.TryGetValue(clientId, out var c)) c.Usado = Now(); } return Task.CompletedTask; }

    public Task RevokeSessionsOfClientAsync(string clientId, string motivo, CancellationToken ct)
    {
        lock (_g) foreach (var s in Sessions.Values.Where(s => s.ClientId == clientId && s.Revogada is null)) { s.Revogada = Now(); s.Motivo = motivo; }
        return Task.CompletedTask;
    }

    public Task<(int Total, int Day, int IpHour)> DcrCountsAsync(string ipHash, CancellationToken ct)
    {
        lock (_g)
        {
            var d = Clients.Values.Where(c => c.Rec.Origem == "dcr").ToList();
            var now = Now();
            return Task.FromResult((d.Count, d.Count(c => c.Criado > now.AddDays(-1)), d.Count(c => c.IpHash == ipHash && c.Criado > now.AddHours(-1))));
        }
    }

    public Task<bool> HasConsentAsync(Guid oid, string clientId, CancellationToken ct) { lock (_g) return Task.FromResult(Consents.Contains((oid, clientId))); }
    public Task SaveConsentAsync(Guid oid, string clientId, CancellationToken ct) { lock (_g) Consents.Add((oid, clientId)); return Task.CompletedTask; }

    public Task<Guid> CreateSessionWithCodeAsync(string clientId, Guid oid, Guid tid, string email, string resource, string scope,
        DateTime sessaoExpira, byte[] codeHash, DateTime codeExpira, string redirectUri, string challenge, CancellationToken ct)
    {
        lock (_g)
        {
            var id = Guid.NewGuid();
            Sessions[id] = new Sess { Id = id, ClientId = clientId, Oid = oid, Tid = tid, Email = email, Resource = resource, Scope = scope, Expira = sessaoExpira };
            Tokens[K(codeHash)] = new Tok { Tipo = "code", Sessao = id, Expira = codeExpira, RedirectUri = redirectUri, Challenge = challenge };
            return Task.FromResult(id);
        }
    }

    public Task<(RedeemOutcome Outcome, CodeRedeem? Code)> RedeemCodeAsync(byte[] hash, CancellationToken ct)
    {
        lock (_g)
        {
            if (Tokens.TryGetValue(K(hash), out var t) && t.Tipo == "code")
            {
                if (t.Usado is null && t.Revogado is null && t.Expira > Now()) { t.Usado = Now(); return Task.FromResult<(RedeemOutcome, CodeRedeem?)>((RedeemOutcome.Ok, new CodeRedeem(t.Sessao, t.RedirectUri!, t.Challenge!))); }
                if (t.Usado is not null) { RevokeLocked(t.Sessao, "code_reutilizado"); return Task.FromResult<(RedeemOutcome, CodeRedeem?)>((RedeemOutcome.Reused, null)); }
            }
            return Task.FromResult<(RedeemOutcome, CodeRedeem?)>((RedeemOutcome.Invalid, null));
        }
    }

    public Task<(RedeemOutcome Outcome, Guid SessaoId)> RotateRefreshAsync(byte[] hash, CancellationToken ct)
    {
        lock (_g)
        {
            if (Tokens.TryGetValue(K(hash), out var t) && t.Tipo == "refresh")
            {
                if (t.Usado is null && t.Revogado is null && t.Expira > Now()) { t.Usado = Now(); return Task.FromResult((RedeemOutcome.Ok, t.Sessao)); }
                if (t.Usado is not null) { RevokeLocked(t.Sessao, "refresh_reutilizado"); return Task.FromResult((RedeemOutcome.Reused, t.Sessao)); }
            }
            return Task.FromResult((RedeemOutcome.Invalid, Guid.Empty));
        }
    }

    private void RevokeLocked(Guid id, string motivo) { if (Sessions.TryGetValue(id, out var s) && s.Revogada is null) { s.Revogada = Now(); s.Motivo = motivo; } }

    public Task<SessaoRecord?> GetSessionAsync(Guid id, CancellationToken ct)
    {
        lock (_g) return Task.FromResult(Sessions.TryGetValue(id, out var s) ? new SessaoRecord(s.Id, s.ClientId, s.Oid, s.Tid, s.Email, s.Resource, s.Scope, s.Expira, s.Revogada) : null);
    }

    public Task RevokeSessionAsync(Guid id, string motivo, CancellationToken ct) { lock (_g) RevokeLocked(id, motivo); return Task.CompletedTask; }

    public Task InsertTokensAsync(Guid sessaoId, byte[] accessHash, DateTime accessExp, byte[] refreshHash, DateTime refreshExp, CancellationToken ct)
    {
        lock (_g)
        {
            Tokens[K(accessHash)] = new Tok { Tipo = "access", Sessao = sessaoId, Expira = accessExp };
            Tokens[K(refreshHash)] = new Tok { Tipo = "refresh", Sessao = sessaoId, Expira = refreshExp };
        }
        return Task.CompletedTask;
    }

    public Task<AccessInfo?> ValidateAccessAsync(byte[] hash, CancellationToken ct)
    {
        lock (_g)
        {
            var now = Now();
            if (!Tokens.TryGetValue(K(hash), out var t) || t.Tipo != "access" || t.Revogado is not null || t.Expira <= now) return Task.FromResult<AccessInfo?>(null);
            if (!Sessions.TryGetValue(t.Sessao, out var s) || s.Revogada is not null || s.Expira <= now) return Task.FromResult<AccessInfo?>(null);
            if (!Clients.TryGetValue(s.ClientId, out var c) || c.Rec.Blocked) return Task.FromResult<AccessInfo?>(null);
            return Task.FromResult<AccessInfo?>(new AccessInfo(s.Id, s.Oid, s.Tid, s.Email, s.Resource, s.Scope, s.ClientId));
        }
    }

    public Task RevokeTokenAsync(byte[] hash, CancellationToken ct)
    {
        lock (_g)
            if (Tokens.TryGetValue(K(hash), out var t) && t.Revogado is null)
            {
                t.Revogado = Now();
                if (t.Tipo == "refresh") RevokeLocked(t.Sessao, "revogacao");
            }
        return Task.CompletedTask;
    }

    public Task AuditAsync(string tipo, string? clientId, Guid? oid, string? ipHash, object? detalhe)
    {
        lock (_g) AuditLog.Add(new Audit(tipo, clientId, oid, ipHash, detalhe is null ? "" : System.Text.Json.JsonSerializer.Serialize(detalhe)));
        return Task.CompletedTask;
    }

    public Task<int> PruneAsync(BrokerOptions o, CancellationToken ct) { Interlocked.Increment(ref PruneCalls); return Task.FromResult(0); }

    public IReadOnlyCollection<XElement> GetDataProtectionKeys() { lock (_g) return DpKeys.Select(k => new XElement(k.Xml)).ToList(); }
    public void StoreDataProtectionKey(string friendlyName, XElement element)
    {
        lock (_g)
        {
            DpKeys.RemoveAll(k => k.Name == friendlyName);
            DpKeys.Add((friendlyName, new XElement(element)));
        }
    }
}

/// <summary>Resolver de acesso falso: so os emails mapeados tem acesso (principal_id).</summary>
public sealed class FakeAccess : IAccessResolver
{
    public readonly Dictionary<string, int> Principals = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ana@zome.pt"] = 1, ["bia@zome.pt"] = 2, ["master@zome.pt"] = 3,
    };
    public bool Throw;
    public readonly List<string> Calls = new();
    public Task<AccessResult> ResolveAsync(string email, CancellationToken ct)
    {
        Calls.Add(email);
        if (Throw) throw new InvalidOperationException("BD indisponivel");
        return Task.FromResult(Principals.TryGetValue(email, out var p) ? new AccessResult(AccessEstado.Ok, p) : new AccessResult(AccessEstado.SemAcesso, null));
    }
}
