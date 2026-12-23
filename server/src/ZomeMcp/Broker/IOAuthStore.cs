using System.Xml.Linq;

namespace ZomeMcp.Broker;

public sealed record ClientRecord(string ClientId, string Origem, string? Name, string[] RedirectUris, bool Blocked, DateTime? DocExpiraEm, string? DocSha256);
public sealed record SessaoRecord(Guid Id, string ClientId, Guid Oid, Guid Tid, string Email, string Resource, string Scope, DateTime ExpiraEm, DateTime? RevogadaEm);
public sealed record CodeRedeem(Guid SessaoId, string RedirectUri, string CodeChallenge);
public sealed record AccessInfo(Guid SessaoId, Guid Oid, Guid Tid, string Email, string Resource, string Scope, string ClientId);

public enum RedeemOutcome { Ok, Invalid, Reused }

/// <summary>
/// Persistencia do broker (schema oauth). Implementacoes: SqlOAuthStore (SQL Server, login do role mcp_oauth) e, nos testes, um store em memoria.
/// Os tokens so existem em hash; nada aqui devolve ou regista tokens em claro. Todas as datas sao UTC.
/// </summary>
public interface IOAuthStore
{
    // ---- clientes ----
    Task<ClientRecord?> GetClientAsync(string clientId, CancellationToken ct);
    /// <summary>Insere/actualiza um cliente. Devolve true se os redirect_uris mudaram (o consentimento anterior e apagado).</summary>
    Task<bool> UpsertClientAsync(ClientRecord c, string? ipHash, DateTime? docExpira, CancellationToken ct);
    Task TouchClientAsync(string clientId, CancellationToken ct);
    Task RevokeSessionsOfClientAsync(string clientId, string motivo, CancellationToken ct);
    /// <summary>Contagens para os limites do DCR (consistentes entre instancias).</summary>
    Task<(int Total, int Day, int IpHour)> DcrCountsAsync(string ipHash, CancellationToken ct);

    // ---- consentimento ----
    Task<bool> HasConsentAsync(Guid oid, string clientId, CancellationToken ct);
    Task SaveConsentAsync(Guid oid, string clientId, CancellationToken ct);

    // ---- sessoes e tokens ----
    /// <summary>Cria a sessao e o authorization code (hash) numa transaccao.</summary>
    Task<Guid> CreateSessionWithCodeAsync(string clientId, Guid oid, Guid tid, string email, string resource, string scope,
        DateTime sessaoExpira, byte[] codeHash, DateTime codeExpira, string redirectUri, string challenge, CancellationToken ct);
    /// <summary>Resgata o code de forma atomica (uso unico). Reutilizacao detectada: revoga a sessao.</summary>
    Task<(RedeemOutcome Outcome, CodeRedeem? Code)> RedeemCodeAsync(byte[] hash, CancellationToken ct);
    /// <summary>Rotacao atomica do refresh token (so um uso). Se ja tinha sido usado: reutilizacao, a sessao e revogada.</summary>
    Task<(RedeemOutcome Outcome, Guid SessaoId)> RotateRefreshAsync(byte[] hash, CancellationToken ct);
    Task<SessaoRecord?> GetSessionAsync(Guid id, CancellationToken ct);
    Task RevokeSessionAsync(Guid id, string motivo, CancellationToken ct);
    /// <summary>Grava access + refresh (hash) para a sessao.</summary>
    Task InsertTokensAsync(Guid sessaoId, byte[] accessHash, DateTime accessExp, byte[] refreshHash, DateTime refreshExp, CancellationToken ct);
    /// <summary>Validacao do access token em CADA pedido: existe, nao expirou, nao esta revogado, a sessao esta valida e o cliente nao esta bloqueado.</summary>
    Task<AccessInfo?> ValidateAccessAsync(byte[] hash, CancellationToken ct);
    /// <summary>RFC 7009: access = revoga o token; refresh = revoga a sessao inteira.</summary>
    Task RevokeTokenAsync(byte[] hash, CancellationToken ct);

    // ---- auditoria e manutencao ----
    /// <summary>Nunca lanca (a auditoria nao pode derrubar o fluxo): falhas ficam em log.</summary>
    Task AuditAsync(string tipo, string? clientId, Guid? oid, string? ipHash, object? detalhe);
    /// <summary>Limpeza (tokens/sessoes expirados, DCR nao usados, auditoria antiga). Uma instancia de cada vez. Devolve as linhas removidas (0 se outra instancia a esta a fazer).</summary>
    Task<int> PruneAsync(BrokerOptions o, CancellationToken ct);

    // ---- chaves do DataProtection (partilhadas entre instancias; nunca em disco) ----
    IReadOnlyCollection<XElement> GetDataProtectionKeys();
    void StoreDataProtectionKey(string friendlyName, XElement element);
}

public enum AccessEstado { Ok, SemAcesso }

public sealed record AccessResult(AccessEstado Estado, int? PrincipalId);

/// <summary>Email do login -> existe um acl.principal ativo e nao revogado? Decidido na BD (oauth.sp_check_access); o broker nunca le o schema acl.</summary>
public interface IAccessResolver
{
    /// <exception cref="Exception">Qualquer falha (BD indisponivel...) propaga: o login responde 503 (fail-closed).</exception>
    Task<AccessResult> ResolveAsync(string email, CancellationToken ct);
}
