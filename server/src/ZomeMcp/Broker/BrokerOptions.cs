namespace ZomeMcp.Broker;

/// <summary>
/// OAuth Broker (este servidor e o Authorization Server dos clientes MCP; o Entra e so o IdP do login). Seccao Zome:Broker (env ZOME__Broker__*).
/// Sem segredos aqui: o client secret do Entra vem de EntraBroker__ClientSecret (ambiente).
/// </summary>
public sealed class BrokerOptions
{
    public bool Enabled { get; set; }
    /// <summary>Connection string do login do role mcp_oauth (schema oauth). ZOME__Broker__ConnectionString. Tem de ser distinta das de leitura e de admin.</summary>
    public string ConnectionString { get; set; } = "";
    public int AccessTokenHours { get; set; } = 8;
    public int RefreshTokenDays { get; set; } = 90;
    /// <summary>Duracao maxima absoluta de uma sessao (o refresh nao a estende): depois, novo login Microsoft.</summary>
    public int SessionMaxDays { get; set; } = 180;
    public int AuthCodeSeconds { get; set; } = 60;
    /// <summary>Validade do cookie de sessao do broker (evita novo login Microsoft ao ligar outro cliente).</summary>
    public int SsoHours { get; set; } = 8;
    public bool EnableCimd { get; set; } = true;
    public bool EnableDcr { get; set; } = true;
    public TrustOptions Trust { get; set; } = new();
    public CimdOptions Cimd { get; set; } = new();
    public DcrOptions Dcr { get; set; } = new();
    public BrokerRateLimits RateLimit { get; set; } = new();
    public int AuditRetentionDays { get; set; } = 180;
}

public sealed class TrustOptions
{
    /// <summary>Hosts permitidos para o client_id (CIMD).</summary>
    public string[] AllowedClientIdHosts { get; set; } = { "claude.ai", "claude.com", "chatgpt.com" };
    /// <summary>Hosts permitidos nos redirect_uris (CIMD e DCR): comparacao exacta, https, sem loopback.</summary>
    public string[] AllowedRedirectHosts { get; set; } = { "claude.ai", "claude.com", "chatgpt.com" };
    /// <summary>Prefixos de caminho permitidos nos redirect_uris (endurecimento contra open redirects noutros caminhos do mesmo host). Vazio = qualquer caminho.</summary>
    public string[] AllowedRedirectPaths { get; set; } = { "/api/mcp/auth_callback", "/connector_platform_oauth_redirect", "/connector/oauth/" };
    /// <summary>false (defeito): clientes fora da allowlist sao recusados (authorize e register).</summary>
    public bool AllowUnknownClients { get; set; }
    /// <summary>Cliente de host da allowlist que declara so private_key_jwt: tratado como publico (PKCE) em vez de recusado.</summary>
    public bool TreatPrivateKeyJwtAsPublic { get; set; } = true;
}

public sealed class CimdOptions
{
    public int MaxBytes { get; set; } = 10_240;
    public int TimeoutSeconds { get; set; } = 3;
    public int MinCacheMinutes { get; set; } = 5;
    public int MaxCacheHours { get; set; } = 24;
    public int MinSecondsBetweenFetches { get; set; } = 30;
    public int MaxConcurrentFetches { get; set; } = 8;
}

public sealed class DcrOptions
{
    public int MaxClients { get; set; } = 500;
    public int MaxPerIpPerHour { get; set; } = 10;
    public int MaxPerDay { get; set; } = 200;
    public int UnusedTtlHours { get; set; } = 24;
}

public sealed class BrokerRateLimits
{
    public int AuthorizePerMinute { get; set; } = 30;
    public int CallbackPerMinute { get; set; } = 30;
    public int TokenPerMinute { get; set; } = 60;
    public int MetadataPerMinute { get; set; } = 120;
}

/// <summary>App registration UNICA do Entra para o login do broker. Env: EntraBroker__TenantId / ClientId / ClientSecret (nunca no repo). O tenant NAO tem valor por defeito: e obrigatorio.</summary>
public sealed class EntraBrokerOptions
{
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    /// <summary>Caminho do UNICO redirect URI registado no Entra: {PublicBaseUrl}{CallbackPath}.</summary>
    public string CallbackPath { get; set; } = "/oauth/callback";
    public string AllowedEmailDomain { get; set; } = "zome.pt";
    public string Issuer => $"https://login.microsoftonline.com/{TenantId}/v2.0";
}

/// <summary>Configuracao resolvida do broker (singleton).</summary>
public sealed record BrokerConfig(BrokerOptions Options, EntraBrokerOptions Entra, string PublicBaseUrl, string McpPath)
{
    public string McpResource => PublicBaseUrl + McpPath;
    public string Issuer => PublicBaseUrl;
    public string CallbackUrl => PublicBaseUrl + Entra.CallbackPath;
    public string PrmUrl => PublicBaseUrl + "/.well-known/oauth-protected-resource" + McpPath;
    public const string ScopeAccess = "mcp.access";
    public const string ScopeOffline = "offline_access";
    public static BrokerConfig From(ZomeOptions x, EntraBrokerOptions e) =>
        new(x.Broker, e, x.Mcp.PublicBaseUrl.Trim().TrimEnd('/'), x.Mcp.NormalizedPath);
}
