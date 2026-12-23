namespace ZomeMcp;

/// <summary>Configuracao (seccao "Zome" do appsettings / env ZOME__*). Nunca com segredos no codigo.</summary>
public sealed class ZomeOptions
{
    /// <summary>Connection string do login de LEITURA do MCP (role mcp_runtime: SELECT em sem.* + EXEC acl.sp_open_session / audit.*). ZOME__ConnectionString.</summary>
    public string ConnectionString { get; set; } = "";
    /// <summary>Segredo partilhado com a BD (acl.sp_set_secret). &gt;= 32 caracteres aleatorios. ZOME__SessionSecret.</summary>
    public string SessionSecret { get; set; } = "";
    /// <summary>Unico schema consultavel.</summary>
    public string AllowedSchema { get; set; } = "sem";
    public int MaxRows { get; set; } = 500;
    public int StatementTimeoutSeconds { get; set; } = 30;
    public string InstructionsPath { get; set; } = "instructions.md";
    public EntraOptions EntraId { get; set; } = new();
    public McpOptions Mcp { get; set; } = new();
    /// <summary>Email fixo para o modo stdio / Development sem autenticacao. NUNCA em producao.</summary>
    public string? DevEmail { get; set; }
    /// <summary>Se true (defeito) o arranque recusa ligar com um login sysadmin/db_owner ou com acesso a raw/acl.</summary>
    public bool RequireUnprivilegedRole { get; set; } = true;
    public string[] KnownProxies { get; set; } = Array.Empty<string>();
    public string[] KnownNetworks { get; set; } = Array.Empty<string>();
    public int RateLimitPerMinute { get; set; } = 60;
    public AdminOptions Admin { get; set; } = new();
    /// <summary>OAuth Broker (este servidor e o Authorization Server dos clientes MCP; o Entra e so o IdP do login). Mutuamente exclusivo com EntraId.Enabled.</summary>
    public Broker.BrokerOptions Broker { get; set; } = new();
}

/// <summary>SPA de administracao de acessos (/admin). Usa um login PROPRIO (role mcp_admin), nunca o de leitura do MCP.</summary>
public sealed class AdminOptions
{
    public bool Enabled { get; set; }
    /// <summary>Login com o role mcp_admin (EXEC das procedures de acesso + SELECT nas views acl.v_*). ZOME__Admin__ConnectionString.</summary>
    public string ConnectionString { get; set; } = "";
    /// <summary>true = login SSO (Entra, app propria "Zome MCP Admin") e so entram os emails em Admins; a restricao de rede deixa de se aplicar.
    /// false = sem login, so redes em AllowedNetworks (apenas testes/local).</summary>
    public bool RequireAuthentication { get; set; }
    /// <summary>URL publico do /admin (origem, sem barra). Vazio = usa Mcp.PublicBaseUrl. Util em testes: /admin em localhost e o MCP pelo tunel.</summary>
    public string PublicBaseUrl { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    /// <summary>Secret da app Admin. So por variavel de ambiente (ZOME__Admin__ClientSecret).</summary>
    public string ClientSecret { get; set; } = "";
    /// <summary>Emails (separados por virgula) com acesso ao /admin, alem da atribuicao no Entra.</summary>
    public string Admins { get; set; } = "";
    /// <summary>CIDRs (separados por virgula) que podem aceder ao /admin enquanto nao ha autenticacao. "0.0.0.0/0,::/0" = aberto a todos.</summary>
    public string AllowedNetworks { get; set; } = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
}

public sealed class McpOptions
{
    /// <summary>URL publico sem barra final (https; http so para localhost em Development).</summary>
    public string PublicBaseUrl { get; set; } = "";
    public string EndpointPath { get; set; } = "/mcp";
    /// <summary>false SO e aceite em Development (identidade fixa = DevEmail).</summary>
    public bool RequireAuthentication { get; set; } = true;
    public string NormalizedPath => "/" + EndpointPath.Trim().Trim('/');
}

public sealed class EntraOptions
{
    public bool Enabled { get; set; }
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string? Audience { get; set; }
    public string RequiredScope { get; set; } = "access_as_user";
    public string? Authority { get; set; }
    /// <summary>Dominio de email obrigatorio (comparacao exacta). SSO com o email Zome.</summary>
    public string AllowedEmailDomain { get; set; } = "zome.pt";
    public string[] AllowedClientIds { get; set; } = Array.Empty<string>();
    public string Issuer => $"https://login.microsoftonline.com/{TenantId}/v2.0";
    public string EffectiveAuthority => string.IsNullOrWhiteSpace(Authority) ? Issuer : Authority!.Trim().TrimEnd('/');
    public string FullScope => $"api://{ClientId}/{RequiredScope}";
}

/// <summary>Quem esta a chamar. O ambito (o que pode ver) e decidido DENTRO da BD (acl.sp_open_session + acl.fn_scope_*), nunca aqui.</summary>
public sealed record CallerIdentity(string Email);

/// <summary>Sem acesso (email desconhecido, inativo ou revogado). Mensagem generica: nao enumera utilizadores.</summary>
public sealed class AccessDeniedException : Exception
{
    public AccessDeniedException() : base("Sem acesso a esta base de dados. Se achas que devias ter, pede ao administrador para te atribuir um ambito.") { }
}

public sealed record GuardResult(bool Ok, string? Reason, string? NormalizedSql);

/// <summary>Valida SQL vindo do LLM: 1 unico SELECT, so schema permitido, funcoes em allowlist. Devolve o SQL regenerado a partir da AST.</summary>
public interface ISqlGuard
{
    GuardResult Validate(string sql);
}

public sealed record QueryColumn(string Name, string Type);
public sealed record QueryResult(IReadOnlyList<QueryColumn> Columns, IReadOnlyList<object?[]> Rows, bool Truncated, int RowCount, long ElapsedMs);

public interface IQueryExecutor
{
    /// <exception cref="AccessDeniedException">principal inexistente/inativo/revogado.</exception>
    Task<QueryResult> ExecuteAsync(string sql, CallerIdentity who, CancellationToken ct);
}

public sealed record ViewInfo(string Name, string Kind, string? Comment);
public sealed record ColumnInfo(string Name, string Type, string? Comment);
public sealed record ViewDescription(string Name, string? Comment, IReadOnlyList<ColumnInfo> Columns);

public interface ISchemaCatalog
{
    Task<IReadOnlyList<ViewInfo>> ListViewsAsync(CancellationToken ct);
    Task<ViewDescription?> DescribeAsync(string viewName, CancellationToken ct);
}

// ---- administracao de acessos ----
public sealed record AdminPage(int Total, IReadOnlyList<Dictionary<string, object?>> Items);
public sealed record GrantRequest(int PrincipalId, string Nivel, int? Valor, DateTime? ValidTo, string? Motivo);

/// <summary>Erro de validacao de negocio (mensagem segura para mostrar na SPA).</summary>
public sealed class AdminValidationException : Exception { public AdminValidationException(string m) : base(m) { } }

public interface IAdminStore
{
    /// <param name="filtro">ativos | todos | grants | master | bloqueados</param>
    Task<AdminPage> ListAccessAsync(string? q, string filtro, int? hub, int skip, int take, CancellationToken ct);
    Task<Dictionary<string, object?>> SummaryAsync(CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> ListGrantsAsync(int principalId, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> OptionsAsync(CancellationToken ct);
    Task<int> AddGrantAsync(GrantRequest r, string by, CancellationToken ct);
    Task RevokeGrantAsync(int grantId, string by, CancellationToken ct);
    Task SetPrincipalRevokedAsync(int principalId, bool revoked, string? note, string by, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> ChangesAsync(int top, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> EtlLogAsync(int top, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> QueryLogAsync(int top, CancellationToken ct);
    // base de conhecimento (business rules + manual de procedimentos)
    Task<IReadOnlyList<Dictionary<string, object?>>> DocsAsync(CancellationToken ct);
    Task<Dictionary<string, object?>?> DocAsync(string slug, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, object?>>> DocHistoryAsync(string slug, int top, CancellationToken ct);
    Task<Dictionary<string, object?>?> DocVersionAsync(string slug, int versao, CancellationToken ct);
    Task<int> SaveDocAsync(string slug, string conteudo, int versaoEsperada, string? nota, string by, CancellationToken ct);
}

/// <summary>Documento editavel servido aos LLMs (so leitura, login de runtime).</summary>
public sealed record KnowledgeDoc(string Slug, string Titulo, string Conteudo, int Versao);
public interface IKnowledgeStore { Task<KnowledgeDoc?> GetAsync(string slug, CancellationToken ct); }
public static class KnowledgeSlugs
{
    public const string BusinessRules = "business_rules";
    public const string Manual = "manual_procedimentos";
    public const string Regras = "regras_adicionais";
    public static bool IsValid(string? s) => s is BusinessRules or Manual or Regras;
}
