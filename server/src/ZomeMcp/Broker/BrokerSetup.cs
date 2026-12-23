using System.Xml.Linq;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using ZomeMcp.Broker.Cimd;

namespace ZomeMcp.Broker;

public static class BrokerSetup
{
    /// <summary>Servicos do broker: store (schema oauth), DataProtection na BD (multi-instancia), CIMD/DCR, esquemas de autenticacao (Bearer do broker, cookie de sessao, OIDC do Entra).</summary>
    public static IServiceCollection AddZomeBroker(this IServiceCollection services, AuthenticationBuilder ab, BrokerConfig cfg)
    {
        services.AddSingleton(cfg);
        services.AddSingleton<SqlOAuthStore>();
        services.AddSingleton<IOAuthStore>(sp => sp.GetRequiredService<SqlOAuthStore>());
        services.AddSingleton<IAccessResolver>(sp => sp.GetRequiredService<SqlOAuthStore>());
        services.AddSingleton<ClientTrust>();
        services.AddSingleton<ClientRegistry>();
        services.TryAddSingletonIfMissing<IHostResolver, SystemHostResolver>();
        services.TryAddSingletonIfMissing<ICimdFetcher>(sp => new CimdFetcher(sp.GetRequiredService<BrokerConfig>(), sp.GetRequiredService<IHostResolver>()));
        services.AddHostedService<PruneService>();

        // DataProtection (cookies, state do OIDC, antiforgery): chaves em oauth.dp_keys, partilhadas entre instancias; nunca em disco (o container e read_only).
        services.AddDataProtection().SetApplicationName("zome-mcp");
        services.AddSingleton<IConfigureOptions<KeyManagementOptions>>(sp => new ConfigureOptions<KeyManagementOptions>(o => o.XmlRepository = new StoreXmlRepository(sp.GetRequiredService<IOAuthStore>())));
        var secure = cfg.PublicBaseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        services.AddAntiforgery(o =>
        {
            o.Cookie.Name = "zome.csrf"; o.Cookie.Path = "/oauth"; o.Cookie.HttpOnly = true; o.Cookie.SameSite = SameSiteMode.Strict; o.Cookie.SecurePolicy = secure;
            o.FormFieldName = "__rv";
        });

        ab.AddScheme<AuthenticationSchemeOptions, BrokerBearerHandler>(BrokerAuth.BearerScheme, _ => { });
        ab.AddCookie(BrokerAuth.SsoScheme, o => EntraLogin.ConfigureSsoCookie(o, cfg));
        ab.AddOpenIdConnect(BrokerAuth.EntraScheme, o => EntraLogin.ConfigureOidc(o, cfg));
        return services;
    }

    private static void TryAddSingletonIfMissing<TSvc, TImpl>(this IServiceCollection s) where TSvc : class where TImpl : class, TSvc
    {
        if (!s.Any(d => d.ServiceType == typeof(TSvc))) s.AddSingleton<TSvc, TImpl>();
    }
    private static void TryAddSingletonIfMissing<TSvc>(this IServiceCollection s, Func<IServiceProvider, TSvc> f) where TSvc : class
    {
        if (!s.Any(d => d.ServiceType == typeof(TSvc))) s.AddSingleton(f);
    }

    /// <summary>Pipeline: limites por IP e tecto de corpo ANTES da autenticacao (o callback do Entra e tratado dentro de UseAuthentication). So actua em /oauth e /.well-known: nunca em /admin nem /mcp.</summary>
    public static IApplicationBuilder UseZomeBrokerLimits(this IApplicationBuilder app) => app.UseMiddleware<BrokerRateLimitMiddleware>();

    /// <summary>Validacao da configuracao do broker no arranque (sem rede). Vazia = ok.</summary>
    public static IReadOnlyList<string> Validate(ZomeOptions x, EntraBrokerOptions e, bool development)
    {
        var err = new List<string>();
        var b = x.Broker;
        if (!b.Enabled) return err;
        if (x.EntraId.Enabled) err.Add("Broker e EntraId (Entra directo) sao mutuamente exclusivos: desligue ZOME__EntraId__Enabled.");
        if (!Guid.TryParse(e.TenantId, out _)) err.Add("EntraBroker__TenantId em falta ou invalido (GUID do tenant Entra da Zome; obrigatorio).");
        if (!Guid.TryParse(e.ClientId, out _)) err.Add("EntraBroker__ClientId em falta ou invalido (GUID da app registration do broker).");
        if (string.IsNullOrWhiteSpace(e.ClientSecret)) err.Add("EntraBroker__ClientSecret em falta (client secret da app registration; so por ambiente).");
        if (!e.CallbackPath.StartsWith('/') || e.CallbackPath.Contains("..") || e.CallbackPath.Contains('?') || e.CallbackPath.Any(char.IsWhiteSpace)) err.Add("EntraBroker__CallbackPath invalido (comeca por '/').");
        if (string.IsNullOrWhiteSpace(e.AllowedEmailDomain) || e.AllowedEmailDomain.Contains('@')) err.Add("EntraBroker__AllowedEmailDomain deve ser so o dominio (ex.: zome.pt).");
        var bc = b.ConnectionString?.Trim() ?? "";
        if (bc.Length == 0) err.Add("ZOME__Broker__ConnectionString (login do role mcp_oauth) em falta.");
        else if (bc == x.ConnectionString?.Trim() || (!string.IsNullOrWhiteSpace(x.Admin.ConnectionString) && bc == x.Admin.ConnectionString.Trim()))
            err.Add("ZOME__Broker__ConnectionString tem de ser distinta das de leitura (mcp_runtime) e de admin (mcp_admin).");
        if (!x.Mcp.RequireAuthentication) err.Add("com o Broker, ZOME__Mcp__RequireAuthentication tem de ser true.");
        if (!Uri.TryCreate(x.Mcp.PublicBaseUrl, UriKind.Absolute, out var pub) || !string.IsNullOrEmpty(pub.Query) || !string.IsNullOrEmpty(pub.Fragment) || pub.AbsolutePath.TrimEnd('/').Length > 0)
            err.Add("ZOME__Mcp__PublicBaseUrl tem de ser um URL absoluto so de origem (ex.: https://mcp.exemplo.pt), sem caminho/query.");
        else if (pub.Scheme != Uri.UriSchemeHttps && !(development && pub.Scheme == Uri.UriSchemeHttp && pub.IsLoopback))
            err.Add("ZOME__Mcp__PublicBaseUrl tem de ser https (http so para localhost em Development).");
        if (b.AccessTokenHours < 1 || b.RefreshTokenDays < 1) err.Add("duracoes de tokens invalidas.");
        if (b.AccessTokenHours > 24 * 7 || b.RefreshTokenDays > 365 || b.SessionMaxDays > 730) err.Add("duracoes de tokens fora dos limites (access <= 168 h, refresh <= 365 d, sessao <= 730 d).");
        if (b.Trust.AllowedClientIdHosts.Concat(b.Trust.AllowedRedirectHosts).Any(h => string.IsNullOrWhiteSpace(h) || h.Contains('/') || h.Contains(':') || h.Contains('*')))
            err.Add("Trust: hosts devem ser nomes simples (sem esquema, porta nem wildcard).");
        return err;
    }
}

/// <summary>Chaves do DataProtection guardadas via IOAuthStore (oauth.dp_keys no SQL Server). Em repouso estao em claro na BD: a protecao e a do role/schema (documentado).</summary>
public sealed class StoreXmlRepository : IXmlRepository
{
    private readonly IOAuthStore _store;
    public StoreXmlRepository(IOAuthStore store) { _store = store; }
    public IReadOnlyCollection<XElement> GetAllElements() => _store.GetDataProtectionKeys();
    public void StoreElement(XElement element, string friendlyName) => _store.StoreDataProtectionKey(friendlyName, element);
}

/// <summary>Limpeza periodica (tokens/sessoes expirados, DCR nao usados, auditoria antiga). Uma instancia de cada vez (sp_getapplock na BD, dentro de oauth.sp_prune).</summary>
public sealed class PruneService : BackgroundService
{
    private readonly IOAuthStore _store;
    private readonly BrokerConfig _cfg;
    private readonly ILogger<PruneService> _log;
    public PruneService(IOAuthStore store, BrokerConfig cfg, ILogger<PruneService> log) { _store = store; _cfg = cfg; _log = log; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(30), ct); } catch (OperationCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            try { var n = await _store.PruneAsync(_cfg.Options, ct); if (n > 0) _log.LogInformation("Limpeza do broker: {N} linhas removidas", n); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { _log.LogWarning("Limpeza do broker falhou ({Type})", ex.GetType().Name); }
            try { await Task.Delay(TimeSpan.FromMinutes(10), ct); } catch (OperationCanceledException) { return; }
        }
    }
}

/// <summary>Arranque: o login do broker nao pode ser privilegiado nem ler nada fora de oauth; o schema oauth tem de existir (sql/18_mcp_oauth.sql).</summary>
public static class BrokerRoleCheck
{
    public static async Task<IReadOnlyList<string>> CheckAsync(string connectionString, CancellationToken ct = default)
    {
        var errs = new List<string>();
        try
        {
            await using var conn = new SqlConnection(connectionString);
            await conn.OpenAsync(ct);
            await using var cmd = new SqlCommand("""
                SELECT ISNULL(IS_SRVROLEMEMBER(N'sysadmin'), 0),
                       ISNULL(IS_MEMBER(N'db_owner'), 0),
                       CASE WHEN ISNULL(IS_MEMBER(N'db_datareader'), 0) = 1 OR ISNULL(IS_MEMBER(N'db_datawriter'), 0) = 1 OR ISNULL(IS_MEMBER(N'db_ddladmin'), 0) = 1 THEN 1 ELSE 0 END,
                       CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'raw', N'SCHEMA', N'SELECT'), 0) = 1 OR ISNULL(HAS_PERMS_BY_NAME(N'sem', N'SCHEMA', N'SELECT'), 0) = 1
                              OR ISNULL(HAS_PERMS_BY_NAME(N'acl', N'SCHEMA', N'SELECT'), 0) = 1 OR ISNULL(HAS_PERMS_BY_NAME(N'etl', N'SCHEMA', N'SELECT'), 0) = 1
                              OR ISNULL(HAS_PERMS_BY_NAME(N'audit', N'SCHEMA', N'SELECT'), 0) = 1 THEN 1 ELSE 0 END,
                       CASE WHEN OBJECT_ID(N'oauth.token', N'U') IS NOT NULL AND OBJECT_ID(N'oauth.sessao', N'U') IS NOT NULL AND OBJECT_ID(N'oauth.cliente', N'U') IS NOT NULL
                              AND OBJECT_ID(N'oauth.dp_keys', N'U') IS NOT NULL AND OBJECT_ID(N'oauth.sp_check_access', N'P') IS NOT NULL AND OBJECT_ID(N'oauth.sp_prune', N'P') IS NOT NULL THEN 1 ELSE 0 END,
                       CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'oauth.token', N'OBJECT', N'SELECT'), 0) = 1 AND ISNULL(HAS_PERMS_BY_NAME(N'oauth.token', N'OBJECT', N'UPDATE'), 0) = 1
                              AND ISNULL(HAS_PERMS_BY_NAME(N'oauth.sp_check_access', N'OBJECT', N'EXECUTE'), 0) = 1 THEN 1 ELSE 0 END
                """, conn) { CommandTimeout = 10 };
            await using var r = await cmd.ExecuteReaderAsync(ct);
            await r.ReadAsync(ct);
            if (r.GetInt32(0) == 1) errs.Add("o login do broker e sysadmin.");
            if (r.GetInt32(1) == 1) errs.Add("o utilizador do broker e db_owner.");
            if (r.GetInt32(2) == 1) errs.Add("o utilizador do broker pertence a db_datareader/db_datawriter/db_ddladmin: deve ter acesso so ao schema oauth (role mcp_oauth).");
            if (r.GetInt32(3) == 1) errs.Add("o login do broker consegue ler raw/sem/acl/etl/audit: deve ter acesso so ao schema oauth.");
            if (r.GetInt32(4) != 1) errs.Add("schema oauth em falta (tabelas/procedures): aplicar sql/18_mcp_oauth.sql.");
            if (r.GetInt32(5) != 1) errs.Add("o login do broker nao tem as permissoes esperadas no schema oauth (DML + EXEC de oauth.sp_check_access): role mcp_oauth em falta?");
        }
        catch (Exception ex) { errs.Add("nao foi possivel verificar o role do broker (" + ex.GetType().Name + "): " + ex.Message); }
        return errs;
    }
}
