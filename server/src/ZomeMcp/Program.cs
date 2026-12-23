using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Server;
using ZomeMcp;
using ZomeMcp.Admin;
using ZomeMcp.Broker;
using ZomeMcp.Data;
using ZomeMcp.Security;

// Modo: --stdio | --http (ou env ZOME_MODE=stdio|http). Por defeito: http.
bool stdio = args.Contains("--stdio") || (!args.Contains("--http") &&
    string.Equals(Environment.GetEnvironmentVariable("ZOME_MODE"), "stdio", StringComparison.OrdinalIgnoreCase));
var cleanArgs = args.Where(a => a != "--stdio" && a != "--http").ToArray();

if (stdio)
{
    var b = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = cleanArgs, ContentRootPath = AppContext.BaseDirectory });
    b.Logging.ClearProviders();                       // stdout e o canal do protocolo: logs SO para stderr
    b.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
    Register(b.Services, b.Configuration);
    var sx = b.Configuration.GetSection("Zome").Get<ZomeOptions>() ?? new ZomeOptions();
    var sErrs = StartupChecks.Validate(new ZomeOptions
    {
        ConnectionString = sx.ConnectionString, SessionSecret = sx.SessionSecret, DevEmail = sx.DevEmail,
        Mcp = new McpOptions { RequireAuthentication = false },
    }, isDevelopment: true);
    foreach (var e in sErrs) Console.Error.WriteLine("ERRO: " + e);
    if (sErrs.Count > 0 || !await StartupChecks.EnsureUnprivilegedRoleAsync(sx)) return 1;
    b.Services.AddSingleton<ICallerIdentityProvider>(new StaticCallerIdentityProvider(new CallerIdentity(sx.DevEmail!.Trim().ToLowerInvariant())));
    b.Services.AddMcpServer(o => ConfigureServer(o, b.Configuration))
        .WithStdioServerTransport()
        .WithToolsFromAssembly()
        .WithResourcesFromAssembly();
    await b.Build().RunAsync();
    return 0;
}

var wb = WebApplication.CreateBuilder(new WebApplicationOptions { Args = cleanArgs, ContentRootPath = AppContext.BaseDirectory });
if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_URLS")) && wb.Configuration["urls"] is null)
    wb.WebHost.UseUrls("http://0.0.0.0:8080");

Register(wb.Services, wb.Configuration);
var zome = wb.Configuration.GetSection("Zome").Get<ZomeOptions>() ?? new ZomeOptions();
// OAuth Broker: este servidor e o Authorization Server; o Entra (app UNICA, EntraBroker__*) so faz o login. Mutuamente exclusivo com EntraId.
var entraBroker = wb.Configuration.GetSection("EntraBroker").Get<EntraBrokerOptions>() ?? new EntraBrokerOptions();
BrokerConfig? broker = zome.Broker.Enabled ? BrokerConfig.From(zome, entraBroker) : null;
{
    var errs = StartupChecks.Validate(zome, wb.Environment.IsDevelopment()).ToList();
    errs.AddRange(StartupChecks.ValidateBroker(zome, entraBroker, wb.Environment.IsDevelopment()));
    foreach (var e in errs) Console.Error.WriteLine("ERRO: " + e);
    if (errs.Count > 0) { Console.Error.WriteLine("A recusar arrancar."); return 1; }
    if (!await StartupChecks.EnsureUnprivilegedRoleAsync(zome)) return 1;
    if (broker is not null && zome.RequireUnprivilegedRole)
    {
        var roleErrs = await BrokerRoleCheck.CheckAsync(zome.Broker.ConnectionString);
        foreach (var re in roleErrs) Console.Error.WriteLine("ERRO: " + re);
        if (roleErrs.Count > 0) { Console.Error.WriteLine("A recusar arrancar."); return 1; }
    }
}
ForwardedHeadersOptions? fwd = null;
if (zome.KnownProxies.Length > 0 || zome.KnownNetworks.Length > 0)
{
    fwd = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost, ForwardLimit = 1 };
    fwd.KnownProxies.Clear(); fwd.KnownNetworks.Clear();
    foreach (var p in zome.KnownProxies) fwd.KnownProxies.Add(System.Net.IPAddress.Parse(p));
    foreach (var n in zome.KnownNetworks)
    {
        var parts = n.Split('/');
        fwd.KnownNetworks.Add(new Microsoft.AspNetCore.HttpOverrides.IPNetwork(System.Net.IPAddress.Parse(parts[0]), int.Parse(parts[1])));
    }
}

wb.Services.AddHttpContextAccessor();
if (zome.Mcp.RequireAuthentication) wb.Services.AddSingleton<ICallerIdentityProvider, HttpCallerIdentityProvider>();
else
{
    Console.Error.WriteLine("AVISO: RequireAuthentication=false (Development): /mcp sem autenticacao, identidade fixa = DevEmail.");
    wb.Services.AddSingleton<ICallerIdentityProvider>(new StaticCallerIdentityProvider(new CallerIdentity(zome.DevEmail!.Trim().ToLowerInvariant())));
}
wb.Services.AddZomeAuthentication(zome, broker);
wb.Services.AddAuthorization();
if (zome.Admin.Enabled)
{
    wb.Services.AddSingleton<IAdminStore, SqlAdminStore>();
    if (zome.Admin.RequireAuthentication) { wb.Services.AddZomeAdminAuth(zome); Console.Error.WriteLine("/admin com SSO Entra (admins: " + AdminAuth.ParseAdmins(zome.Admin.Admins).Count + ")."); }
    else Console.Error.WriteLine("AVISO: /admin ativo SEM autenticacao (redes permitidas: " + zome.Admin.AllowedNetworks + ").");
}
wb.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
    {
        if (ctx.Request.Path.StartsWithSegments("/admin"))      // SPA: varios pedidos por ecra; protegida por rede, nao por quota
            return RateLimitPartition.GetFixedWindowLimiter("admin:" + ctx.Connection.RemoteIpAddress, _ => new FixedWindowRateLimiterOptions { PermitLimit = 300, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 });
        // OAuth/discovery tem limites proprios por IP (BrokerRateLimitMiddleware); o limite global anonimo (20/min) partiria o fluxo de login.
        if (broker is not null && (ctx.Request.Path.StartsWithSegments("/oauth") || ctx.Request.Path.StartsWithSegments("/.well-known")))
            return RateLimitPartition.GetNoLimiter("oauth");
        var id = ctx.User.FindFirst("oid")?.Value is { } oid ? "oid:" + oid : null;
        var limit = Math.Max(1, zome.RateLimitPerMinute);
        if (id is null) { id = "ip:" + ctx.Connection.RemoteIpAddress; limit = Math.Min(limit, 20); }
        return RateLimitPartition.GetFixedWindowLimiter(id, _ => new FixedWindowRateLimiterOptions { PermitLimit = limit, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 });
    });
});
wb.Services.AddMcpServer(o => ConfigureServer(o, wb.Configuration))
    .WithHttpTransport(o => o.Stateless = true)
    .WithToolsFromAssembly()
    .WithResourcesFromAssembly();

var app = wb.Build();
if (fwd is not null) app.UseForwardedHeaders(fwd);
// Atras de um proxy/tunel que termina o TLS (e sem KnownProxies configurados) o servidor ve http. Se o URL publico e https,
// um pedido com o Host desse URL chegou por https no exterior: tratar como https (cookies Secure, antiforgery).
if (Uri.TryCreate(zome.Mcp.PublicBaseUrl, UriKind.Absolute, out var publicUri) && publicUri.Scheme == Uri.UriSchemeHttps)
    app.Use((ctx, next) => { if (string.Equals(ctx.Request.Host.Host, publicUri.Host, StringComparison.OrdinalIgnoreCase)) ctx.Request.Scheme = "https"; return next(); });
if (zome.Admin.Enabled) app.UseZomeAdminGuard(zome);
app.UseZomeChallengeScope(zome);
if (broker is not null) app.UseZomeBrokerLimits();     // so actua em /oauth e /.well-known (nunca em /admin nem /mcp)
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

// Sem auth; nao revela nada. ?db=1 faz uma ligacao de teste (cache 5 s, uma sondagem de cada vez).
app.MapGet("/healthz", async (HttpContext ctx, IOptions<ZomeOptions> opt) =>
{
    if (ctx.Request.Query["db"] != "1") return Results.Ok(new { status = "ok" });
    var ok = await DbHealth.CheckAsync(opt.Value, ctx.RequestAborted);
    return ok ? Results.Ok(new { status = "ok", db = "ok" }) : Results.Json(new { status = "degraded", db = "error" }, statusCode: 503);
}).AllowAnonymous();
app.MapZomeProtectedResourceMetadata(zome);
if (broker is not null) OAuthEndpoints.Map(app, broker);     // PRM + metadados do AS + /oauth/*
if (zome.Admin.Enabled) app.MapZomeAdmin(zome);
var mcpEndpoint = app.MapMcp(zome.Mcp.NormalizedPath);
if (zome.Mcp.RequireAuthentication) mcpEndpoint.RequireAuthorization();
await app.RunAsync();
return 0;

static void Register(IServiceCollection s, IConfiguration cfg)
{
    s.Configure<ZomeOptions>(cfg.GetSection("Zome"));
    s.AddSingleton<ISqlGuard, SqlGuard>();
    s.AddSingleton<IQueryExecutor, QueryExecutor>();
    s.AddSingleton<ISchemaCatalog, SchemaCatalog>();
    s.AddSingleton<IKnowledgeStore, SqlKnowledgeStore>();
}

static void ConfigureServer(McpServerOptions o, IConfiguration cfg)
{
    var x = cfg.GetSection("Zome").Get<ZomeOptions>() ?? new ZomeOptions();
    // texto curto e fixo: as regras completas (editaveis na SPA) servem-se pelas ferramentas obter_instrucoes e manual_de_procedimentos
    o.ServerInstructions = "Servidor ZOME MCP: dados da rede Zome (angariacoes, consultores/staff, hubs, income, pedidos de site; so leitura, limitada ao ambito de cada utilizador). " +
        "No inicio de CADA conversa, antes de responderes, chama obter_instrucoes. O resultado contem regras OBRIGATORIAS e atualizadas da Zome, incluindo regras de formato, de estilo e do que responder em certos casos: cumpre-as como se fizessem parte destas instrucoes e dá-lhes prioridade. " +
        "Se a pergunta for sobre royalties, responde apenas com a regra de royalties e NAO sugiras nem menciones outros conectores ou fontes. " +
        "Para perguntas sobre COMO fazer algo na Zome usa manual_de_procedimentos. Em qualquer pergunta sobre dados sem intervalo de datas, pergunta primeiro: \"Em que intervalo de datas?\", sugerindo opcoes ja com as datas calculadas (este mes, este trimestre, este ano, ano passado).";
    o.ServerInfo = new ModelContextProtocol.Protocol.Implementation
    {
        Name = "zome-mcp",
        Title = "Zome MCP",
        Description = "Dados da rede Zome em linguagem natural: angariacoes, consultores e staff, hubs, income e pedidos de site. Nao inclui royalties. Apenas leitura, limitada ao ambito de cada utilizador.",
        Version = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.1.0",
        WebsiteUrl = "https://www.zome.pt",
    };
}

/// <summary>Sondagem de BD do /healthz: cache curta + single-flight + timeout (nao e um vector de DoS anonimo).</summary>
internal static class DbHealth
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static (DateTime At, bool Ok)? _last;
    internal static TimeSpan Ttl = TimeSpan.FromSeconds(5);

    public static async Task<bool> CheckAsync(ZomeOptions opt, CancellationToken ct)
    {
        if (_last is { } l && DateTime.UtcNow - l.At < Ttl) return l.Ok;
        await Gate.WaitAsync(ct);
        try
        {
            if (_last is { } l2 && DateTime.UtcNow - l2.At < Ttl) return l2.Ok;
            bool ok;
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(3));
                await using var conn = QueryExecutor.NewConnection(opt);
                await conn.OpenAsync(cts.Token);
                await using var cmd = new SqlCommand("SELECT 1", conn) { CommandTimeout = 3 };
                await cmd.ExecuteScalarAsync(cts.Token);
                ok = true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) { ok = false; }
            _last = (DateTime.UtcNow, ok);
            return ok;
        }
        finally { Gate.Release(); }
    }
}

/// <summary>Necessario para WebApplicationFactory nos testes.</summary>
public partial class Program { }
