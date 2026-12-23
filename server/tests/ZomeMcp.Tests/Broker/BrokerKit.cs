using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using ZomeMcp.Admin;
using ZomeMcp.Broker;
using ZomeMcp.Broker.Cimd;

namespace ZomeMcp.Tests.Broker;

/// <summary>Variaveis de ambiente do processo (a config e lida por ZOME__* / EntraBroker__*): repostas ao fim. Os testes que as usam correm numa colecao serial.</summary>
public sealed class EnvScope : IDisposable
{
    private readonly Dictionary<string, string?> _old = new();
    public EnvScope(IDictionary<string, string?> vars)
    {
        foreach (var (k, v) in vars) { _old[k] = Environment.GetEnvironmentVariable(k); Environment.SetEnvironmentVariable(k, v); }
    }
    public void Dispose() { foreach (var (k, v) in _old) Environment.SetEnvironmentVariable(k, v); }
}

/// <summary>Todas as factories de teste mexem em variaveis de ambiente globais: nunca em paralelo entre si (a mesma colecao do /admin).</summary>
public static class Cols { public const string Host = "admin-host"; }

public sealed class LoginSpec
{
    public string? Email = "ana@zome.pt"; public Guid? Oid; public bool OmitOid; public string Tid = BrokerFactory.Tenant;
    public string Audience = BrokerFactory.EntraClientId; public string? Issuer; public string? Ver = "2.0";
    public RSA? SignWith; public string? Alg; public DateTime Expires = DateTime.UtcNow.AddMinutes(30); public DateTime NotBefore = DateTime.UtcNow.AddMinutes(-5);
    public string? NonceOverride; public Dictionary<string, string> Extra = new(); public bool Fail500; public string? Upn;
}

/// <summary>Entra FALSO por HTTP real (Kestrel em 127.0.0.1): descoberta OpenID, JWKS e endpoint de token com chaves RSA de teste. O id_token e fabricado conforme o cenario.</summary>
public sealed class FakeEntra : IAsyncDisposable
{
    public readonly RSA Key = RSA.Create(2048), OtherKey = RSA.Create(2048);
    public string Url { get; }
    public int TokenCalls; public string? LastRedirectUri; public string? LastClientSecret; public bool LastHadVerifier;
    private readonly WebApplication _app;
    private readonly ConcurrentDictionary<string, (string Nonce, LoginSpec Spec)> _codes = new();

    public FakeEntra()
    {
        var b = WebApplication.CreateBuilder(); b.Logging.ClearProviders();
        b.WebHost.UseUrls("http://127.0.0.1:0");
        _app = b.Build();
        _app.MapGet("/tenant/v2.0/.well-known/openid-configuration", (HttpContext c) => Results.Json(new
        {
            issuer = $"https://login.microsoftonline.com/{BrokerFactory.Tenant}/v2.0",
            authorization_endpoint = $"http://{c.Request.Host}/authorize", token_endpoint = $"http://{c.Request.Host}/token", jwks_uri = $"http://{c.Request.Host}/keys",
            response_types_supported = new[] { "code" }, subject_types_supported = new[] { "pairwise" }, id_token_signing_alg_values_supported = new[] { "RS256" },
        }));
        _app.MapGet("/keys", () => Results.Json(new { keys = new[] { Jwk(Key, "k1") } }));
        _app.MapPost("/token", async (HttpContext c) =>
        {
            Interlocked.Increment(ref TokenCalls);
            var f = await c.Request.ReadFormAsync();
            LastRedirectUri = f["redirect_uri"]; LastClientSecret = f["client_secret"]; LastHadVerifier = !string.IsNullOrEmpty(f["code_verifier"]);
            if (!_codes.TryRemove(f["code"].ToString(), out var l)) return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
            if (l.Spec.Fail500) return Results.StatusCode(500);
            return Results.Json(new { token_type = "Bearer", access_token = "MSFT-ACCESS-TOKEN-MUST-NEVER-LEAK", refresh_token = "MSFT-REFRESH-MUST-NEVER-LEAK", expires_in = 3600, id_token = IdToken(l.Nonce, l.Spec) });
        });
        _app.Start();
        Url = _app.Urls.First();
    }

    /// <summary>oid estavel por email.</summary>
    public static Guid OidOf(string? email) => new(SHA256.HashData(Encoding.UTF8.GetBytes("oid|" + email)).AsSpan(0, 16));
    static object Jwk(RSA r, string kid) { var p = r.ExportParameters(false); return new { kty = "RSA", use = "sig", alg = "RS256", kid, n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) }; }

    string IdToken(string nonce, LoginSpec s)
    {
        var claims = new List<Claim> { new("tid", s.Tid), new("nonce", s.NonceOverride ?? nonce), new("sub", Guid.NewGuid().ToString()), new("iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64) };
        if (!s.OmitOid) claims.Add(new Claim("oid", (s.Oid ?? OidOf(s.Email)).ToString()));
        if (s.Ver is not null) claims.Add(new Claim("ver", s.Ver));
        if (s.Email is not null) claims.Add(new Claim("preferred_username", s.Email));
        if (s.Upn is not null) claims.Add(new Claim("upn", s.Upn));
        foreach (var (k, v) in s.Extra) claims.Add(new Claim(k, v));
        SecurityKey key = new RsaSecurityKey(s.SignWith ?? Key) { KeyId = "k1" };
        var jwt = new JwtSecurityToken(s.Issuer ?? $"https://login.microsoftonline.com/{BrokerFactory.Tenant}/v2.0", s.Audience, claims, s.NotBefore, s.Expires,
            new SigningCredentials(key, s.Alg ?? SecurityAlgorithms.RsaSha256));
        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }

    /// <summary>Equivale a o utilizador autenticar-se no Entra: devolve o `code` que o browser levaria ao callback.</summary>
    public string Issue(string nonce, LoginSpec spec) { var c = Guid.NewGuid().ToString("N"); _codes[c] = (nonce, spec); return c; }
    public ValueTask DisposeAsync() { Key.Dispose(); OtherKey.Dispose(); return _app.DisposeAsync(); }
}

public sealed class FakeCimd : ICimdFetcher
{
    public readonly ConcurrentDictionary<string, CimdFetchResult> Docs = new();
    public int Calls;
    public Task<CimdFetchResult> FetchAsync(Uri url, CancellationToken ct)
    {
        Interlocked.Increment(ref Calls);
        return Task.FromResult(Docs.TryGetValue(url.ToString(), out var r) ? r : CimdFetchResult.Fail("404"));
    }
    public static byte[] Fixture(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures", name));
    public void Serve(string url, byte[] body, TimeSpan? maxAge = null) => Docs[url] = new CimdFetchResult(true, body, null, false, maxAge);
}

/// <summary>Executor falso: regista a identidade com que o /mcp chamou a BD (sem BD).</summary>
public sealed class FakeExecutor : IQueryExecutor
{
    public CallerIdentity? Last; public int Calls;
    public Task<QueryResult> ExecuteAsync(string sql, CallerIdentity who, CancellationToken ct)
    {
        Last = who; Interlocked.Increment(ref Calls);
        return Task.FromResult(new QueryResult(new[] { new QueryColumn("x", "int") }, new List<object?[]> { new object?[] { 1 } }, false, 1, 0));
    }
}

/// <summary>Capta logs para verificar que nunca contem tokens, codes, secrets, state nem emails.</summary>
public sealed class CaptureLogger : ILoggerProvider
{
    public readonly ConcurrentQueue<string> Lines = new();
    public ILogger CreateLogger(string c) => new L(this);
    public void Dispose() { }
    sealed class L : ILogger
    {
        readonly CaptureLogger _p; public L(CaptureLogger p) { _p = p; }
        public IDisposable? BeginScope<TState>(TState s) where TState : notnull => null;
        public bool IsEnabled(LogLevel l) => true;
        public void Log<TState>(LogLevel l, EventId e, TState s, Exception? ex, Func<TState, Exception?, string> f) => _p.Lines.Enqueue(f(s, ex) + (ex is null ? "" : " | " + ex));
    }
}

/// <summary>Servidor HTTP em memoria com o broker activo: store em memoria, Entra falso, CIMD falso, acesso falso e executor falso (sem BD).</summary>
public class BrokerFactory : WebApplicationFactory<Program>
{
    public const string Tenant = "5e1f0c2a-7d1b-4c55-9d3a-0f6b2a8c4e10";      // GUID de teste (nao e o de nenhum tenant real)
    public const string EntraClientId = "33333333-3333-3333-3333-333333333333";
    public const string EntraSecret = "secret-de-teste-nunca-real";
    public const string ChatGpt = "https://chatgpt.com/oauth/client.json";
    public const string ChatGptRedirect = "https://chatgpt.com/connector_platform_oauth_redirect";
    public const string ClaudeCimd = "https://claude.ai/oauth/mcp-oauth-client-metadata";
    public const string ClaudeRedirect = "https://claude.ai/api/mcp/auth_callback";

    public readonly string PublicBase;
    public string Resource => PublicBase + "/mcp";
    public readonly FakeEntra Entra = new();
    public readonly FakeCimd Cimd = new();
    public readonly MemoryOAuthStore Store = new();
    public readonly FakeAccess Access = new();
    public readonly FakeExecutor Executor = new();
    public readonly FakeAdminStore AdminStore = new();
    public readonly CaptureLogger Logs = new();
    private readonly string _environment;
    private readonly EnvScope _env;

    public BrokerFactory(Dictionary<string, string?>? extraEnv = null, string domain = "zome.pt", string publicBase = "https://mcp.test", string environment = "Production")
    {
        PublicBase = publicBase; _environment = environment;
        var env = new Dictionary<string, string?>
        {
            ["ZOME__Broker__Enabled"] = "true",
            ["ZOME__Broker__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=oauth;Password=x;Connect Timeout=1",
            ["ZOME__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=ro;Password=x;Connect Timeout=1",
            ["ZOME__SessionSecret"] = new string('s', 40),
            ["ZOME__RequireUnprivilegedRole"] = "false",
            ["ZOME__Mcp__PublicBaseUrl"] = publicBase,
            ["ZOME__Mcp__RequireAuthentication"] = "true",
            ["ZOME__EntraId__Enabled"] = "false",
            ["ZOME__Admin__Enabled"] = "false",
            ["ZOME__Broker__Dcr__MaxPerIpPerHour"] = "100000", ["ZOME__Broker__Dcr__MaxPerDay"] = "100000", ["ZOME__Broker__Dcr__MaxClients"] = "100000",
            ["ZOME__Broker__RateLimit__AuthorizePerMinute"] = "100000", ["ZOME__Broker__RateLimit__TokenPerMinute"] = "100000",
            ["ZOME__Broker__RateLimit__CallbackPerMinute"] = "100000", ["ZOME__Broker__RateLimit__MetadataPerMinute"] = "100000",
            ["EntraBroker__TenantId"] = Tenant, ["EntraBroker__ClientId"] = EntraClientId, ["EntraBroker__ClientSecret"] = EntraSecret, ["EntraBroker__AllowedEmailDomain"] = domain,
        };
        if (extraEnv is not null) foreach (var (k, v) in extraEnv) env[k] = v;
        _env = new EnvScope(env);
    }

    /// <summary>Constroi o host JA, com o ambiente deste factory (o host e lazy: outros factories criados entretanto mexeriam nas variaveis).</summary>
    public void Boot() { _ = Server; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(_environment);
        builder.ConfigureServices(s =>
        {
            s.RemoveAll<ICimdFetcher>(); s.AddSingleton<ICimdFetcher>(Cimd);
            s.RemoveAll<IOAuthStore>(); s.AddSingleton<IOAuthStore>(Store);
            s.RemoveAll<IAccessResolver>(); s.AddSingleton<IAccessResolver>(Access);
            s.RemoveAll<IQueryExecutor>(); s.AddSingleton<IQueryExecutor>(Executor);
            s.RemoveAll<IAdminStore>(); s.AddSingleton<IAdminStore>(AdminStore);
            s.AddSingleton<ILoggerProvider>(Logs);
            s.AddTransient<IStartupFilter>(_ => new IpFilter());
            s.PostConfigure<OpenIdConnectOptions>(BrokerAuth.EntraScheme, o =>
            {
                var md = Entra.Url + "/tenant/v2.0/.well-known/openid-configuration";
                o.MetadataAddress = md; o.RequireHttpsMetadata = false; o.Configuration = null;
                o.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(md, new OpenIdConnectConfigurationRetriever(), new HttpDocumentRetriever { RequireHttps = false });
            });
        });
        builder.ConfigureLogging(l => { l.SetMinimumLevel(LogLevel.Information); });
    }

    /// <summary>O IP do cliente vem do cabecalho X-Test-Ip (por defeito 127.0.0.1): o TestServer nao tem socket.</summary>
    private sealed class IpFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((ctx, n) => { ctx.Connection.RemoteIpAddress = IPAddress.Parse(ctx.Request.Headers["X-Test-Ip"].FirstOrDefault() ?? "127.0.0.1"); return n(); });
            next(app);
        };
    }

    public HttpClient Browser() => CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(PublicBase), AllowAutoRedirect = false, HandleCookies = true });
    public HttpClient Plain() => CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(PublicBase), AllowAutoRedirect = false, HandleCookies = false });

    protected override void Dispose(bool disposing)
    {
        if (disposing) { Entra.DisposeAsync().AsTask().GetAwaiter().GetResult(); _env.Dispose(); }
        base.Dispose(disposing);
    }
}

public sealed record Tok(string Access, string Refresh, int ExpiresIn, string Scope, string Raw);

/// <summary>Simula um cliente MCP (ChatGPT/Claude): PKCE S256, /oauth/authorize, login Entra falso, consentimento, /oauth/token. Um browser = um cookie jar.</summary>
public sealed class OAuthSim
{
    public readonly BrokerFactory F;
    public readonly HttpClient Browser;
    public string ClientId = BrokerFactory.ChatGpt, Redirect = BrokerFactory.ChatGptRedirect, Scope = "mcp.access offline_access", State = "st" + Guid.NewGuid().ToString("N");
    public string? Resource;
    public string Verifier = Tokens.B64Url(RandomNumberGenerator.GetBytes(48));
    public string Challenge => Tokens.B64Url(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)));
    public string Method = "S256";

    public OAuthSim(BrokerFactory f, HttpClient? browser = null) { F = f; Browser = browser ?? f.Browser(); Resource = f.Resource; }

    public string AuthorizeUrl(Action<List<KeyValuePair<string, string>>>? tweak = null)
    {
        var q = new List<KeyValuePair<string, string>>
        {
            new("response_type", "code"), new("client_id", ClientId), new("redirect_uri", Redirect), new("scope", Scope), new("state", State),
            new("code_challenge", Challenge), new("code_challenge_method", Method),
        };
        if (Resource is not null) q.Add(new("resource", Resource));
        tweak?.Invoke(q);
        return "/oauth/authorize?" + string.Join("&", q.Select(kv => Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value)));
    }

    public Task<HttpResponseMessage> Authorize(Action<List<KeyValuePair<string, string>>>? tweak = null) => Browser.GetAsync(AuthorizeUrl(tweak));

    /// <summary>1. /authorize -> 302 para o Entra falso; 2. o utilizador "autentica-se"; 3. callback do broker. Devolve a resposta do callback.</summary>
    public async Task<HttpResponseMessage> LoginAsync(Action<LoginSpec>? tweak = null, string? authorizeUrl = null)
    {
        var r = await Browser.GetAsync(authorizeUrl ?? AuthorizeUrl());
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var loc = r.Headers.Location!;
        Assert.StartsWith(F.Entra.Url + "/authorize", loc.ToString());
        var q = System.Web.HttpUtility.ParseQueryString(loc.Query);
        Assert.Equal(BrokerFactory.EntraClientId, q["client_id"]);
        Assert.Equal(F.PublicBase + "/oauth/callback", q["redirect_uri"]);   // UNICO redirect do Entra, fixo
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.Equal("code", q["response_type"]);
        Assert.True(q["response_mode"] is null or "query");
        Assert.Contains("openid", q["scope"]!);
        var spec = new LoginSpec(); tweak?.Invoke(spec);
        var code = F.Entra.Issue(q["nonce"]!, spec);
        return await Browser.GetAsync($"/oauth/callback?code={code}&state={Uri.EscapeDataString(q["state"]!)}");
    }

    static readonly Regex Hidden = new("<input type=\"hidden\" name=\"([^\"]*)\" value=\"([^\"]*)\">", RegexOptions.Compiled);

    /// <summary>Segue o 302 do callback ate ao consentimento ou ao code. Devolve (pagina de consentimento | null, URL final com code | null).</summary>
    public async Task<(string? ConsentHtml, Uri? Final, HttpResponseMessage Last)> AfterLogin(HttpResponseMessage callback)
    {
        Assert.True(callback.StatusCode == HttpStatusCode.Redirect, $"callback {(int)callback.StatusCode}: " + await callback.Content.ReadAsStringAsync() + " LOGS: " + string.Join(" | ", F.Logs.Lines.TakeLast(15)));
        var r = await Browser.GetAsync(callback.Headers.Location!.ToString());
        if (r.StatusCode == HttpStatusCode.OK) return (await r.Content.ReadAsStringAsync(), null, r);
        return (null, r.Headers.Location, r);
    }

    public async Task<HttpResponseMessage> PostConsent(string html, string decision = "allow", bool dropToken = false, Action<List<KeyValuePair<string, string>>>? tweak = null)
    {
        var fields = Hidden.Matches(html).Select(m => new KeyValuePair<string, string>(WebUtility.HtmlDecode(m.Groups[1].Value), WebUtility.HtmlDecode(m.Groups[2].Value))).ToList();
        if (dropToken) fields.RemoveAll(kv => kv.Key == "__rv");
        fields.Add(new("decision", decision));
        tweak?.Invoke(fields);
        return await Browser.PostAsync("/oauth/authorize", new FormUrlEncodedContent(fields));
    }

    /// <summary>Fluxo completo ate ao authorization code (consentimento incluido). Devolve o code.</summary>
    public async Task<string> GetCodeAsync(Action<LoginSpec>? tweak = null)
    {
        var cb = await LoginAsync(tweak);
        var (consent, final, _) = await AfterLogin(cb);
        if (consent is not null)
        {
            var post = await PostConsent(consent);
            Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
            final = post.Headers.Location;
        }
        return CodeFrom(final!);
    }

    public string CodeFrom(Uri final)
    {
        var q = System.Web.HttpUtility.ParseQueryString(final.Query);
        Assert.StartsWith(Redirect, final.GetLeftPart(UriPartial.Path));
        Assert.Equal(State, q["state"]);
        Assert.Equal(F.PublicBase, q["iss"]);
        Assert.NotNull(q["code"]);
        return q["code"]!;
    }

    public async Task<HttpResponseMessage> TokenRaw(Dictionary<string, string> form) => await F.Plain().PostAsync("/oauth/token", new FormUrlEncodedContent(form));

    public Task<HttpResponseMessage> ExchangeRaw(string code, Action<Dictionary<string, string>>? tweak = null)
    {
        var f = new Dictionary<string, string> { ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Redirect, ["client_id"] = ClientId, ["code_verifier"] = Verifier };
        if (Resource is not null) f["resource"] = Resource;
        tweak?.Invoke(f);
        return TokenRaw(f);
    }

    public Task<HttpResponseMessage> RefreshRaw(string refresh, Action<Dictionary<string, string>>? tweak = null)
    {
        var f = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = refresh, ["client_id"] = ClientId };
        tweak?.Invoke(f);
        return TokenRaw(f);
    }

    public static async Task<Tok> ParseTok(HttpResponseMessage r)
    {
        var raw = await r.Content.ReadAsStringAsync();
        Assert.True(r.IsSuccessStatusCode, raw);
        var j = JsonDocument.Parse(raw).RootElement;
        return new Tok(j.GetProperty("access_token").GetString()!, j.GetProperty("refresh_token").GetString()!, j.GetProperty("expires_in").GetInt32(), j.GetProperty("scope").GetString()!, raw);
    }

    public async Task<Tok> FullAsync(Action<LoginSpec>? tweak = null)
    {
        var code = await GetCodeAsync(tweak);
        return await ParseTok(await ExchangeRaw(code));
    }

    public static async Task<string> ErrorOf(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement.GetProperty("error").GetString()!;

    // ---- MCP ----
    public const string ToolsCall = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"executar_consulta","arguments":{"sql":"SELECT TOP (1) * FROM sem.angariacao"}}}""";
    public static async Task<HttpResponseMessage> Mcp(BrokerFactory f, string? bearer, string body = ToolsCall)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json")); req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        if (bearer is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return await f.Plain().SendAsync(req);
    }
}
