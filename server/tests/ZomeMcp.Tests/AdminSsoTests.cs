using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using ZomeMcp.Admin;

namespace ZomeMcp.Tests;

/// <summary>Host de teste com o SSO do /admin ligado (OIDC sem rede: metadados fixos).</summary>
public sealed class AdminSsoFactory : WebApplicationFactory<Program>
{
    public const string Tenant = "11111111-1111-1111-1111-111111111111";
    public FakeAdminStore Store { get; } = new();
    private readonly Dictionary<string, string?> _saved = new();
    public AdminSsoFactory()
    {
        var env = new Dictionary<string, string>
        {
            ["ZOME__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=x;Password=x;Connect Timeout=1",
            ["ZOME__SessionSecret"] = new string('s', 40),
            ["ZOME__RequireUnprivilegedRole"] = "false",
            ["ZOME__Mcp__RequireAuthentication"] = "false",
            ["ZOME__Mcp__PublicBaseUrl"] = "https://mcp.teste.pt",
            ["ZOME__DevEmail"] = "teste@zome.pt",
            ["ZOME__Admin__Enabled"] = "true",
            ["ZOME__Admin__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=adm;Password=x;Connect Timeout=1",
            ["ZOME__Admin__RequireAuthentication"] = "true",
            ["ZOME__Admin__TenantId"] = Tenant,
            ["ZOME__Admin__ClientId"] = "22222222-2222-2222-2222-222222222222",
            ["ZOME__Admin__ClientSecret"] = "segredo-de-teste",
            ["ZOME__Admin__Admins"] = "boss@zome.pt, outro@zome.pt",
        };
        foreach (var (k, v) in env) { _saved[k] = Environment.GetEnvironmentVariable(k); Environment.SetEnvironmentVariable(k, v); }
    }
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureServices(s =>
        {
            s.RemoveAll<IAdminStore>(); s.AddSingleton<IAdminStore>(Store);
            s.PostConfigure<OpenIdConnectOptions>(AdminAuth.Oidc, o => o.ConfigurationManager = new Microsoft.IdentityModel.Protocols.StaticConfigurationManager<OpenIdConnectConfiguration>(new OpenIdConnectConfiguration
            {
                Issuer = $"https://login.microsoftonline.com/{Tenant}/v2.0",
                AuthorizationEndpoint = $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/authorize",
                TokenEndpoint = $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token",
            }));
        });
    }
    /// <summary>Cookie de sessao valido para o email dado (protegido com a mesma chave da app).</summary>
    public string SessionCookie(string email)
    {
        var opt = Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(AdminAuth.Cookie);
        var t = new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("preferred_username", email) }, "teste")),
            new AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) }, AdminAuth.Cookie);
        return "zome.admin=" + opt.TicketDataFormat.Protect(t);
    }
    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        foreach (var (k, v) in _saved) Environment.SetEnvironmentVariable(k, v);
    }
}

[Collection("admin-host")]
public class AdminSsoTests : IClassFixture<AdminSsoFactory>
{
    private readonly AdminSsoFactory _f;
    public AdminSsoTests(AdminSsoFactory f) { _f = f; _f.Store.Calls.Clear(); }
    private HttpClient Client(string? cookie = null, bool csrf = false)
    {
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        if (cookie != null) c.DefaultRequestHeaders.Add("Cookie", cookie);
        if (csrf) c.DefaultRequestHeaders.Add("X-Requested-With", "zome-admin");
        return c;
    }

    [Fact]
    public async Task Pagina_sem_sessao_vai_para_o_login_da_microsoft_com_redirect_fixo_e_pkce()
    {
        var r = await Client().GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var loc = r.Headers.Location!.ToString();
        Assert.StartsWith($"https://login.microsoftonline.com/{AdminSsoFactory.Tenant}/oauth2/v2.0/authorize", loc);
        Assert.Contains("redirect_uri=" + Uri.EscapeDataString("https://mcp.teste.pt/admin/signin-oidc"), loc);
        Assert.Contains("code_challenge=", loc);
        Assert.Contains("response_type=code", loc);
        Assert.DoesNotContain("form_post", loc);   // query (por defeito): o callback e GET
    }

    [Theory] [InlineData("/admin/api/access")] [InlineData("/admin/api/whoami")] [InlineData("/admin/app.js")]
    public async Task Api_sem_sessao_401_e_estaticos_nao_vazam(string path)
    {
        var r = await Client().GetAsync(path);
        Assert.True(r.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Redirect, r.StatusCode.ToString());
        if (path.StartsWith("/admin/api")) Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }

    [Fact] public async Task Post_sem_sessao_401() =>
        Assert.Equal(HttpStatusCode.Unauthorized, (await Client(csrf: true).PostAsync("/admin/api/grants/1/revoke", null)).StatusCode);

    [Fact]
    public async Task Admin_listado_entra_e_fica_registado_com_o_seu_email()
    {
        var c = Client(_f.SessionCookie("Boss@Zome.pt"), csrf: true);
        var w = await c.GetAsync("/admin/api/whoami");
        Assert.Equal(HttpStatusCode.OK, w.StatusCode);
        var body = await w.Content.ReadAsStringAsync();
        Assert.Contains("boss@zome.pt", body); Assert.Contains("\"modo\":\"sso\"", body);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsync("/admin/api/grants/3/revoke", null)).StatusCode);
        Assert.Contains("revoke:3:by=boss@zome.pt", _f.Store.Calls);
    }

    [Fact] public async Task Utilizador_autenticado_mas_fora_da_lista_e_recusado() =>
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(_f.SessionCookie("intruso@zome.pt")).GetAsync("/admin/api/access")).StatusCode);

    [Fact] public async Task Cookie_forjado_nao_vale() =>
        Assert.Equal(HttpStatusCode.Unauthorized, (await Client("zome.admin=lixo").GetAsync("/admin/api/access")).StatusCode);

    [Fact] public async Task Com_sessao_post_sem_cabecalho_csrf_e_recusado() =>
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(_f.SessionCookie("boss@zome.pt")).PostAsync("/admin/api/grants/3/revoke", null)).StatusCode);

    [Fact] public async Task Rede_externa_ja_nao_e_barrada_mas_exige_login() =>
        Assert.Equal(HttpStatusCode.Redirect, (await Client().GetAsync("/admin")).StatusCode);

    [Fact] public async Task Mcp_continua_sem_ser_afetado_pelo_login_do_admin() =>
        Assert.NotEqual(HttpStatusCode.Redirect, (await Client().GetAsync("/healthz")).StatusCode);
}
