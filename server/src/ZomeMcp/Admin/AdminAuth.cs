using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace ZomeMcp.Admin;

/// <summary>SSO do /admin: cookie + OpenID Connect (code + PKCE, resposta por query) contra a app "Zome MCP Admin" do Entra.
/// So entram os emails em Admin.Admins (alem da atribuicao no Entra). Esquemas proprios: nao interferem com o /mcp nem com o broker.</summary>
public static class AdminAuth
{
    public const string Cookie = "ZomeAdminCookie";
    public const string Oidc = "ZomeAdminOidc";
    public const string CallbackPath = "/admin/signin-oidc";
    public const string UserItem = "zome.admin.user";

    public static IReadOnlyList<string> Validate(ZomeOptions x)
    {
        var errs = new List<string>();
        var a = x.Admin;
        if (!Guid.TryParse(a.TenantId, out _)) errs.Add("Admin: ZOME__Admin__TenantId (GUID do tenant) em falta ou invalido.");
        if (!Guid.TryParse(a.ClientId, out _)) errs.Add("Admin: ZOME__Admin__ClientId (appId da app Zome MCP Admin) em falta ou invalido.");
        if (string.IsNullOrWhiteSpace(a.ClientSecret)) errs.Add("Admin: ZOME__Admin__ClientSecret em falta (so por variavel de ambiente).");
        if (ParseAdmins(a.Admins).Count == 0) errs.Add("Admin: ZOME__Admin__Admins vazio (emails com acesso ao /admin, separados por virgula).");
        if (!Uri.TryCreate(BaseUrl(x), UriKind.Absolute, out var u) || !(u.Scheme == Uri.UriSchemeHttps || u.IsLoopback))
            errs.Add("Admin com SSO precisa de ZOME__Admin__PublicBaseUrl ou ZOME__Mcp__PublicBaseUrl (https; http so para localhost): e dele que sai o redirect.");
        return errs;
    }

    public static string BaseUrl(ZomeOptions x) => (string.IsNullOrWhiteSpace(x.Admin.PublicBaseUrl) ? x.Mcp.PublicBaseUrl : x.Admin.PublicBaseUrl) ?? "";

    public static HashSet<string> ParseAdmins(string? csv) =>
        (csv ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(e => e.ToLowerInvariant()).ToHashSet();

    /// <summary>Email do utilizador autenticado (Entra: preferred_username / email / upn), em minusculas.</summary>
    public static string? EmailOf(System.Security.Claims.ClaimsPrincipal p) =>
        (p.FindFirst("preferred_username")?.Value ?? p.FindFirst("email")?.Value ?? p.FindFirst("upn")?.Value)?.Trim().ToLowerInvariant();

    public static IServiceCollection AddZomeAdminAuth(this IServiceCollection services, ZomeOptions z)
    {
        var a = z.Admin;
        var admins = ParseAdmins(a.Admins);
        var baseUrl = BaseUrl(z).TrimEnd('/');
        var https = baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        var secure = https ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

        services.AddAuthentication()          // sem opcoes: nao altera os esquemas por defeito (/mcp, broker)
            .AddCookie(Cookie, o =>
            {
                o.Cookie.Name = "zome.admin";
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.Cookie.SecurePolicy = secure;
                o.ExpireTimeSpan = TimeSpan.FromHours(8);
                o.SlidingExpiration = false;
            })
            .AddOpenIdConnect(Oidc, o =>
            {
                o.SignInScheme = Cookie;
                o.Authority = $"https://login.microsoftonline.com/{a.TenantId}/v2.0";
                o.ClientId = a.ClientId;
                o.ClientSecret = a.ClientSecret;
                o.ResponseType = OpenIdConnectResponseType.Code;
                o.ResponseMode = OpenIdConnectResponseMode.Query;     // GET: nao colide com a protecao CSRF do /admin
                o.UsePkce = true;
                o.CallbackPath = CallbackPath;
                o.SignedOutCallbackPath = "/admin/signout-callback-oidc";
                o.Scope.Clear(); o.Scope.Add("openid"); o.Scope.Add("profile"); o.Scope.Add("email");
                o.SaveTokens = false;
                o.GetClaimsFromUserInfoEndpoint = false;
                o.MapInboundClaims = false;
                o.CorrelationCookie.SameSite = SameSiteMode.Lax; o.CorrelationCookie.SecurePolicy = secure;
                o.NonceCookie.SameSite = SameSiteMode.Lax; o.NonceCookie.SecurePolicy = secure;
                o.Events = new OpenIdConnectEvents
                {
                    // redirect fixo (nao deriva de Host/X-Forwarded-*): tem de coincidir com o registado no Entra
                    OnRedirectToIdentityProvider = c => { c.ProtocolMessage.RedirectUri = baseUrl + CallbackPath; return Task.CompletedTask; },
                    OnTokenValidated = c =>
                    {
                        var email = c.Principal is null ? null : EmailOf(c.Principal);
                        if (email is null || !admins.Contains(email)) c.Fail("Utilizador sem acesso ao /admin.");
                        return Task.CompletedTask;
                    },
                    OnRemoteFailure = async c =>
                    {
                        c.HandleResponse();
                        c.Response.StatusCode = StatusCodes.Status403Forbidden;
                        c.Response.ContentType = "text/plain; charset=utf-8";
                        await c.Response.WriteAsync("Acesso ao /admin recusado (sem permissao ou login falhado).");
                    },
                };
            });
        return services;
    }

    /// <summary>Devolve true se o pedido ja esta autenticado (e guarda o utilizador); senao responde (401 na API, redirect para o Entra na pagina) e devolve false.</summary>
    public static async Task<bool> EnsureSignedInAsync(HttpContext ctx, ZomeOptions z)
    {
        var admins = ParseAdmins(z.Admin.Admins);
        var r = await ctx.AuthenticateAsync(Cookie);
        var email = r.Succeeded && r.Principal is not null ? EmailOf(r.Principal) : null;
        if (email is not null && admins.Contains(email)) { ctx.Items[UserItem] = email; return true; }

        if (email is not null)      // sessao valida mas ja sem permissao (removido de Admins): terminar
        {
            await ctx.SignOutAsync(Cookie);
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            await ctx.Response.WriteAsync("Sem acesso ao /admin.");
            return false;
        }
        if (ctx.Request.Path.StartsWithSegments("/admin/api") || !HttpMethods.IsGet(ctx.Request.Method))
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await ctx.Response.WriteAsync("Sessao expirada ou em falta: abre /admin.");
            return false;
        }
        await ctx.ChallengeAsync(Oidc, new AuthenticationProperties { RedirectUri = "/admin" });
        return false;
    }
}
