using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using ZomeMcp.Security;

namespace ZomeMcp.Broker;

public sealed class LoginDeniedException : Exception
{
    public string Reason { get; }
    public LoginDeniedException(string reason) : base(reason) { Reason = reason; }
}

/// <summary>
/// Login Microsoft (transaccao T2 broker->Entra, independente da T1 cliente->broker). O id_token e validado pela biblioteca (assinatura RS256, iss fixo do tenant,
/// aud = client id, exp/nbf, nonce, state, PKCE); depois: tid fixo, ver 2.0, oid GUID, email do dominio permitido (exacto, sem #EXT#) em preferred_username/upn/email.
/// Os utilizadores ja existem no Entra: o login so os RECONHECE (oauth.sp_check_access sobre acl.principal; nunca cria utilizadores). Os tokens Microsoft nunca se guardam.
/// </summary>
public static class EntraLogin
{
    public static void ConfigureOidc(OpenIdConnectOptions o, BrokerConfig cfg)
    {
        var e = cfg.Entra;
        o.SignInScheme = BrokerAuth.SsoScheme;
        o.Authority = e.Issuer;
        o.ClientId = e.ClientId;
        o.ClientSecret = e.ClientSecret;
        o.ResponseType = OpenIdConnectResponseType.Code;
        o.ResponseMode = OpenIdConnectResponseMode.Query;
        o.UsePkce = true;
        o.Scope.Clear(); o.Scope.Add("openid"); o.Scope.Add("profile"); o.Scope.Add("email");
        o.CallbackPath = e.CallbackPath;
        o.SaveTokens = false;
        o.GetClaimsFromUserInfoEndpoint = false;
        o.MapInboundClaims = false;
        o.RemoteAuthenticationTimeout = TimeSpan.FromMinutes(10);
        o.RequireHttpsMetadata = true;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true, ValidIssuer = e.Issuer,              // fixo (nunca common/organizations)
            ValidateAudience = true, ValidAudience = e.ClientId,
            ValidateLifetime = true, RequireExpirationTime = true, ClockSkew = TimeSpan.FromMinutes(2),
            ValidateIssuerSigningKey = true, RequireSignedTokens = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            NameClaimType = "preferred_username",
        };
        var secure = cfg.PublicBaseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        o.CorrelationCookie.SameSite = SameSiteMode.Lax; o.CorrelationCookie.SecurePolicy = secure; o.CorrelationCookie.HttpOnly = true;
        o.NonceCookie.SameSite = SameSiteMode.Lax; o.NonceCookie.SecurePolicy = secure; o.NonceCookie.HttpOnly = true;

        o.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = ctx =>
            {
                ctx.ProtocolMessage.RedirectUri = cfg.CallbackUrl;     // FIXO: nunca derivado do pedido/Host
                ctx.ProtocolMessage.DomainHint = e.AllowedEmailDomain; // so UX
                ctx.ProtocolMessage.Prompt = "select_account";           // deixa escolher a conta Microsoft (nao reaproveita a sessao do browser)
                return Task.CompletedTask;
            },
            OnTokenValidated = async ctx =>
            {
                var p = ctx.Principal!;
                string? Get(string t) => p.FindFirst(t)?.Value;
                if (!string.Equals(Get("tid"), e.TenantId, StringComparison.OrdinalIgnoreCase)) { ctx.Fail(new LoginDeniedException("tid")); return; }
                if (Get("ver") is { } ver && ver != "2.0") { ctx.Fail(new LoginDeniedException("ver")); return; }
                if (!Guid.TryParse(Get("oid"), out var oid) || oid == Guid.Empty || !Guid.TryParse(Get("tid"), out var tid)) { ctx.Fail(new LoginDeniedException("oid")); return; }
                var upn = Get("preferred_username"); var mail = Get("email"); var upn2 = Get("upn");
                var main = !string.IsNullOrWhiteSpace(upn) ? upn : !string.IsNullOrWhiteSpace(mail) ? mail : upn2;
                if (string.IsNullOrWhiteSpace(main)) { ctx.Fail(new LoginDeniedException("email_em_falta")); return; }
                foreach (var v in new[] { upn, mail, upn2 })
                    if (v is not null && !EntraAuthSetup.EmailAllowed(v, e.AllowedEmailDomain)) { ctx.Fail(new LoginDeniedException("dominio")); return; }
                var email = main.Trim().ToLowerInvariant();

                var resolver = ctx.HttpContext.RequestServices.GetRequiredService<IAccessResolver>();
                AccessResult res;
                try { res = await resolver.ResolveAsync(email, ctx.HttpContext.RequestAborted); }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("ZomeMcp.Broker").LogError("Falha ao resolver acesso no login ({Type})", ex.GetType().Name);
                    ctx.Fail(new LoginDeniedException("indisponivel")); return;
                }
                if (res.Estado != AccessEstado.Ok) { ctx.Fail(new LoginDeniedException("sem_acesso")); return; }

                // cookie de sessao do broker: so oid, tid e email (nenhum token Microsoft, nenhum outro claim do id_token)
                var id = new ClaimsIdentity(new[] { new Claim("oid", oid.ToString("D")), new Claim("tid", tid.ToString("D")), new Claim("email", email) },
                    BrokerAuth.SsoScheme, "email", null);
                ctx.Principal = new ClaimsPrincipal(id);
                ctx.Properties!.IsPersistent = false;
                ctx.Properties.ExpiresUtc = DateTimeOffset.UtcNow.AddHours(Math.Max(1, cfg.Options.SsoHours));
                ctx.Properties.AllowRefresh = false;
            },
            OnRemoteFailure = ctx => OAuthEndpoints.HandleLoginFailureAsync(ctx),
        };
    }

    public static void ConfigureSsoCookie(CookieAuthenticationOptions o, BrokerConfig cfg)
    {
        o.Cookie.Name = BrokerAuth.SsoScheme;
        o.Cookie.Path = "/oauth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.Cookie.SecurePolicy = cfg.PublicBaseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        o.Cookie.IsEssential = true;
        o.SlidingExpiration = false;
        o.ExpireTimeSpan = TimeSpan.FromHours(Math.Max(1, cfg.Options.SsoHours));
        o.Events = new CookieAuthenticationEvents
        {
            OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; },
            OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; },
        };
    }
}
