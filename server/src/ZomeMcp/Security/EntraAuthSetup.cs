using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using ModelContextProtocol.AspNetCore.Authentication;
using ModelContextProtocol.Authentication;
using ZomeMcp.Broker;

namespace ZomeMcp.Security;

/// <summary>Autenticacao HTTP: Microsoft Entra ID (JWT com validacao completa) + desafio MCP (PRM / WWW-Authenticate). SSO com o email Zome.</summary>
public static class EntraAuthSetup
{
    public const string Entra = "Entra";
    public const string PrmRoot = "/.well-known/oauth-protected-resource";

    public static IServiceCollection AddZomeAuthentication(this IServiceCollection services, ZomeOptions x, Broker.BrokerConfig? broker = null)
    {
        var entra = x.EntraId;
        var ab = services.AddAuthentication(o =>
        {
            // Modo Broker: o recurso valida os tokens opacos do broker (esquema ZomeBroker; o 401 aponta para o PRM do broker).
            var def = broker is not null ? Broker.BrokerAuth.BearerScheme : Entra;
            o.DefaultScheme = def;
            o.DefaultAuthenticateScheme = def;
            o.DefaultChallengeScheme = broker is not null ? Broker.BrokerAuth.BearerScheme : McpAuthenticationDefaults.AuthenticationScheme;
        });
        if (broker is not null) return services.AddZomeBroker(ab, broker);
        if (!entra.Enabled) return services;

        ab.AddJwtBearer(Entra, o => ConfigureJwt(o, entra));
        var baseUrl = x.Mcp.PublicBaseUrl.TrimEnd('/');
        ab.AddMcp(o =>
        {
            // URL do PRM fixo (nao deriva de Host/X-Forwarded-*): atras de proxy nao ha envenenamento do URL
            o.ResourceMetadataUri = new Uri(baseUrl + PrmRoot + x.Mcp.NormalizedPath);
            o.ResourceMetadata = BuildPrm(x);
        });
        return services;
    }

    public static ProtectedResourceMetadata BuildPrm(ZomeOptions x) => new()
    {
        Resource = x.Mcp.PublicBaseUrl.TrimEnd('/') + x.Mcp.NormalizedPath,
        AuthorizationServers = { x.EntraId.EffectiveAuthority },
        ScopesSupported = { x.EntraId.FullScope },
        ResourceName = "Zome MCP",
    };

    public static IApplicationBuilder UseZomeChallengeScope(this IApplicationBuilder app, ZomeOptions x)
    {
        if (!x.EntraId.Enabled) return app;
        var scopePart = $", scope=\"{x.EntraId.FullScope}\"";
        return app.Use((ctx, next) =>
        {
            ctx.Response.OnStarting(() =>
            {
                if (ctx.Response.StatusCode == StatusCodes.Status401Unauthorized
                    && ctx.Response.Headers.WWWAuthenticate.ToString() is { } h && h.StartsWith("Bearer resource_metadata=", StringComparison.Ordinal) && !h.Contains("scope="))
                    ctx.Response.Headers.WWWAuthenticate = h + scopePart;
                return Task.CompletedTask;
            });
            return next();
        });
    }

    public static IEndpointRouteBuilder MapZomeProtectedResourceMetadata(this IEndpointRouteBuilder app, ZomeOptions x)
    {
        if (!x.EntraId.Enabled) return app;
        var json = System.Text.Json.JsonSerializer.Serialize(BuildPrm(x), ModelContextProtocol.McpJsonUtilities.DefaultOptions);
        app.MapGet(PrmRoot, () => Results.Content(json, "application/json")).AllowAnonymous();
        return app;
    }

    /// <summary>Email do login: minusculas, exactamente um '@', dominio EXACTO, sem '#EXT#' (convidados). Dominio vazio = sem restricao.</summary>
    internal static bool EmailAllowed(string? value, string domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return !string.IsNullOrWhiteSpace(value);
        var v = value?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(v) || v.Contains("#ext#") || v.Count(c => c == '@') != 1) return false;
        var at = v.IndexOf('@');
        return at > 0 && v[(at + 1)..] == domain.Trim().ToLowerInvariant();
    }

    internal static void ConfigureJwt(JwtBearerOptions o, EntraOptions e)
    {
        o.MetadataAddress = $"https://login.microsoftonline.com/{e.TenantId}/v2.0/.well-known/openid-configuration";
        o.RequireHttpsMetadata = true;
        o.MapInboundClaims = false;       // claims com os nomes do token (oid, preferred_username, scp, tid)
        o.SaveToken = false;
        var audiences = new List<string> { e.ClientId };
        if (!string.IsNullOrWhiteSpace(e.Audience)) audiences.Add(e.Audience!);
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = e.Issuer,                  // fixo (nunca common/organizations)
            ValidateAudience = true,
            ValidAudiences = audiences,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromMinutes(2),
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            NameClaimType = "preferred_username",
        };
        o.Events = new JwtBearerEvents
        {
            OnTokenValidated = ctx =>
            {
                var p = ctx.Principal!;
                string? Get(string t) => p.FindFirst(t)?.Value;
                if (!string.Equals(Get("tid"), e.TenantId, StringComparison.OrdinalIgnoreCase)) { ctx.Fail("tid"); return Task.CompletedTask; }
                var scp = (Get("scp") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (!scp.Contains(e.RequiredScope, StringComparer.Ordinal)) { ctx.Fail("scp"); return Task.CompletedTask; }
                if (!Guid.TryParse(Get("oid"), out var oidg) || oidg == Guid.Empty) { ctx.Fail("oid"); return Task.CompletedTask; }
                if (string.IsNullOrWhiteSpace(Get("preferred_username"))) { ctx.Fail("upn"); return Task.CompletedTask; }
                if (!EmailAllowed(Get("preferred_username"), e.AllowedEmailDomain)
                    || (Get("upn") is { } up && !EmailAllowed(up, e.AllowedEmailDomain))
                    || (Get("email") is { } em && !EmailAllowed(em, e.AllowedEmailDomain))) { ctx.Fail("dominio"); return Task.CompletedTask; }
                var ver = Get("ver");
                if (ver is not null && ver != "2.0") { ctx.Fail("ver"); return Task.CompletedTask; }
                if (e.AllowedClientIds.Length > 0 && !e.AllowedClientIds.Contains(Get("azp") ?? "", StringComparer.OrdinalIgnoreCase)) { ctx.Fail("azp"); return Task.CompletedTask; }
                return Task.CompletedTask;
            },
            // Nunca registar o token nem os claims; a razao nao e devolvida ao cliente.
            OnAuthenticationFailed = ctx =>
            {
                ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("ZomeMcp.Auth")
                    .LogInformation("Token Entra rejeitado ({Type})", ctx.Exception.GetType().Name);
                return Task.CompletedTask;
            },
        };
    }
}
