using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace ZomeMcp.Broker;

public static class BrokerAuth
{
    public const string BearerScheme = "ZomeBroker";
    public const string SsoScheme = "zome.sso";
    public const string EntraScheme = "EntraBroker";
    public const string InvalidTokenItem = "zome.broker.invalid_token";
    public const string UnavailableItem = "zome.broker.unavailable";
}

/// <summary>
/// Recurso: valida o access token do broker (opaco, em hash na BD) em CADA pedido (revogacao imediata). So aceita tokens "xfa_" cujo audience
/// (resource) e exactamente o URL do MCP e com scope mcp.access. Nunca aceita tokens Microsoft nem de outros emissores. O desafio 401 aponta para o PRM.
/// </summary>
public sealed class BrokerBearerHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IOAuthStore _store;
    private readonly BrokerConfig _cfg;

    public BrokerBearerHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, IOAuthStore store, BrokerConfig cfg)
        : base(options, logger, encoder) { _store = store; _cfg = cfg; }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var auth = Request.Headers.Authorization.ToString();
        const string p = "Bearer ";
        if (!auth.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.NoResult();
        var token = auth[p.Length..].Trim();
        if (!token.StartsWith(Tokens.AccessPrefix, StringComparison.Ordinal)) return AuthenticateResult.NoResult();
        AccessInfo? info;
        try { info = await _store.ValidateAccessAsync(Tokens.Hash(token), Context.RequestAborted); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Logger.LogError("Falha a validar token ({Type})", ex.GetType().Name);
            Context.Items[BrokerAuth.UnavailableItem] = true;
            return AuthenticateResult.Fail("unavailable");
        }
        if (info is null || info.Resource != _cfg.McpResource || !info.Scope.Split(' ').Contains(BrokerConfig.ScopeAccess))
        {
            Context.Items[BrokerAuth.InvalidTokenItem] = true;
            return AuthenticateResult.Fail("invalid_token");
        }
        var claims = new[]
        {
            new Claim("sub", info.Oid.ToString("D")), new Claim("oid", info.Oid.ToString("D")), new Claim("tid", info.Tid.ToString("D")),
            new Claim("preferred_username", info.Email), new Claim("scope", info.Scope), new Claim("zome_sid", info.SessaoId.ToString("D")),
        };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, BrokerAuth.BearerScheme, "preferred_username", null));
        return AuthenticateResult.Success(new AuthenticationTicket(principal, BrokerAuth.BearerScheme));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Context.Items.ContainsKey(BrokerAuth.UnavailableItem))
        {
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return Task.CompletedTask;
        }
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        var h = $"Bearer resource_metadata=\"{_cfg.PrmUrl}\", scope=\"{BrokerConfig.ScopeAccess}\"";
        if (Context.Items.ContainsKey(BrokerAuth.InvalidTokenItem)) h += ", error=\"invalid_token\"";
        Response.Headers.WWWAuthenticate = h;
        return Task.CompletedTask;
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
