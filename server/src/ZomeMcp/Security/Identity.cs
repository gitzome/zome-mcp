namespace ZomeMcp.Security;

/// <summary>Fornece a identidade do pedido em curso (ferramentas MCP). Sem identidade = acesso negado.</summary>
public interface ICallerIdentityProvider
{
    CallerIdentity? Current { get; }
}

/// <summary>HTTP: identidade = email do token Entra (preferred_username), ja validado (dominio, tenant, scope).</summary>
public sealed class HttpCallerIdentityProvider : ICallerIdentityProvider
{
    private readonly IHttpContextAccessor _accessor;
    public HttpCallerIdentityProvider(IHttpContextAccessor accessor) { _accessor = accessor; }

    public CallerIdentity? Current
    {
        get
        {
            var u = _accessor.HttpContext?.User;
            if (u?.Identity?.IsAuthenticated != true) return null;
            var email = u.FindFirst("preferred_username")?.Value?.Trim().ToLowerInvariant();
            return string.IsNullOrEmpty(email) ? null : new CallerIdentity(email);
        }
    }
}

/// <summary>stdio / Development sem autenticacao: identidade fixa vinda da configuracao (Zome:DevEmail).</summary>
public sealed class StaticCallerIdentityProvider : ICallerIdentityProvider
{
    public StaticCallerIdentityProvider(CallerIdentity? identity) { Current = identity; }
    public CallerIdentity? Current { get; }
}
