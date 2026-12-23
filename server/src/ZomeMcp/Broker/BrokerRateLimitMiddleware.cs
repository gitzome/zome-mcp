using System.Threading.RateLimiting;

namespace ZomeMcp.Broker;

/// <summary>
/// Limites por IP nos endpoints OAuth (authorize, callback, token/revoke, metadados) e tecto de 16 KB no corpo. Corre ANTES da autenticacao
/// (o callback do Entra e tratado dentro de UseAuthentication). Por instancia: em multi-instancia reforcar no proxy (o DCR conta tambem na BD).
/// </summary>
public sealed class BrokerRateLimitMiddleware
{
    private readonly RequestDelegate _next;
    private readonly PartitionedRateLimiter<string> _authorize, _callback, _token, _meta, _register;
    private readonly string _callbackPath;

    public BrokerRateLimitMiddleware(RequestDelegate next, BrokerConfig cfg)
    {
        _next = next;
        var r = cfg.Options.RateLimit;
        _authorize = Make(r.AuthorizePerMinute); _callback = Make(r.CallbackPerMinute); _token = Make(r.TokenPerMinute); _meta = Make(r.MetadataPerMinute);
        _register = Make(Math.Max(1, cfg.Options.Dcr.MaxPerIpPerHour * 3));
        _callbackPath = cfg.Entra.CallbackPath;
    }

    private static PartitionedRateLimiter<string> Make(int limit) => PartitionedRateLimiter.Create<string, string>(k =>
        RateLimitPartition.GetFixedWindowLimiter(k, _ => new FixedWindowRateLimiterOptions { PermitLimit = Math.Max(1, limit), Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));

    public async Task InvokeAsync(HttpContext ctx)
    {
        var path = ctx.Request.Path;
        PartitionedRateLimiter<string>? lim = null;
        if (path.StartsWithSegments("/oauth/authorize")) lim = _authorize;
        else if (path.StartsWithSegments(_callbackPath)) lim = _callback;
        else if (path.StartsWithSegments("/oauth/token") || path.StartsWithSegments("/oauth/revoke")) lim = _token;
        else if (path.StartsWithSegments("/oauth/register")) lim = _register;
        else if (path.StartsWithSegments("/.well-known")) lim = _meta;
        if (path.StartsWithSegments("/oauth") && ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } f)
            f.MaxRequestBodySize = 16 * 1024;
        if (lim is not null)
        {
            using var lease = await lim.AcquireAsync(ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown", 1, ctx.RequestAborted);
            if (!lease.IsAcquired)
            {
                ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                ctx.Response.Headers.RetryAfter = "60";
                ctx.Response.Headers.CacheControl = "no-store";
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync("{\"error\":\"rate_limited\"}");
                return;
            }
        }
        await _next(ctx);
    }
}
