using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace ZomeMcp.Admin;

/// <summary>Quais redes podem aceder ao /admin enquanto nao ha autenticacao.</summary>
public static class AdminNetworkGuard
{
    public static List<IPNetwork> Parse(string? csv)
    {
        var list = new List<IPNetwork>();
        foreach (var part in (csv ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            list.Add(IPNetwork.Parse(part));          // lanca FormatException se invalido (o arranque falha: fail-closed)
        return list;
    }

    public static bool IsAllowed(IPAddress? ip, IReadOnlyList<IPNetwork> allowed)
    {
        if (ip is null) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        foreach (var n in allowed) if (n.Contains(ip)) return true;
        return false;
    }
}

public static class AdminEndpoints
{
    public const string CsrfHeader = "X-Requested-With";
    public const string CsrfValue = "zome-admin";
    private static readonly string[] Niveis = { "consultor", "equipa", "hub", "bg", "master" };
    private static readonly Dictionary<string, (string Resource, string Mime)> Statics = new()
    {
        ["index.html"] = ("ZomeMcp.Admin.Web.index.html", "text/html; charset=utf-8"),
        ["app.js"] = ("ZomeMcp.Admin.Web.app.js", "text/javascript; charset=utf-8"),
        ["app.css"] = ("ZomeMcp.Admin.Web.app.css", "text/css; charset=utf-8"),
    };

    /// <summary>Middleware do /admin: rede permitida, cabecalhos de seguranca e proteccao CSRF (cabecalho custom nos pedidos que alteram).</summary>
    public static IApplicationBuilder UseZomeAdminGuard(this IApplicationBuilder app, ZomeOptions z)
    {
        var networks = AdminNetworkGuard.Parse(z.Admin.AllowedNetworks);
        return app.UseWhen(ctx => ctx.Request.Path.StartsWithSegments("/admin"), b => b.Use(async (ctx, next) =>
        {
            var h = ctx.Response.Headers;
            h["Cache-Control"] = "no-store";
            h["X-Content-Type-Options"] = "nosniff";
            h["X-Frame-Options"] = "DENY";
            h["Referrer-Policy"] = "no-referrer";
            h["Content-Security-Policy"] = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

            if (z.Admin.RequireAuthentication)
            {
                // SSO: o callback do Entra e tratado pelo handler OIDC (UseAuthentication); tudo o resto exige sessao
                if (ctx.Request.Path.StartsWithSegments(AdminAuth.CallbackPath) || ctx.Request.Path.StartsWithSegments("/admin/signout-callback-oidc")) { await next(); return; }
                if (!await AdminAuth.EnsureSignedInAsync(ctx, z)) return;
                if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method) && ctx.Request.Headers[CsrfHeader] != CsrfValue)
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    await ctx.Response.WriteAsync("Pedido recusado (cabecalho de proteccao em falta).");
                    return;
                }
                await next();
                return;
            }

            // Se o X-Forwarded-For ainda esta presente, o pedido veio de um proxy que NAO esta em ZOME__KnownProxies/KnownNetworks:
            // o IP visto seria o do proxy (privado) e a restricao de rede nao valeria nada. Recusar (fail-closed).
            if (ctx.Request.Headers.ContainsKey("X-Forwarded-For"))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsync("Acesso ao /admin recusado: proxy nao configurado (ZOME__KnownNetworks).");
                return;
            }
            if (!AdminNetworkGuard.IsAllowed(ctx.Connection.RemoteIpAddress, networks))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsync("Acesso ao /admin nao permitido a partir desta rede.");
                return;
            }
            if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method)
                && ctx.Request.Headers[CsrfHeader] != CsrfValue)
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsync("Pedido recusado (cabecalho de proteccao em falta).");
                return;
            }
            await next();
        }));
    }

    private static string Who(HttpContext ctx)
    {
        var u = ctx.Items[AdminAuth.UserItem] as string ?? ctx.User.FindFirst("preferred_username")?.Value;
        var ip = ctx.Connection.RemoteIpAddress; if (ip is { IsIPv4MappedToIPv6: true }) ip = ip.MapToIPv4();
        return !string.IsNullOrWhiteSpace(u) ? u! : $"anonimo@{ip}";
    }

    public static IEndpointRouteBuilder MapZomeAdmin(this IEndpointRouteBuilder app, ZomeOptions z)
    {
        // --- SPA (ficheiros embebidos no assembly) ---
        app.MapGet("/admin", () => Static("index.html")).AllowAnonymous();   // tambem responde a /admin/ (o routing ignora a barra final)
        app.MapGet("/admin/{file}", (string file) => Static(file)).AllowAnonymous();

        var api = app.MapGroup("/admin/api").AllowAnonymous();

        api.MapGet("/whoami", (HttpContext ctx) => Results.Ok(new { user = Who(ctx), autenticado = ctx.User.Identity?.IsAuthenticated == true, modo = z.Admin.RequireAuthentication ? "sso" : "aberto (sem autenticacao)", redes = z.Admin.AllowedNetworks }));
        api.MapPost("/logout", async (HttpContext ctx) => { await ctx.SignOutAsync(AdminAuth.Cookie); return Results.Ok(new { ok = true }); });

        api.MapGet("/access", async (IAdminStore s, string? q, string? filtro, string? hub, int? skip, int? take, CancellationToken ct) =>
            // hub vazio ou invalido = sem filtro (o ASP.NET nao liga "" a int?)
            Results.Ok(await s.ListAccessAsync(q, filtro ?? "ativos", int.TryParse(hub, out var h) ? h : null, skip ?? 0, take ?? 50, ct)));
        api.MapGet("/tools", () => Results.Ok(ToolCatalog.Build()));
        api.MapGet("/summary", async (IAdminStore s, CancellationToken ct) => Results.Ok(await s.SummaryAsync(ct)));
        api.MapGet("/grants", async (IAdminStore s, int principalId, CancellationToken ct) => Results.Ok(await s.ListGrantsAsync(principalId, ct)));
        api.MapGet("/options", async (IAdminStore s, CancellationToken ct) => Results.Ok(await s.OptionsAsync(ct)));
        api.MapGet("/changes", async (IAdminStore s, int? top, CancellationToken ct) => Results.Ok(await s.ChangesAsync(top ?? 100, ct)));
        api.MapGet("/etl-log", async (IAdminStore s, int? top, CancellationToken ct) => Results.Ok(await s.EtlLogAsync(top ?? 50, ct)));
        api.MapGet("/query-log", async (IAdminStore s, int? top, CancellationToken ct) => Results.Ok(await s.QueryLogAsync(top ?? 100, ct)));

        // --- base de conhecimento ---
        api.MapGet("/docs", async (IAdminStore s, CancellationToken ct) => Results.Ok(await s.DocsAsync(ct)));
        api.MapGet("/docs/{slug}", async (IAdminStore s, IOptions<ZomeOptions> o, string slug, CancellationToken ct) =>
        {
            if (!KnowledgeSlugs.IsValid(slug)) return Results.NotFound();
            var d = await s.DocAsync(slug, ct);
            if (d is null) return Results.NotFound();
            // texto base (ficheiro do servidor) so para business rules: ponto de partida quando ainda nao ha nada guardado
            d["padrao"] = slug == KnowledgeSlugs.BusinessRules ? InstructionsProvider.Load(o.Value) : null;
            return Results.Ok(d);
        });
        api.MapGet("/docs/{slug}/history", async (IAdminStore s, string slug, CancellationToken ct) =>
            KnowledgeSlugs.IsValid(slug) ? Results.Ok(await s.DocHistoryAsync(slug, 100, ct)) : Results.NotFound());
        api.MapGet("/docs/{slug}/versions/{v:int}", async (IAdminStore s, string slug, int v, CancellationToken ct) =>
        {
            if (!KnowledgeSlugs.IsValid(slug)) return Results.NotFound();
            var d = await s.DocVersionAsync(slug, v, ct);
            return d is null ? Results.NotFound() : Results.Ok(d);
        });
        api.MapPost("/docs/{slug}", async (HttpContext ctx, IAdminStore s, string slug, DocDto d, CancellationToken ct) =>
        {
            if (!KnowledgeSlugs.IsValid(slug)) return Results.NotFound();
            if (d.Conteudo is null) return Results.BadRequest(new { erro = "Conteudo em falta." });
            if (d.Conteudo.Length > 400_000) return Results.BadRequest(new { erro = "Texto demasiado grande (max. 400 000 caracteres)." });
            if (d.Nota is { Length: > 400 }) return Results.BadRequest(new { erro = "Nota demasiado longa (max. 400)." });
            return await Guard(async () => Results.Ok(new { versao = await s.SaveDocAsync(slug, d.Conteudo, d.VersaoEsperada, d.Nota, Who(ctx), ct) }));
        });

        api.MapPost("/grants", async (HttpContext ctx, IAdminStore s, GrantDto d, CancellationToken ct) =>
        {
            var nivel = (d.Nivel ?? "").Trim().ToLowerInvariant();
            if (!Niveis.Contains(nivel)) return Results.BadRequest(new { erro = "Nivel invalido (consultor | equipa | hub | bg | master)." });
            if (d.Motivo is { Length: > 400 }) return Results.BadRequest(new { erro = "Motivo demasiado longo (max. 400)." });
            return await Guard(async () =>
            {
                var id = await s.AddGrantAsync(new GrantRequest(d.PrincipalId, nivel, d.Valor, d.ValidTo, d.Motivo), Who(ctx), ct);
                return Results.Ok(new { grantId = id });
            });
        });

        api.MapPost("/grants/{id:int}/revoke", async (HttpContext ctx, IAdminStore s, int id, CancellationToken ct) =>
            await Guard(async () => { await s.RevokeGrantAsync(id, Who(ctx), ct); return Results.Ok(new { ok = true }); }));

        api.MapPost("/principals/{id:int}/revoked", async (HttpContext ctx, IAdminStore s, int id, RevokeDto d, CancellationToken ct) =>
        {
            if (d.Note is { Length: > 400 }) return Results.BadRequest(new { erro = "Nota demasiado longa (max. 400)." });
            return await Guard(async () => { await s.SetPrincipalRevokedAsync(id, d.Revoked, d.Note, Who(ctx), ct); return Results.Ok(new { ok = true }); });
        });
        return app;
    }

    private static async Task<IResult> Guard(Func<Task<IResult>> action)
    {
        try { return await action(); }
        catch (AdminValidationException ex) { return Results.BadRequest(new { erro = ex.Message }); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { return Results.Json(new { erro = "Falha interna (" + ex.GetType().Name + ")." }, statusCode: 500); }
    }

    private static IResult Static(string file)
    {
        if (!Statics.TryGetValue(file, out var f)) return Results.NotFound();
        var stream = typeof(AdminEndpoints).Assembly.GetManifestResourceStream(f.Resource);
        return stream is null ? Results.NotFound() : Results.Stream(stream, f.Mime);
    }

    public sealed record GrantDto(int PrincipalId, string? Nivel, int? Valor, DateTime? ValidTo, string? Motivo);
    public sealed record RevokeDto(bool Revoked, string? Note);
    public sealed record DocDto(string? Conteudo, int VersaoEsperada, string? Nota);
}
