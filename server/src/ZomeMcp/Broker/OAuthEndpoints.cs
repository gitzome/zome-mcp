using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using ZomeMcp.Broker.Cimd;
using ZomeMcp.Security;

namespace ZomeMcp.Broker;

/// <summary>
/// Endpoints OAuth do broker: PRM (RFC 9728, a partir da configuracao), metadados do AS (RFC 8414), /oauth/authorize (+consentimento), /oauth/token,
/// /oauth/revoke (RFC 7009) e /oauth/register (DCR restrito, RFC 7591). Authorization Code + PKCE S256; resource (RFC 8707) = URL do MCP exacto;
/// todas as respostas de autorizacao (tambem erros) levam iss (RFC 9207). Nada aqui usa Host/X-Forwarded-*: URLs publicos so de PublicBaseUrl.
/// </summary>
public static class OAuthEndpoints
{
    private static readonly string[] SupportedScopes = { BrokerConfig.ScopeAccess, BrokerConfig.ScopeOffline };

    public static void Map(IEndpointRouteBuilder app, BrokerConfig cfg)
    {
        // --- PRM (nao depende do SDK; sai de PublicBaseUrl) ---
        var prm = JsonSerializer.Serialize(new
        {
            resource = cfg.McpResource,
            authorization_servers = new[] { cfg.Issuer },
            scopes_supported = new[] { BrokerConfig.ScopeAccess },
            bearer_methods_supported = new[] { "header" },
            resource_name = "Zome MCP",
        });
        foreach (var path in new[] { "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource" + cfg.McpPath })
            app.MapGet(path, () => Results.Content(prm, "application/json")).AllowAnonymous();

        // --- metadados do AS ---
        var meta = new Dictionary<string, object?>
        {
            ["issuer"] = cfg.Issuer,
            ["authorization_endpoint"] = cfg.PublicBaseUrl + "/oauth/authorize",
            ["token_endpoint"] = cfg.PublicBaseUrl + "/oauth/token",
            ["revocation_endpoint"] = cfg.PublicBaseUrl + "/oauth/revoke",
            ["response_types_supported"] = new[] { "code" },
            ["grant_types_supported"] = new[] { "authorization_code", "refresh_token" },
            ["token_endpoint_auth_methods_supported"] = new[] { "none" },
            ["revocation_endpoint_auth_methods_supported"] = new[] { "none" },
            ["code_challenge_methods_supported"] = new[] { "S256" },
            ["scopes_supported"] = SupportedScopes,
            ["authorization_response_iss_parameter_supported"] = true,
        };
        if (cfg.Options.EnableDcr) meta["registration_endpoint"] = cfg.PublicBaseUrl + "/oauth/register";
        if (cfg.Options.EnableCimd) meta["client_id_metadata_document_supported"] = true;
        var metaJson = JsonSerializer.Serialize(meta);
        foreach (var path in new[] { "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration" })
            app.MapGet(path, () => Results.Content(metaJson, "application/json")).AllowAnonymous();

        app.MapMethods("/oauth/authorize", new[] { "GET", "POST" }, (HttpContext ctx) => AuthorizeAsync(ctx)).AllowAnonymous();
        app.MapPost("/oauth/token", (HttpContext ctx) => TokenAsync(ctx)).AllowAnonymous();
        app.MapPost("/oauth/revoke", (HttpContext ctx) => RevokeAsync(ctx)).AllowAnonymous();
        if (cfg.Options.EnableDcr) app.MapPost("/oauth/register", (HttpContext ctx) => RegisterAsync(ctx)).AllowAnonymous();
    }

    // ------------------------------------------------------------------------------------------------------------------------------ helpers
    private static string Ip(HttpContext c) => Tokens.IpHash(c.Connection.RemoteIpAddress?.ToString());

    private static void NoStore(HttpContext c)
    {
        c.Response.Headers.CacheControl = "no-store"; c.Response.Headers.Pragma = "no-cache";
    }

    private static async Task HtmlPage(HttpContext c, int status, string html, string? formActionOrigin = null)
    {
        NoStore(c);
        c.Response.StatusCode = status;
        c.Response.ContentType = "text/html; charset=utf-8";
        c.Response.Headers["X-Frame-Options"] = "DENY";
        c.Response.Headers["X-Content-Type-Options"] = "nosniff";
        c.Response.Headers["Referrer-Policy"] = "no-referrer";
        // form-action tem de incluir a origem do redirect (o Chrome aplica-o tambem aos redirects depois do POST)
        c.Response.Headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" + (formActionOrigin is null ? "" : " " + formActionOrigin);
        await c.Response.WriteAsync(html);
    }

    private static Task ErrorPage(HttpContext c, int status, string title, string message) => HtmlPage(c, status, Html.Error(title, message));

    private static readonly JsonSerializerOptions JsonNoNulls = new() { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull };

    private static async Task JsonError(HttpContext c, int status, string error, string? description = null)
    {
        NoStore(c);
        c.Response.StatusCode = status;
        c.Response.ContentType = "application/json";
        await c.Response.WriteAsync(JsonSerializer.Serialize(new { error, error_description = description }, JsonNoNulls));
    }

    private sealed record Authz(string ClientId, string RedirectUri, string ResponseType, string Scope, string? State, string Challenge, string Method, string[] Resources, bool Duplicate);

    private static Authz ReadAuthz(IEnumerable<KeyValuePair<string, StringValues>> src)
    {
        var d = src.ToDictionary(k => k.Key, v => v.Value, StringComparer.Ordinal);
        string S(string k) => d.TryGetValue(k, out var v) && v.Count >= 1 ? v[0]! : "";
        var dup = new[] { "client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method" }.Any(k => d.TryGetValue(k, out var v) && v.Count > 1);
        var res = d.TryGetValue("resource", out var rv) ? rv.Where(x => !string.IsNullOrEmpty(x)).Select(x => x!).Distinct().ToArray() : Array.Empty<string>();
        var state = d.TryGetValue("state", out var sv) && sv.Count >= 1 ? sv[0] : null;
        return new Authz(S("client_id"), S("redirect_uri"), S("response_type"), S("scope"), state, S("code_challenge"), S("code_challenge_method"), res, dup);
    }

    private static string AuthorizeUrl(Authz a)
    {
        var q = new List<KeyValuePair<string, string?>>
        {
            new("response_type", a.ResponseType), new("client_id", a.ClientId), new("redirect_uri", a.RedirectUri), new("scope", a.Scope),
            new("code_challenge", a.Challenge), new("code_challenge_method", a.Method),
        };
        if (a.State is not null) q.Add(new("state", a.State));
        foreach (var r in a.Resources) q.Add(new("resource", r));
        var sb = new System.Text.StringBuilder("/oauth/authorize");
        var first = true;
        foreach (var (k, v) in q) { sb.Append(first ? '?' : '&').Append(Uri.EscapeDataString(k)).Append('=').Append(Uri.EscapeDataString(v ?? "")); first = false; }
        return sb.ToString();
    }

    private static string Origin(string uri) => new Uri(uri).GetLeftPart(UriPartial.Authority);

    private static string ClientHost(ClientRecord c) => c.ClientId.StartsWith("https://", StringComparison.Ordinal) ? new Uri(c.ClientId).Host : new Uri(c.RedirectUris[0]).Host;

    private static Dictionary<string, string?> BuildQuery(BrokerConfig cfg, string? state, params (string k, string? v)[] extra)
    {
        var q = new Dictionary<string, string?>();
        foreach (var (k, v) in extra) if (v is not null) q[k] = v;
        if (state is not null) q["state"] = state;
        q["iss"] = cfg.Issuer;      // RFC 9207: em TODAS as respostas de autorizacao, tambem nos erros
        return q;
    }

    private static string RedirectUrl(BrokerConfig cfg, string redirectUri, string? state, string error, string? desc = null) =>
        QueryHelpers.AddQueryString(redirectUri, BuildQuery(cfg, state, ("error", error), ("error_description", desc)));

    // ------------------------------------------------------------------------------------------------------------------------------ /oauth/authorize
    private static async Task AuthorizeAsync(HttpContext ctx)
    {
        var sp = ctx.RequestServices;
        var cfg = sp.GetRequiredService<BrokerConfig>();
        var store = sp.GetRequiredService<IOAuthStore>();
        var registry = sp.GetRequiredService<ClientRegistry>();
        var ct = ctx.RequestAborted;
        var post = HttpMethods.IsPost(ctx.Request.Method);
        if (post && !ctx.Request.HasFormContentType) { await ErrorPage(ctx, 400, "Pedido invalido", "Pedido de autorizacao invalido."); return; }
        var form = post ? await ctx.Request.ReadFormAsync(ct) : null;
        var a = post ? ReadAuthz(form!) : ReadAuthz(ctx.Request.Query);

        // 1) cliente e redirect_uri: erros AQUI nunca redireccionam (pagina 400)
        var res = await registry.ResolveAsync(a.ClientId, ctx.Connection.RemoteIpAddress?.ToString(), ct);
        if (res.Status != ClientStatus.Ok)
        {
            await store.AuditAsync("authorize_cliente_recusado", a.ClientId.Length is > 0 and <= 512 ? a.ClientId : null, null, Ip(ctx), new { estado = res.Status.ToString(), motivo = res.Reason });
            var (status, msg) = res.Status == ClientStatus.Unavailable ? (503, "Nao foi possivel obter os dados da aplicacao. Tente novamente dentro de instantes.") : (400, "Aplicacao nao reconhecida ou nao permitida.");
            await ErrorPage(ctx, status, "Aplicacao nao autorizada", msg);
            return;
        }
        var client = res.Client!;
        var redirectUri = a.RedirectUri;
        if (a.Duplicate) { await ErrorPage(ctx, 400, "Pedido invalido", "Parametros repetidos."); return; }
        if (string.IsNullOrEmpty(redirectUri) && client.RedirectUris.Length == 1) redirectUri = client.RedirectUris[0];
        if (!client.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            await store.AuditAsync("authorize_redirect_invalido", client.ClientId, null, Ip(ctx), new { redirect = redirectUri.Length <= 300 ? redirectUri : null });
            await ErrorPage(ctx, 400, "Pedido invalido", "O endereco de retorno da aplicacao nao esta registado.");
            return;
        }
        a = a with { RedirectUri = redirectUri };
        if (!post)
            await store.AuditAsync("client_visto", client.ClientId, null, Ip(ctx), new { redirect = redirectUri, origem = client.Origem });   // client_id e redirect reais de cada cliente

        // 2) a partir daqui os erros voltam ao cliente (redirect validado, com state e iss)
        if (a.ResponseType != "code") { ctx.Response.Redirect(RedirectUrl(cfg, redirectUri, a.State, "unsupported_response_type")); return; }
        if (!Tokens.IsValidChallenge(a.Challenge) || a.Method != "S256") { ctx.Response.Redirect(RedirectUrl(cfg, redirectUri, a.State, "invalid_request", "PKCE S256 obrigatorio")); return; }
        if (a.Resources.Length > 1 || (a.Resources.Length == 1 && a.Resources[0] != cfg.McpResource)) { ctx.Response.Redirect(RedirectUrl(cfg, redirectUri, a.State, "invalid_target", "resource invalido")); return; }
        var scopes = (string.IsNullOrWhiteSpace(a.Scope) ? BrokerConfig.ScopeAccess : a.Scope).Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct().ToList();
        if (scopes.Any(s => !SupportedScopes.Contains(s))) { ctx.Response.Redirect(RedirectUrl(cfg, redirectUri, a.State, "invalid_scope", "scope invalido")); return; }
        if (!scopes.Contains(BrokerConfig.ScopeAccess)) scopes.Insert(0, BrokerConfig.ScopeAccess);
        var scope = string.Join(' ', scopes);
        var origin = Origin(redirectUri);

        // 3) login Microsoft se nao ha sessao do broker
        var sso = await ctx.AuthenticateAsync(BrokerAuth.SsoScheme);
        if (!sso.Succeeded || sso.Principal is null)
        {
            if (post) { await ErrorPage(ctx, 400, "Sessao expirada", "A sessao expirou. Volte a aplicacao e tente novamente."); return; }
            await ctx.ChallengeAsync(BrokerAuth.EntraScheme, new AuthenticationProperties { RedirectUri = AuthorizeUrl(a) });
            return;
        }
        if (!Guid.TryParse(sso.Principal.FindFirst("oid")?.Value, out var oid) || !Guid.TryParse(sso.Principal.FindFirst("tid")?.Value, out var tid) || sso.Principal.FindFirst("email")?.Value is not { Length: > 0 } email)
        {
            await ctx.SignOutAsync(BrokerAuth.SsoScheme);
            await ErrorPage(ctx, 400, "Sessao invalida", "Volte a aplicacao e tente novamente.");
            return;
        }

        // 4) a BD decide (acl.principal ativo e nao revogado, via oauth.sp_check_access); sem acesso = 403, nada e criado
        AccessResult acesso;
        try { acesso = await sp.GetRequiredService<IAccessResolver>().ResolveAsync(email, ct); }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { await ErrorPage(ctx, 503, "Indisponivel", "Servico temporariamente indisponivel. Tente novamente."); return; }
        if (acesso.Estado != AccessEstado.Ok)
        {
            await store.AuditAsync("authorize_sem_acesso", client.ClientId, oid, Ip(ctx), new { estado = acesso.Estado.ToString() });
            await ErrorPage(ctx, 403, "Sem permissao", "A sua conta nao tem acesso ao MCP Zome. Contacte o administrador.");
            return;
        }

        // 5) consentimento (mostra o HOST do client_id, nunca o client_name)
        var remember = !sp.GetRequiredService<ClientTrust>().AllowUnknown;
        var consented = remember && await store.HasConsentAsync(oid, client.ClientId, ct);
        if (!consented)
        {
            var af = sp.GetRequiredService<IAntiforgery>();
            if (!post)
            {
                var tokens = af.GetAndStoreTokens(ctx);
                var hidden = new List<KeyValuePair<string, string>>
                {
                    new("response_type", "code"), new("client_id", a.ClientId), new("redirect_uri", a.RedirectUri), new("scope", a.Scope),
                    new("code_challenge", a.Challenge), new("code_challenge_method", a.Method),
                };
                if (a.State is not null) hidden.Add(new("state", a.State));
                foreach (var r in a.Resources) hidden.Add(new("resource", r));
                await HtmlPage(ctx, 200, Html.Consent(ClientHost(client), client.Origem == "dcr", tokens.FormFieldName, tokens.RequestToken!, hidden), origin);
                return;
            }
            try { await af.ValidateRequestAsync(ctx); }
            catch (AntiforgeryValidationException) { await ErrorPage(ctx, 400, "Pedido invalido", "Pedido invalido ou expirado. Volte a aplicacao e tente novamente."); return; }
            if (form!["decision"].ToString() != "allow")
            {
                await store.AuditAsync("consentimento_negado", client.ClientId, oid, Ip(ctx), null);
                ctx.Response.Redirect(RedirectUrl(cfg, redirectUri, a.State, "access_denied", "pedido negado pelo utilizador"));
                return;
            }
            if (remember) await store.SaveConsentAsync(oid, client.ClientId, ct);
            await store.AuditAsync("consentimento_dado", client.ClientId, oid, Ip(ctx), null);
        }

        // 6) sessao + authorization code (uso unico, 60 s, ligado a cliente, redirect, challenge, resource, scope e identidade)
        var code = Tokens.New(Tokens.CodePrefix);
        var now = DateTime.UtcNow;
        await store.CreateSessionWithCodeAsync(client.ClientId, oid, tid, email, cfg.McpResource, scope, now.AddDays(Math.Max(1, cfg.Options.SessionMaxDays)),
            Tokens.Hash(code), now.AddSeconds(Math.Max(10, cfg.Options.AuthCodeSeconds)), redirectUri, a.Challenge, ct);
        await store.TouchClientAsync(client.ClientId, ct);
        await store.AuditAsync("code_emitido", client.ClientId, oid, Ip(ctx), new { scope });
        NoStore(ctx);
        ctx.Response.Redirect(QueryHelpers.AddQueryString(redirectUri, BuildQuery(cfg, a.State, ("code", code))), false);
    }

    /// <summary>Falha do login Microsoft: cancelamento volta ao cliente com access_denied (+iss); recusa de acesso/tenant/dominio = pagina 403; nunca se repete o erro do Entra.</summary>
    public static async Task HandleLoginFailureAsync(RemoteFailureContext ctx)
    {
        ctx.HandleResponse();
        var http = ctx.HttpContext;
        var sp = http.RequestServices;
        var cfg = sp.GetRequiredService<BrokerConfig>();
        var store = sp.GetRequiredService<IOAuthStore>();
        var denied = ctx.Failure as LoginDeniedException;
        var cancelled = http.Request.Query["error"] == "access_denied";
        await store.AuditAsync(cancelled ? "login_cancelado" : "login_recusado", null, null, Ip(http), new { motivo = denied?.Reason ?? (cancelled ? "cancelado" : "falha_entra") });

        if (cancelled && ctx.Properties?.RedirectUri is { } ru && ru.StartsWith("/oauth/authorize?", StringComparison.Ordinal))
        {
            var a = ReadAuthz(QueryHelpers.ParseQuery(ru[(ru.IndexOf('?') + 1)..]));
            var res = await sp.GetRequiredService<ClientRegistry>().ResolveAsync(a.ClientId, http.Connection.RemoteIpAddress?.ToString(), http.RequestAborted);
            if (res.Status == ClientStatus.Ok && res.Client!.RedirectUris.Contains(a.RedirectUri, StringComparer.Ordinal))
            {
                http.Response.Redirect(RedirectUrl(cfg, a.RedirectUri, a.State, "access_denied", "login cancelado"));
                return;
            }
        }
        if (denied is { Reason: "indisponivel" }) await ErrorPage(http, 503, "Indisponivel", "Servico temporariamente indisponivel. Tente novamente.");
        else if (denied is not null) await ErrorPage(http, 403, "Sem permissao", "A sua conta nao tem acesso ao MCP Zome (utilize a conta @" + cfg.Entra.AllowedEmailDomain + ") ou nao esta autorizada. Contacte o administrador.");
        else await ErrorPage(http, 400, "Falha no inicio de sessao", "Nao foi possivel concluir o inicio de sessao Microsoft. Volte a aplicacao e tente novamente.");
    }

    // ------------------------------------------------------------------------------------------------------------------------------ /oauth/token
    private static async Task TokenAsync(HttpContext ctx)
    {
        var sp = ctx.RequestServices;
        var cfg = sp.GetRequiredService<BrokerConfig>();
        var store = sp.GetRequiredService<IOAuthStore>();
        var ct = ctx.RequestAborted;
        if (!ctx.Request.HasFormContentType) { await JsonError(ctx, 400, "invalid_request", "application/x-www-form-urlencoded obrigatorio"); return; }
        var f = await ctx.Request.ReadFormAsync(ct);
        if (f.Any(kv => kv.Value.Count > 1)) { await JsonError(ctx, 400, "invalid_request", "parametros repetidos"); return; }
        string P(string k) => f.TryGetValue(k, out var v) ? v.ToString() : "";
        var grant = P("grant_type");
        if (grant is not ("authorization_code" or "refresh_token")) { await JsonError(ctx, 400, "unsupported_grant_type"); return; }

        var cres = await sp.GetRequiredService<ClientRegistry>().ResolveAsync(P("client_id"), ctx.Connection.RemoteIpAddress?.ToString(), ct);
        if (cres.Status == ClientStatus.Unavailable) { await JsonError(ctx, 503, "temporarily_unavailable"); return; }
        if (cres.Status != ClientStatus.Ok) { await JsonError(ctx, 401, "invalid_client"); return; }
        var client = cres.Client!;
        var resource = P("resource");

        Guid sessaoId;
        if (grant == "authorization_code")
        {
            var code = P("code");
            if (!code.StartsWith(Tokens.CodePrefix, StringComparison.Ordinal)) { await JsonError(ctx, 400, "invalid_grant"); return; }
            var (outcome, redeem) = await store.RedeemCodeAsync(Tokens.Hash(code), ct);
            if (outcome == RedeemOutcome.Reused) { await store.AuditAsync("code_reutilizado", client.ClientId, null, Ip(ctx), null); await JsonError(ctx, 400, "invalid_grant"); return; }
            if (outcome != RedeemOutcome.Ok) { await JsonError(ctx, 400, "invalid_grant"); return; }
            sessaoId = redeem!.SessaoId;
            var s0 = await store.GetSessionAsync(sessaoId, ct);
            // o code esta ligado a cliente, redirect_uri e PKCE; qualquer discrepancia = invalid_grant e a sessao e revogada
            if (s0 is null || s0.ClientId != client.ClientId || P("redirect_uri") != redeem.RedirectUri || !Tokens.VerifyPkce(P("code_verifier"), redeem.CodeChallenge))
            {
                if (s0 is not null) await store.RevokeSessionAsync(sessaoId, "code_invalido", ct);
                await store.AuditAsync("code_invalido", client.ClientId, null, Ip(ctx), null);
                await JsonError(ctx, 400, "invalid_grant"); return;
            }
        }
        else
        {
            var rt = P("refresh_token");
            if (!rt.StartsWith(Tokens.RefreshPrefix, StringComparison.Ordinal)) { await JsonError(ctx, 400, "invalid_grant"); return; }
            var (outcome, sid) = await store.RotateRefreshAsync(Tokens.Hash(rt), ct);
            if (outcome == RedeemOutcome.Reused) { await store.AuditAsync("refresh_reutilizado", client.ClientId, null, Ip(ctx), new { sessao = sid }); await JsonError(ctx, 400, "invalid_grant"); return; }
            if (outcome != RedeemOutcome.Ok) { await JsonError(ctx, 400, "invalid_grant"); return; }
            sessaoId = sid;
        }

        var s = await store.GetSessionAsync(sessaoId, ct);
        if (s is null || s.ClientId != client.ClientId || s.RevogadaEm is not null || s.ExpiraEm <= DateTime.UtcNow) { await JsonError(ctx, 400, "invalid_grant"); return; }
        if (resource.Length > 0 && resource != s.Resource) { await JsonError(ctx, 400, "invalid_target"); return; }

        // a BD volta a decidir (sem cache): perdeu acesso => invalid_grant e a sessao e revogada
        AccessResult acesso;
        try { acesso = await sp.GetRequiredService<IAccessResolver>().ResolveAsync(s.Email, ct); }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { await JsonError(ctx, 503, "temporarily_unavailable"); return; }
        if (acesso.Estado != AccessEstado.Ok)
        {
            await store.RevokeSessionAsync(sessaoId, "acesso_perdido", ct);
            await store.AuditAsync("sessao_revogada_acesso", client.ClientId, s.Oid, Ip(ctx), null);
            await JsonError(ctx, 400, "invalid_grant"); return;
        }

        var now = DateTime.UtcNow;
        var at = Tokens.New(Tokens.AccessPrefix); var rtNew = Tokens.New(Tokens.RefreshPrefix);
        var aExp = Min(now.AddHours(Math.Max(1, cfg.Options.AccessTokenHours)), s.ExpiraEm);
        var rExp = Min(now.AddDays(Math.Max(1, cfg.Options.RefreshTokenDays)), s.ExpiraEm);
        await store.InsertTokensAsync(sessaoId, Tokens.Hash(at), aExp, Tokens.Hash(rtNew), rExp, ct);
        await store.AuditAsync(grant == "authorization_code" ? "token_emitido" : "token_renovado", client.ClientId, s.Oid, Ip(ctx), null);
        NoStore(ctx);
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(JsonSerializer.Serialize(new
        {
            access_token = at, token_type = "Bearer", expires_in = (int)(aExp - now).TotalSeconds, refresh_token = rtNew, scope = s.Scope,
        }));
    }

    private static DateTime Min(DateTime a, DateTime b) => a < b ? a : b;

    private static async Task RevokeAsync(HttpContext ctx)
    {
        if (!ctx.Request.HasFormContentType) { await JsonError(ctx, 400, "invalid_request"); return; }
        var f = await ctx.Request.ReadFormAsync(ctx.RequestAborted);
        var token = f["token"].ToString();
        var store = ctx.RequestServices.GetRequiredService<IOAuthStore>();
        if (token.StartsWith(Tokens.AccessPrefix, StringComparison.Ordinal) || token.StartsWith(Tokens.RefreshPrefix, StringComparison.Ordinal))
        {
            await store.RevokeTokenAsync(Tokens.Hash(token), ctx.RequestAborted);
            await store.AuditAsync("token_revogado", null, null, Ip(ctx), null);
        }
        NoStore(ctx);
        ctx.Response.StatusCode = 200;     // RFC 7009: 200 mesmo para tokens desconhecidos
    }

    // ------------------------------------------------------------------------------------------------------------------------------ /oauth/register (DCR restrito)
    private static async Task RegisterAsync(HttpContext ctx)
    {
        var sp = ctx.RequestServices;
        var cfg = sp.GetRequiredService<BrokerConfig>();
        var store = sp.GetRequiredService<IOAuthStore>();
        var trust = sp.GetRequiredService<ClientTrust>();
        var ct = ctx.RequestAborted;
        var dcr = cfg.Options.Dcr;
        if (ctx.Request.ContentLength is > 8192) { await JsonError(ctx, 413, "invalid_client_metadata", "corpo demasiado grande"); return; }
        if (ctx.Request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) != true) { await JsonError(ctx, 400, "invalid_client_metadata", "application/json obrigatorio"); return; }
        var buf = new byte[8193]; var n = 0;
        while (n < buf.Length) { var r = await ctx.Request.Body.ReadAsync(buf.AsMemory(n), ct); if (r == 0) break; n += r; }
        if (n > 8192) { await JsonError(ctx, 413, "invalid_client_metadata", "corpo demasiado grande"); return; }

        JsonDocument doc;
        try { doc = JsonDocument.Parse(buf.AsMemory(0, n), new JsonDocumentOptions { MaxDepth = 8 }); }
        catch (JsonException) { await JsonError(ctx, 400, "invalid_client_metadata", "JSON invalido"); return; }
        using var docScope = doc;
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) { await JsonError(ctx, 400, "invalid_client_metadata"); return; }

        if (!root.TryGetProperty("redirect_uris", out var ru) || ru.ValueKind != JsonValueKind.Array || ru.GetArrayLength() is < 1 or > 5)
        { await JsonError(ctx, 400, "invalid_redirect_uri", "redirect_uris obrigatorio (1 a 5)"); return; }
        var uris = new List<string>();
        foreach (var e in ru.EnumerateArray())
        {
            if (e.ValueKind != JsonValueKind.String || !trust.RedirectAllowed(e.GetString()!, out _)) { await JsonError(ctx, 400, "invalid_redirect_uri", "redirect_uri nao permitido"); return; }
            uris.Add(e.GetString()!);
        }
        if (uris.Distinct(StringComparer.Ordinal).Count() != uris.Count) { await JsonError(ctx, 400, "invalid_redirect_uri"); return; }
        if (root.TryGetProperty("token_endpoint_auth_method", out var am) && !(am.ValueKind == JsonValueKind.String && am.GetString() == "none"))
        { await JsonError(ctx, 400, "invalid_client_metadata", "so token_endpoint_auth_method=none"); return; }
        var grants = new[] { "authorization_code" };
        if (root.TryGetProperty("grant_types", out var gt))
        {
            if (gt.ValueKind != JsonValueKind.Array) { await JsonError(ctx, 400, "invalid_client_metadata"); return; }
            var g = gt.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : "?").Distinct().ToArray();
            if (g.Any(x => x is not ("authorization_code" or "refresh_token")) || !g.Contains("authorization_code")) { await JsonError(ctx, 400, "invalid_client_metadata", "grant_types nao suportados"); return; }
            grants = g;
        }
        if (root.TryGetProperty("response_types", out var rt) && !(rt.ValueKind == JsonValueKind.Array && rt.EnumerateArray().All(x => x.ValueKind == JsonValueKind.String && x.GetString() == "code")))
        { await JsonError(ctx, 400, "invalid_client_metadata", "so response_types=code"); return; }
        string name = "";
        if (root.TryGetProperty("client_name", out var nm))
        {
            if (nm.ValueKind != JsonValueKind.String) { await JsonError(ctx, 400, "invalid_client_metadata", "client_name invalido"); return; }
            name = nm.GetString()!.Trim();
            if (name.Length > 100 || name.Any(char.IsControl)) { await JsonError(ctx, 400, "invalid_client_metadata", "client_name invalido"); return; }
        }
        if (root.TryGetProperty("scope", out var sc) && (sc.ValueKind != JsonValueKind.String || sc.GetString()!.Split(' ', StringSplitOptions.RemoveEmptyEntries).Any(s => !SupportedScopes.Contains(s))))
        { await JsonError(ctx, 400, "invalid_client_metadata", "scope invalido"); return; }

        var ip = Ip(ctx);
        var (total, day, ipHour) = await store.DcrCountsAsync(ip, ct);
        if (ipHour >= dcr.MaxPerIpPerHour || day >= dcr.MaxPerDay || total >= dcr.MaxClients)
        {
            await store.AuditAsync("dcr_limite", null, null, ip, new { total, day, ip_hora = ipHour });
            ctx.Response.Headers.RetryAfter = "3600";
            await JsonError(ctx, 429, "too_many_requests"); return;
        }
        var clientId = "dcr_" + Tokens.B64Url(System.Security.Cryptography.RandomNumberGenerator.GetBytes(18));
        await store.UpsertClientAsync(new ClientRecord(clientId, "dcr", string.IsNullOrEmpty(name) ? null : name, uris.ToArray(), false, null, null), ip, null, ct);
        await store.AuditAsync("dcr_registado", clientId, null, ip, new { redirects = uris });
        NoStore(ctx);
        ctx.Response.StatusCode = 201;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["client_id"] = clientId, ["client_id_issued_at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["redirect_uris"] = uris,
            ["grant_types"] = grants, ["response_types"] = new[] { "code" }, ["token_endpoint_auth_method"] = "none",
            ["client_name"] = string.IsNullOrEmpty(name) ? null : name, ["scope"] = BrokerConfig.ScopeAccess + " " + BrokerConfig.ScopeOffline,
        }, JsonNoNulls));
    }
}
