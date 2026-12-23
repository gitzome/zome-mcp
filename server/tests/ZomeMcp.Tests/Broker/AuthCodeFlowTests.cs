using System.Net;
using ZomeMcp.Broker;

namespace ZomeMcp.Tests.Broker;

public sealed class FlowFixture : BrokerFactory { public FlowFixture() : base() { Boot(); } }

/// <summary>Fluxo OAuth completo por HTTP: metadados -> CIMD -> /authorize -> login (Entra FALSO) -> consentimento -> /token -> /mcp. Store em memoria, sem BD.</summary>
[Collection(Cols.Host)]
public class AuthCodeFlowTests : IClassFixture<FlowFixture>
{
    private readonly FlowFixture _f;
    public AuthCodeFlowTests(FlowFixture f)
    {
        _f = f;
        _f.Cimd.Serve(BrokerFactory.ChatGpt, FakeCimd.Fixture("chatgpt_client.json"));
        _f.Cimd.Serve(BrokerFactory.ClaudeCimd, FakeCimd.Fixture("claude_mcp_client.json"));
        _f.Access.Throw = false;
        _f.Access.Principals["ana@zome.pt"] = 1;
        _f.Store.Consents.Clear();
    }

    OAuthSim Chat() => new(_f);
    OAuthSim Claude() => new(_f) { ClientId = BrokerFactory.ClaudeCimd, Redirect = BrokerFactory.ClaudeRedirect };

    [Fact]
    public async Task Full_flow_with_cimd_chatgpt_ends_in_working_mcp_call_and_hides_microsoft_tokens()
    {
        // 1) metadados -> 2) CIMD (ChatGPT) -> 3) authorize -> 4) login falso -> 5) consentimento -> 6) token -> 7) /mcp
        var sim = Chat();
        var cb = await sim.LoginAsync();
        var (consent, final, _) = await sim.AfterLogin(cb);
        Assert.NotNull(consent);
        Assert.Contains("chatgpt.com", consent);                         // mostra o HOST do client_id
        Assert.DoesNotContain("ChatGPT", consent);                       // e nunca o client_name
        Assert.Null(final);
        var post = await sim.PostConsent(consent!);
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        var code = sim.CodeFrom(post.Headers.Location!);
        var tok = await OAuthSim.ParseTok(await sim.ExchangeRaw(code));
        Assert.StartsWith("zma_", tok.Access); Assert.StartsWith("zmr_", tok.Refresh);
        Assert.InRange(tok.ExpiresIn, 8 * 3600 - 10, 8 * 3600);
        Assert.Equal("mcp.access offline_access", tok.Scope);
        Assert.DoesNotContain("MSFT", tok.Raw);                          // nenhum token Microsoft chega ao cliente
        Assert.Equal(BrokerFactory.EntraSecret, _f.Entra.LastClientSecret);
        Assert.True(_f.Entra.LastHadVerifier);                           // PKCE tambem no lado Broker->Entra
        Assert.Equal(_f.PublicBase + "/oauth/callback", _f.Entra.LastRedirectUri);

        // o /mcp aceita o token e a identidade que chega ao executor e o email do login (claim preferred_username)
        var mcp = await OAuthSim.Mcp(_f, tok.Access);
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Equal("ana@zome.pt", _f.Executor.Last!.Email);

        // tokens guardados SO em hash
        Assert.False(_f.Store.HasTokenHash(System.Text.Encoding.UTF8.GetBytes(tok.Access)));
        Assert.True(_f.Store.HasTokenHash(Tokens.Hash(tok.Access)));
        Assert.True(_f.Store.HasTokenHash(Tokens.Hash(tok.Refresh)));
        Assert.DoesNotContain(tok.Access, string.Join(";", _f.Store.AuditLog.Select(a => a.Detalhe)));
        // o client_id e o redirect reais ficam em auditoria
        Assert.Contains(_f.Store.AuditLog, a => a.Tipo == "client_visto" && a.ClientId == BrokerFactory.ChatGpt && a.Detalhe.Contains("connector_platform_oauth_redirect"));
        Assert.DoesNotContain("MSFT", string.Join(";", _f.Logs.Lines));
    }

    [Fact]
    public async Task Full_flow_with_cimd_claude_and_second_user_without_changing_anything()
    {
        var tok = await Claude().FullAsync();
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, tok.Access)).StatusCode);
        // um 2.o utilizador (outro browser/oid/email) entra pelo mesmo caminho sem nenhuma accao do administrador
        var tok2 = await Claude().FullAsync(s => { s.Email = "bia@zome.pt"; });
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, tok2.Access)).StatusCode);
        Assert.Equal("bia@zome.pt", _f.Executor.Last!.Email);
    }

    [Fact]
    public async Task Consent_is_remembered_per_user_and_client()
    {
        await Chat().GetCodeAsync(s => { s.Email = "master@zome.pt"; });
        var s2 = Chat(); var cb = await s2.LoginAsync(s => { s.Email = "master@zome.pt"; });
        var (consent, final, _) = await s2.AfterLogin(cb);
        Assert.Null(consent); Assert.NotNull(final);                     // ja consentiu: vai directo ao code
        s2.CodeFrom(final!);
    }

    [Fact]
    public async Task Wrong_pkce_verifier_is_invalid_grant_and_the_code_is_burnt()
    {
        var sim = Chat();
        var code = await sim.GetCodeAsync();
        var r = await sim.ExchangeRaw(code, f => f["code_verifier"] = Tokens.B64Url(new byte[48]));
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(r));
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw(code)));   // nem com o verifier certo
    }

    [Fact]
    public async Task Missing_verifier_is_rejected()
    {
        var sim = Chat();
        var code = await sim.GetCodeAsync();
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw(code, f => f.Remove("code_verifier"))));
    }

    [Fact]
    public async Task Unregistered_redirect_uri_gets_a_400_page_and_never_a_redirect()
    {
        var sim = Chat();
        foreach (var bad in new[] { "https://evil.example/cb", "https://chatgpt.com/other", "https://chatgpt.com/connector_platform_oauth_redirect/", "http://localhost:1234/cb", "https://chatgpt.com.evil.example/connector_platform_oauth_redirect" })
        {
            sim.Redirect = bad;
            var r = await sim.Authorize();
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            Assert.Null(r.Headers.Location);
            Assert.Equal("text/html", r.Content.Headers.ContentType!.MediaType);
        }
    }

    [Fact]
    public async Task Wrong_resource_is_invalid_target_with_state_and_iss()
    {
        var sim = Chat(); sim.Resource = _f.PublicBase + "/outro";
        var r = await sim.Authorize();
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var q = System.Web.HttpUtility.ParseQueryString(r.Headers.Location!.Query);
        Assert.Equal("invalid_target", q["error"]); Assert.Equal(sim.State, q["state"]); Assert.Equal(_f.PublicBase, q["iss"]);
        Assert.StartsWith(BrokerFactory.ChatGptRedirect, r.Headers.Location.ToString());
    }

    [Theory]
    [InlineData("pkce_missing")] [InlineData("pkce_challenge_only")] [InlineData("plain")] [InlineData("response_type")] [InlineData("scope")] [InlineData("resource_two")]
    public async Task Every_authorization_error_response_carries_iss_and_state(string kind)
    {
        var sim = Chat();
        var r = await sim.Authorize(q =>
        {
            switch (kind)
            {
                case "pkce_missing": q.RemoveAll(x => x.Key.StartsWith("code_challenge")); break;                 // PKCE obrigatorio
                case "pkce_challenge_only": q.RemoveAll(x => x.Key == "code_challenge_method"); break;
                case "plain": q.RemoveAll(x => x.Key == "code_challenge_method"); q.Add(new("code_challenge_method", "plain")); break;
                case "response_type": q.RemoveAll(x => x.Key == "response_type"); q.Add(new("response_type", "token")); break;
                case "scope": q.RemoveAll(x => x.Key == "scope"); q.Add(new("scope", "mcp.access admin")); break;
                case "resource_two": q.Add(new("resource", _f.PublicBase + "/x")); break;
            }
        });
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var q2 = System.Web.HttpUtility.ParseQueryString(r.Headers.Location!.Query);
        Assert.NotNull(q2["error"]); Assert.Equal(sim.State, q2["state"]); Assert.Equal(_f.PublicBase, q2["iss"]);
        Assert.Null(q2["code"]);
    }

    [Fact]
    public async Task Code_reuse_is_rejected_and_revokes_the_tokens_already_issued()
    {
        var sim = Chat();
        var code = await sim.GetCodeAsync();
        var tok = await OAuthSim.ParseTok(await sim.ExchangeRaw(code));
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, tok.Access)).StatusCode);
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw(code)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, tok.Access)).StatusCode);       // o access emitido foi revogado
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw(tok.Refresh)));
        Assert.True(_f.Store.AuditCount("code_reutilizado") > 0);
    }

    [Fact]
    public async Task Token_request_with_other_redirect_uri_client_or_resource_is_refused()
    {
        var sim = Chat();
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw(await sim.GetCodeAsync(), f => f["redirect_uri"] = "https://chatgpt.com/connector/oauth/abc")));
        var sim2 = Chat();
        var other = Claude();
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim2.ExchangeRaw(await sim2.GetCodeAsync(), f => f["client_id"] = other.ClientId)));
        var sim3 = Chat();
        Assert.Equal("invalid_target", await OAuthSim.ErrorOf(await sim3.ExchangeRaw(await sim3.GetCodeAsync(), f => f["resource"] = _f.PublicBase + "/x")));
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw("zmc_inexistente")));
    }

    [Fact]
    public async Task Expired_code_is_refused()
    {
        var sim = Chat();
        var code = await sim.GetCodeAsync();
        _f.Store.ExpireToken(Tokens.Hash(code));
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.ExchangeRaw(code)));
    }

    [Fact]
    public async Task Refresh_rotates_and_reuse_of_the_old_refresh_revokes_the_whole_chain()
    {
        var sim = Chat();
        var t1 = await sim.FullAsync();
        var t2 = await OAuthSim.ParseTok(await sim.RefreshRaw(t1.Refresh));
        Assert.NotEqual(t1.Refresh, t2.Refresh); Assert.NotEqual(t1.Access, t2.Access);
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, t2.Access)).StatusCode);
        // o refresh anterior ja foi usado: reutilizacao
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw(t1.Refresh)));
        // ... e revoga toda a cadeia (o refresh novo e os access tokens)
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw(t2.Refresh)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t2.Access)).StatusCode);
        Assert.True(_f.Store.AuditCount("refresh_reutilizado") > 0);
    }

    [Fact]
    public async Task Refresh_for_another_client_or_garbage_is_invalid_grant()
    {
        var sim = Chat(); var t = await sim.FullAsync();
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await Claude().RefreshRaw(t.Refresh)));
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw("zmr_naoexiste")));
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw(t.Access)));
    }

    [Fact]
    public async Task Access_lost_in_the_database_takes_effect_on_refresh()
    {
        var sim = Chat(); var t = await sim.FullAsync(s => s.Email = "bia@zome.pt");
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);
        _f.Access.Principals.Remove("bia@zome.pt");          // acl.principal desativado/revogado
        try
        {
            Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await sim.RefreshRaw(t.Refresh)));
            Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);   // sessao revogada
            Assert.True(_f.Store.AuditCount("sessao_revogada_acesso") > 0);
        }
        finally { _f.Access.Principals["bia@zome.pt"] = 2; }
    }

    [Fact]
    public async Task Database_down_at_refresh_is_503_not_a_grant()
    {
        var sim = Chat(); var t = await sim.FullAsync();
        _f.Access.Throw = true;
        try
        {
            var r = await sim.RefreshRaw(t.Refresh);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.StatusCode);
        }
        finally { _f.Access.Throw = false; }
    }

    [Fact]
    public async Task Revocation_rfc7009_takes_effect_immediately()
    {
        var sim = Chat();
        var t = await sim.FullAsync();
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);
        var rv = await _f.Plain().PostAsync("/oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = t.Access }));
        Assert.Equal(HttpStatusCode.OK, rv.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);
        // revogar o refresh revoga a sessao inteira
        var t2 = await Chat().FullAsync();
        await _f.Plain().PostAsync("/oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = t2.Refresh }));
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t2.Access)).StatusCode);
        // revogar um token desconhecido tambem responde 200 (RFC 7009)
        Assert.Equal(HttpStatusCode.OK, (await _f.Plain().PostAsync("/oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "zma_x" }))).StatusCode);
    }

    [Fact]
    public async Task Expired_token_wrong_audience_expired_session_and_blocked_client_make_the_access_token_invalid()
    {
        var sim = Chat(); var t = await sim.FullAsync();
        _f.Store.ExpireToken(Tokens.Hash(t.Access));                                  // access expirado
        var r = await OAuthSim.Mcp(_f, t.Access);
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Contains("error=\"invalid_token\"", string.Join(" ", r.Headers.WwwAuthenticate.Select(x => x.ToString())));

        var t2 = await Chat().FullAsync();                                            // audience (resource) de outro recurso
        _f.Store.SetSessionResource(Tokens.Hash(t2.Access), "https://outro.example/mcp");
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t2.Access)).StatusCode);

        var s3 = Chat(); var t3 = await s3.FullAsync();                               // sessao expirada (limite absoluto)
        _f.Store.ExpireSessionOf(Tokens.Hash(t3.Access));
        Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t3.Access)).StatusCode);
        Assert.Equal("invalid_grant", await OAuthSim.ErrorOf(await s3.RefreshRaw(t3.Refresh)));

        var t4 = await Chat().FullAsync();                                            // cliente bloqueado
        _f.Store.BlockClient(BrokerFactory.ChatGpt);
        try
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await OAuthSim.Mcp(_f, t4.Access)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await Chat().Authorize()).StatusCode);
        }
        finally { _f.Store.BlockClient(BrokerFactory.ChatGpt, false); }
    }

    [Fact]
    public async Task Foreign_and_microsoft_tokens_never_authenticate()
    {
        var calls = _f.Executor.Calls;
        foreach (var t in new[] { "zma_naoexiste", "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJ4In0.sig", "MSFT-ACCESS-TOKEN-MUST-NEVER-LEAK", "" })
        {
            var r = await OAuthSim.Mcp(_f, string.IsNullOrEmpty(t) ? null : t);
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        }
        Assert.Equal(calls, _f.Executor.Calls);   // nunca chegou ao executor
    }

    [Fact]
    public async Task Consent_deny_csrf_and_open_redirect_are_handled()
    {
        var sim = Chat();
        var cb = await sim.LoginAsync(s => { s.Email = "bia@zome.pt"; });
        var (consent, _, _) = await sim.AfterLogin(cb);
        Assert.NotNull(consent);
        // CSRF: POST sem token antiforgery
        Assert.Equal(HttpStatusCode.BadRequest, (await sim.PostConsent(consent!, dropToken: true)).StatusCode);
        // open redirect: o POST traz um redirect_uri nao registado
        var evil = await sim.PostConsent(consent!, tweak: f => { f.RemoveAll(x => x.Key == "redirect_uri"); f.Add(new("redirect_uri", "https://evil.example/cb")); });
        Assert.Equal(HttpStatusCode.BadRequest, evil.StatusCode); Assert.Null(evil.Headers.Location);
        // negar: volta ao cliente com access_denied + state + iss
        var deny = await sim.PostConsent(consent!, "deny");
        Assert.Equal(HttpStatusCode.Redirect, deny.StatusCode);
        var q = System.Web.HttpUtility.ParseQueryString(deny.Headers.Location!.Query);
        Assert.Equal("access_denied", q["error"]); Assert.Equal(sim.State, q["state"]); Assert.Equal(_f.PublicBase, q["iss"]); Assert.Null(q["code"]);
        // o consentimento nao foi gravado: voltar a pedir
        var again = await sim.AfterLogin(new HttpResponseMessage(HttpStatusCode.Redirect) { Headers = { Location = new Uri(sim.AuthorizeUrl(), UriKind.Relative) } });
        Assert.NotNull(again.ConsentHtml);
    }

    [Fact]
    public async Task Consent_page_has_security_headers_and_form_action_for_the_redirect_origin()
    {
        var sim = Chat();
        var cb = await sim.LoginAsync(s => { s.Email = "bia@zome.pt"; });
        var (consent, _, last) = await sim.AfterLogin(cb);
        Assert.NotNull(consent);
        Assert.Equal("no-store", last.Headers.CacheControl!.ToString());
        Assert.Equal("DENY", last.Headers.GetValues("X-Frame-Options").Single());
        var csp = last.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("frame-ancestors 'none'", csp); Assert.Contains("form-action 'self' https://chatgpt.com", csp);
        Assert.DoesNotContain("<script", consent!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Broker_cookies_are_httponly_secure_and_lax_with_zome_names()
    {
        var sim = Chat();
        var r = await sim.Authorize();       // -> redirect ao Entra: cookies de correlacao/nonce
        var cookies = r.Headers.GetValues("Set-Cookie").ToList();
        Assert.NotEmpty(cookies);
        foreach (var c in cookies) { Assert.Contains("httponly", c, StringComparison.OrdinalIgnoreCase); Assert.Contains("secure", c, StringComparison.OrdinalIgnoreCase); Assert.Contains("samesite=lax", c, StringComparison.OrdinalIgnoreCase); }
        var cb = await sim.LoginAsync();
        Assert.Contains(cb.Headers.GetValues("Set-Cookie"), c => c.StartsWith("zome.sso=") && c.Contains("httponly", StringComparison.OrdinalIgnoreCase) && c.Contains("secure", StringComparison.OrdinalIgnoreCase) && c.Contains("samesite=lax", StringComparison.OrdinalIgnoreCase) && c.Contains("path=/oauth", StringComparison.OrdinalIgnoreCase));
        var (consent, _, last) = await sim.AfterLogin(cb);
        Assert.NotNull(consent);
        // o cookie antiforgery tem o nome zome.csrf (Strict)
        var csrf = last.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.ToList() : new List<string>();
        Assert.Contains(csrf, c => c.StartsWith("zome.csrf=") && c.Contains("samesite=strict", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task DataProtection_keys_go_to_the_store_never_to_disk()
    {
        await Chat().FullAsync(s => s.Email = "bia@zome.pt");
        Assert.NotEmpty(_f.Store.DpKeys);
    }

    [Fact]
    public async Task Logs_never_contain_tokens_codes_state_or_emails()
    {
        var sim = Chat();
        var code = await sim.GetCodeAsync(s => { s.Email = "ana@zome.pt"; });
        var t = await OAuthSim.ParseTok(await sim.ExchangeRaw(code));
        await OAuthSim.Mcp(_f, t.Access);
        await OAuthSim.Mcp(_f, "zma_invalido");
        var all = string.Join("\n", _f.Logs.Lines);
        foreach (var secret in new[] { code, t.Access, t.Refresh, sim.State, sim.Verifier, BrokerFactory.EntraSecret, "ana@zome.pt", "MSFT-" }) Assert.DoesNotContain(secret, all);
    }
}

/// <summary>Em Development com PublicBaseUrl http://localhost:&lt;porta&gt; o fluxo completo funciona (cookies sem Secure).</summary>
[Collection(Cols.Host)]
public class DevelopmentLocalhostTests
{
    [Fact]
    public async Task Full_flow_works_with_http_localhost_in_development()
    {
        using var f = new BrokerFactory(publicBase: "http://localhost:8088", environment: "Development");
        f.Boot();
        f.Cimd.Serve(BrokerFactory.ChatGpt, FakeCimd.Fixture("chatgpt_client.json"));
        var sim = new OAuthSim(f);
        var cb = await sim.LoginAsync();
        Assert.DoesNotContain(cb.Headers.GetValues("Set-Cookie"), c => c.Contains("secure", StringComparison.OrdinalIgnoreCase));
        var (consent, _, _) = await sim.AfterLogin(cb);
        var post = await sim.PostConsent(consent!);
        var tok = await OAuthSim.ParseTok(await sim.ExchangeRaw(sim.CodeFrom(post.Headers.Location!)));
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(f, tok.Access)).StatusCode);
        Assert.Equal("ana@zome.pt", f.Executor.Last!.Email);
    }
}
