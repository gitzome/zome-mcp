using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ZomeMcp.Broker;
using ZomeMcp.Broker.Cimd;
using ZomeMcp.Security;

namespace ZomeMcp.Tests.Broker;

public sealed class SecFixture : BrokerFactory { public SecFixture() : base() { Boot(); } }

/// <summary>Metadados, 401, recusas de login (tid/dominio/#EXT#/sem acesso), clientes fora da allowlist, DCR, limites, /admin intacto.</summary>
[Collection(Cols.Host)]
public class BrokerSecurityTests : IClassFixture<SecFixture>
{
    private readonly SecFixture _f;
    public BrokerSecurityTests(SecFixture f)
    {
        _f = f;
        _f.Cimd.Serve(BrokerFactory.ChatGpt, FakeCimd.Fixture("chatgpt_client.json"));
        _f.Cimd.Serve(BrokerFactory.ClaudeCimd, FakeCimd.Fixture("claude_mcp_client.json"));
        _f.Store.Consents.Clear();
    }
    OAuthSim Chat() => new(_f);

    static async Task<JsonElement> J(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement.Clone();

    [Fact]
    public async Task Metadata_issuer_equals_prm_and_all_required_fields_are_present()
    {
        var c = _f.Plain();
        var prm = await J(await c.GetAsync("/.well-known/oauth-protected-resource/mcp"));
        var prm2 = await J(await c.GetAsync("/.well-known/oauth-protected-resource"));
        var asm = await J(await c.GetAsync("/.well-known/oauth-authorization-server"));
        var oidc = await J(await c.GetAsync("/.well-known/openid-configuration"));
        Assert.Equal(_f.Resource, prm.GetProperty("resource").GetString());
        Assert.Equal(_f.Resource, prm2.GetProperty("resource").GetString());
        Assert.Equal(new[] { "mcp.access" }, prm.GetProperty("scopes_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
        var issuer = asm.GetProperty("issuer").GetString();
        Assert.Equal(_f.PublicBase, issuer);
        Assert.False(issuer!.EndsWith('/'));
        Assert.Equal(issuer, prm.GetProperty("authorization_servers")[0].GetString());     // issuer == PRM
        Assert.Equal(issuer, oidc.GetProperty("issuer").GetString());
        Assert.Equal(new[] { "none" }, asm.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
        Assert.Equal(new[] { "S256" }, asm.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
        Assert.True(asm.GetProperty("client_id_metadata_document_supported").GetBoolean());
        Assert.True(asm.GetProperty("authorization_response_iss_parameter_supported").GetBoolean());
        Assert.Equal(_f.PublicBase + "/oauth/register", asm.GetProperty("registration_endpoint").GetString());
        Assert.Equal(_f.PublicBase + "/oauth/token", asm.GetProperty("token_endpoint").GetString());
        Assert.Equal(_f.PublicBase + "/oauth/authorize", asm.GetProperty("authorization_endpoint").GetString());
        Assert.Equal(new[] { "mcp.access", "offline_access" }, asm.GetProperty("scopes_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
    }

    [Fact]
    public async Task Metadata_comes_from_configuration_not_from_the_request_host()
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/.well-known/oauth-authorization-server");
        req.Headers.Host = "evil.example"; req.Headers.Add("X-Forwarded-Host", "evil.example"); req.Headers.Add("X-Forwarded-Proto", "http");
        var asm = await J(await _f.Plain().SendAsync(req));
        Assert.Equal(_f.PublicBase, asm.GetProperty("issuer").GetString());
        Assert.DoesNotContain("evil.example", asm.ToString());
    }

    [Fact]
    public async Task Unauthenticated_mcp_returns_401_with_www_authenticate_pointing_at_the_broker_prm()
    {
        var r = await OAuthSim.Mcp(_f, null);
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        var h = string.Join(" ", r.Headers.WwwAuthenticate.Select(x => x.ToString()));
        Assert.Contains("Bearer", h);
        Assert.Contains($"resource_metadata=\"{_f.PublicBase}/.well-known/oauth-protected-resource/mcp\"", h);
        Assert.Contains("scope=\"mcp.access\"", h);
        // o URL anunciado existe mesmo e aponta para este servidor como Authorization Server
        var prm = await J(await _f.Plain().GetAsync("/.well-known/oauth-protected-resource/mcp"));
        Assert.Equal(_f.PublicBase, prm.GetProperty("authorization_servers")[0].GetString());
    }

    [Theory]
    [InlineData("tid")] [InlineData("domain")] [InlineData("ext")] [InlineData("upn_domain")] [InlineData("case_domain")] [InlineData("aud")]
    [InlineData("issuer")] [InlineData("badsig")] [InlineData("expired")] [InlineData("noemail")] [InlineData("nooid")] [InlineData("ver1")] [InlineData("nonce")] [InlineData("alg_hs256")]
    public async Task Entra_login_is_refused_for_bad_identities_and_creates_nothing(string kind)
    {
        var before = _f.Store.SessionCount;
        var cb = await Chat().LoginAsync(s =>
        {
            switch (kind)
            {
                case "tid": s.Tid = Guid.NewGuid().ToString(); break;
                case "domain": s.Email = "ana@gmail.com"; break;                          // dominio errado
                case "ext": s.Email = "ana_zome.pt#EXT#@x.onmicrosoft.com"; break;
                case "upn_domain": s.Email = "ana@zome.pt"; s.Upn = "ana@outro.pt"; break;
                case "case_domain": s.Email = "ana@zome.pt.evil.com"; break;
                case "aud": s.Audience = "99999999-9999-9999-9999-999999999999"; break;
                case "issuer": s.Issuer = "https://sts.windows.net/" + BrokerFactory.Tenant + "/"; break;
                case "badsig": s.SignWith = _f.Entra.OtherKey; break;
                case "expired": s.Expires = DateTime.UtcNow.AddMinutes(-10); s.NotBefore = DateTime.UtcNow.AddMinutes(-20); break;
                case "noemail": s.Email = null; break;
                case "nooid": s.OmitOid = true; break;
                case "ver1": s.Ver = "1.0"; break;
                case "nonce": s.NonceOverride = "outro"; break;
                case "alg_hs256": s.Alg = "HS256"; break;
            }
        });
        Assert.NotEqual(HttpStatusCode.Redirect, cb.StatusCode);
        Assert.True((int)cb.StatusCode is 400 or 403, $"status {(int)cb.StatusCode}");
        Assert.DoesNotContain("MSFT", await cb.Content.ReadAsStringAsync());
        Assert.Null(cb.Headers.Location);
        Assert.Equal(before, _f.Store.SessionCount);                                      // nada criado
    }

    [Theory]
    [InlineData("inativo@zome.pt")] [InlineData("revogado@zome.pt")] [InlineData("desconhecido-xyz@zome.pt")]
    public async Task User_without_access_gets_403_and_no_session_is_created(string email)
    {
        var sess = _f.Store.SessionCount;
        var cb = await Chat().LoginAsync(s => s.Email = email);
        Assert.Equal(HttpStatusCode.Forbidden, cb.StatusCode);
        Assert.Null(cb.Headers.Location);
        Assert.Equal(sess, _f.Store.SessionCount);
        Assert.Contains("zome.pt", await cb.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Database_down_during_login_is_503_and_fail_closed()
    {
        _f.Access.Throw = true;
        try { Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Chat().LoginAsync()).StatusCode); }
        finally { _f.Access.Throw = false; }
    }

    [Fact]
    public async Task Another_email_domain_can_be_configured_and_only_the_exact_one_is_accepted()
    {
        using var f = new BrokerFactory(domain: "outra.pt");
        f.Boot();
        f.Cimd.Serve(BrokerFactory.ChatGpt, FakeCimd.Fixture("chatgpt_client.json"));
        f.Access.Principals["x@outra.pt"] = 9;
        var ok = await new OAuthSim(f).FullAsync(s => s.Email = "x@outra.pt");
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(f, ok.Access)).StatusCode);
        foreach (var bad in new[] { "ana@zome.pt", "x@outra.pt.evil.com", "x@sub.outra.pt", "x@outra.pt@evil.com" })
        {
            var cb = await new OAuthSim(f).LoginAsync(s => s.Email = bad);
            Assert.True(cb.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.BadRequest, bad);
        }
    }

    // ---- clientes ----
    [Theory]
    [InlineData("https://evil.example/client.json")] [InlineData("https://chatgpt.com.evil.example/c.json")] [InlineData("http://chatgpt.com/c.json")]
    [InlineData("https://127.0.0.1/c.json")] [InlineData("https://user@chatgpt.com/c.json")] [InlineData("https://chatgpt.com/c.json#frag")]
    [InlineData("urn:foo")] [InlineData("https://claude.ai/")] [InlineData("https://chatgpt.com:444/c.json")]
    public async Task Client_ids_outside_the_allowlist_or_malformed_are_refused_without_any_fetch(string clientId)
    {
        var calls = _f.Cimd.Calls;
        var sim = Chat(); sim.ClientId = clientId;
        var r = await sim.Authorize();
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Null(r.Headers.Location);
        Assert.Equal(calls, _f.Cimd.Calls);
    }

    [Fact]
    public async Task Cimd_document_with_wrong_client_id_or_secret_auth_or_bad_redirect_is_refused()
    {
        var n = 0;
        string Doc(string cid, string redirect, string auth = "none") => JsonSerializer.Serialize(new { client_id = cid, client_name = "x", redirect_uris = new[] { redirect }, token_endpoint_auth_method = auth });
        var cases = new[]
        {
            Doc("https://chatgpt.com/other.json", BrokerFactory.ChatGptRedirect),
            Doc("@U", "http://localhost:3000/cb"),
            Doc("@U", "https://evil.example/cb"),
            Doc("@U", BrokerFactory.ChatGptRedirect, "client_secret_basic"),
            Doc("@U", BrokerFactory.ChatGptRedirect, "client_secret_post"),
            "{not json", "[]",
        };
        foreach (var body in cases)
        {
            var url = $"https://chatgpt.com/oauth/bad{n++}-{Guid.NewGuid():N}.json";
            _f.Cimd.Serve(url, Encoding.UTF8.GetBytes(body.Replace("@U", url)));
            var sim = Chat(); sim.ClientId = url;
            Assert.Equal(HttpStatusCode.BadRequest, (await sim.Authorize()).StatusCode);
        }
    }

    [Fact]
    public async Task Cimd_private_key_jwt_is_treated_as_public_client_for_allowlisted_hosts()
    {
        var url = "https://chatgpt.com/oauth/pkjwt.json";
        _f.Cimd.Serve(url, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { client_id = url, client_name = "p", redirect_uris = new[] { BrokerFactory.ChatGptRedirect }, token_endpoint_auth_method = "private_key_jwt" })));
        var sim = Chat(); sim.ClientId = url;
        var t = await sim.FullAsync(s => s.Email = "master@zome.pt");
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);
    }

    [Fact]
    public async Task Cimd_fetch_failure_is_a_clean_error_and_never_a_redirect()
    {
        var sim = Chat(); sim.ClientId = "https://chatgpt.com/oauth/nao-existe.json";
        var r = await sim.Authorize();
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode); Assert.Null(r.Headers.Location);
    }

    [Fact]
    public async Task Cimd_document_is_cached_and_not_refetched_on_every_request()
    {
        var sim = Chat();
        await sim.Authorize();
        var calls = _f.Cimd.Calls;
        await sim.Authorize(); await sim.Authorize();
        Assert.Equal(calls, _f.Cimd.Calls);
    }

    // ---- DCR ----
    static StringContent Json(object o) => new(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json");

    [Fact]
    public async Task Dcr_registers_only_allowlisted_redirects_and_public_clients_and_the_flow_works()
    {
        var c = _f.Plain();
        var ok = await c.PostAsync("/oauth/register", Json(new { client_name = "Claude", redirect_uris = new[] { BrokerFactory.ClaudeRedirect }, token_endpoint_auth_method = "none", grant_types = new[] { "authorization_code", "refresh_token" }, response_types = new[] { "code" } }));
        Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        var j = await J(ok);
        var cid = j.GetProperty("client_id").GetString()!;
        Assert.StartsWith("dcr_", cid);
        Assert.False(j.TryGetProperty("client_secret", out _));
        var sim = Chat(); sim.ClientId = cid; sim.Redirect = BrokerFactory.ClaudeRedirect;
        var t = await sim.FullAsync(s => s.Email = "master@zome.pt");
        Assert.Equal(HttpStatusCode.OK, (await OAuthSim.Mcp(_f, t.Access)).StatusCode);
        foreach (var bad in new object[]
        {
            new { redirect_uris = new[] { "https://evil.example/cb" } },
            new { redirect_uris = new[] { "http://localhost:8080/cb" } },
            new { redirect_uris = new[] { "https://claude.ai.evil.example/api/mcp/auth_callback" } },
            new { redirect_uris = new[] { BrokerFactory.ClaudeRedirect }, token_endpoint_auth_method = "client_secret_basic" },
            new { redirect_uris = new[] { BrokerFactory.ClaudeRedirect }, grant_types = new[] { "client_credentials" } },
            new { redirect_uris = Array.Empty<string>() },
            new { client_name = "sem redirects" },
        })
            Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync("/oauth/register", Json(bad))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync("/oauth/register", new StringContent("{x", Encoding.UTF8, "application/json"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync("/oauth/register", new StringContent("a=b", Encoding.UTF8, "application/x-www-form-urlencoded"))).StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await c.PostAsync("/oauth/register", new StringContent("{\"x\":\"" + new string('a', 9000) + "\"}", Encoding.UTF8, "application/json"))).StatusCode);
    }

    [Fact]
    public async Task Dcr_limit_per_ip_returns_429()
    {
        using var f = new BrokerFactory(new() { ["ZOME__Broker__Dcr__MaxPerIpPerHour"] = "3" });
        f.Boot();
        var c = f.Plain(); var codes = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++) codes.Add((await c.PostAsync("/oauth/register", Json(new { redirect_uris = new[] { BrokerFactory.ClaudeRedirect } }))).StatusCode);
        Assert.Equal(3, codes.Count(x => x == HttpStatusCode.Created));
        Assert.Equal(2, codes.Count(x => x == HttpStatusCode.TooManyRequests));
    }

    [Fact]
    public async Task Unknown_dcr_client_is_refused_at_authorize()
    {
        var sim = Chat(); sim.ClientId = "dcr_naoexiste";
        Assert.Equal(HttpStatusCode.BadRequest, (await sim.Authorize()).StatusCode);
    }

    // ---- limites ----
    [Fact]
    public async Task Rate_limit_on_token_authorize_and_metadata_returns_429()
    {
        using var f = new BrokerFactory(new() { ["ZOME__Broker__RateLimit__TokenPerMinute"] = "3", ["ZOME__Broker__RateLimit__AuthorizePerMinute"] = "3", ["ZOME__Broker__RateLimit__MetadataPerMinute"] = "3" });
        f.Boot();
        var c = f.Plain();
        var tok = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++) tok.Add((await c.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "authorization_code" }))).StatusCode);
        Assert.Contains(HttpStatusCode.TooManyRequests, tok);
        var au = new List<HttpResponseMessage>();
        for (var i = 0; i < 6; i++) au.Add(await c.GetAsync("/oauth/authorize?client_id=x"));
        Assert.Contains(au, r => r.StatusCode == HttpStatusCode.TooManyRequests);
        var md = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++) md.Add((await c.GetAsync("/.well-known/oauth-authorization-server")).StatusCode);
        Assert.Contains(HttpStatusCode.TooManyRequests, md);
        var last = await c.GetAsync("/.well-known/oauth-authorization-server");
        Assert.Equal(60, last.Headers.RetryAfter!.Delta!.Value.TotalSeconds);
    }

    [Fact]
    public async Task Rate_limit_is_per_real_client_ip_behind_a_trusted_proxy()
    {
        using var f = new BrokerFactory(new() { ["ZOME__KnownProxies__0"] = "127.0.0.1", ["ZOME__Broker__RateLimit__TokenPerMinute"] = "3" });
        f.Boot();
        async Task<HttpStatusCode> Post(string ip)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/oauth/token") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "password" }) };
            req.Headers.Add("X-Forwarded-For", ip); req.Headers.Add("X-Forwarded-Proto", "https");
            return (await f.Plain().SendAsync(req)).StatusCode;
        }
        var a = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++) a.Add(await Post("203.0.113.7"));
        Assert.Contains(HttpStatusCode.TooManyRequests, a);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await Post("203.0.113.8"));       // outro cliente real: nao afectado
    }

    [Fact]
    public async Task Admin_is_not_affected_by_the_broker_limits()
    {
        using var f = new BrokerFactory(new()
        {
            ["ZOME__Admin__Enabled"] = "true",
            ["ZOME__Admin__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=adm;Password=x;Connect Timeout=1",
            ["ZOME__Admin__RequireAuthentication"] = "true", ["ZOME__Admin__TenantId"] = "11111111-1111-1111-1111-111111111111",
            ["ZOME__Admin__ClientId"] = "22222222-2222-2222-2222-222222222222", ["ZOME__Admin__ClientSecret"] = "s", ["ZOME__Admin__Admins"] = "a@zome.pt",
            ["ZOME__Broker__RateLimit__MetadataPerMinute"] = "2", ["ZOME__Broker__RateLimit__AuthorizePerMinute"] = "2", ["ZOME__Broker__RateLimit__TokenPerMinute"] = "2",
        });
        f.Boot();
        for (var i = 0; i < 12; i++)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, "/admin/api/whoami");
            req.Headers.Add("X-Test-Ip", "10.1.1.1");
            Assert.Equal(HttpStatusCode.Unauthorized, (await f.Plain().SendAsync(req)).StatusCode);   // nunca 429: limites do broker so em /oauth e /.well-known
        }
        // com SSO nao ha restricao por rede: de fora tambem so se entra com sessao
        var ext = new HttpRequestMessage(HttpMethod.Get, "/admin/api/whoami"); ext.Headers.Add("X-Test-Ip", "8.8.8.8");
        Assert.Equal(HttpStatusCode.Unauthorized, (await f.Plain().SendAsync(ext)).StatusCode);
    }

    [Fact]
    public async Task Token_endpoint_rejects_get_unknown_grants_and_oversized_bodies()
    {
        var c = _f.Plain();
        Assert.True((int)(await c.GetAsync("/oauth/token")).StatusCode is 405 or 404);
        var r = await c.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "password", ["username"] = "x" }));
        Assert.Equal("unsupported_grant_type", await OAuthSim.ErrorOf(r));
        Assert.Contains("no-store", r.Headers.CacheControl!.ToString());
        var big = await c.PostAsync("/oauth/token", new StringContent("grant_type=authorization_code&code=" + new string('a', 20000), Encoding.UTF8, "application/x-www-form-urlencoded"));
        Assert.True((int)big.StatusCode >= 400);   // o tecto de 16 KB (Kestrel MaxRequestBodySize) nao e imposto pelo TestServer; aqui so se garante que nunca e aceite
    }
}

/// <summary>Unitarios do guarda SSRF e do fetcher CIMD (sem rede, sem BD).</summary>
public class SsrfTests
{
    class Res : IHostResolver { public Func<string, IPAddress[]> F = _ => new[] { IPAddress.Parse("93.184.216.34") }; public int Calls; public Task<IPAddress[]> ResolveAsync(string h, CancellationToken ct) { Calls++; return Task.FromResult(F(h)); } }

    [Theory]
    [InlineData("127.0.0.1")] [InlineData("10.1.2.3")] [InlineData("172.16.0.1")] [InlineData("192.168.1.1")] [InlineData("169.254.169.254")] [InlineData("0.0.0.0")]
    [InlineData("100.64.0.1")] [InlineData("224.0.0.1")] [InlineData("255.255.255.255")] [InlineData("::1")] [InlineData("::")] [InlineData("fe80::1")] [InlineData("fc00::1")] [InlineData("fd00::1")]
    [InlineData("::ffff:127.0.0.1")] [InlineData("::ffff:169.254.169.254")] [InlineData("::ffff:10.0.0.1")] [InlineData("192.0.0.1")] [InlineData("198.18.0.1")] [InlineData("2001:db8::1")]
    public void Special_use_addresses_are_blocked(string ip) => Assert.True(SsrfGuard.IsSpecialUse(IPAddress.Parse(ip)), ip);

    [Theory]
    [InlineData("93.184.216.34")] [InlineData("8.8.8.8")] [InlineData("2606:4700:4700::1111")]
    public void Public_addresses_are_allowed(string ip) => Assert.False(SsrfGuard.IsSpecialUse(IPAddress.Parse(ip)), ip);

    [Theory]
    [InlineData("https://chatgpt.com/a.json", true)] [InlineData("http://chatgpt.com/a.json", false)] [InlineData("https://chatgpt.com", false)] [InlineData("https://127.0.0.1/a", false)]
    [InlineData("https://[::1]/a", false)] [InlineData("https://u:p@chatgpt.com/a", false)] [InlineData("https://chatgpt.com/a#f", false)] [InlineData("https://chatgpt.com/../a", false)]
    [InlineData("", false)]
    public void Client_id_url_validation(string url, bool ok) => Assert.Equal(ok, SsrfGuard.TryValidateClientIdUrl(url, out _, out _));

    [Fact]
    public async Task Connect_blocks_private_resolution_and_any_bad_address_in_a_set()
    {
        var r = new Res { F = _ => new[] { IPAddress.Parse("10.0.0.5") } };
        await Assert.ThrowsAsync<SsrfBlockedException>(async () => await SsrfConnect.ConnectAsync(r, new DnsEndPoint("a.example", 443), default));
        r.F = _ => new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Parse("169.254.169.254") };      // basta UM endereco mau
        await Assert.ThrowsAsync<SsrfBlockedException>(async () => await SsrfConnect.ConnectAsync(r, new DnsEndPoint("a.example", 443), default));
        await Assert.ThrowsAsync<SsrfBlockedException>(async () => await SsrfConnect.ConnectAsync(r, new DnsEndPoint("169.254.169.254", 80), default));
        Assert.Equal(2, r.Calls);                                                                       // literais nem sequer vao ao DNS
    }

    static BrokerConfig Cfg(int max = 10240, int timeout = 3)
    {
        var o = new BrokerOptions(); o.Cimd.MaxBytes = max; o.Cimd.TimeoutSeconds = timeout;
        return new BrokerConfig(o, new EntraBrokerOptions(), "https://mcp.test", "/mcp");
    }
    class Stub : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> F = _ => new(HttpStatusCode.OK);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) => Task.FromResult(F(r));
    }
    static HttpResponseMessage Ok(string body, string ct = "application/json") => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, ct) };
    static CimdFetcher Fx(Stub s) => new(Cfg(), new Res(), () => s);

    [Fact]
    public async Task Fetcher_enforces_status_content_type_size_redirects_and_http()
    {
        var u = new Uri("https://chatgpt.com/a.json");
        Assert.True((await Fx(new Stub { F = _ => Ok("{}") }).FetchAsync(u, default)).Ok);
        Assert.False((await Fx(new Stub { F = _ => Ok("{}", "text/html") }).FetchAsync(u, default)).Ok);
        Assert.False((await Fx(new Stub { F = _ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("http://169.254.169.254/") } } }).FetchAsync(u, default)).Ok);
        Assert.False((await Fx(new Stub { F = _ => new HttpResponseMessage(HttpStatusCode.NotFound) }).FetchAsync(u, default)).Ok);
        Assert.False((await Fx(new Stub { F = _ => Ok(new string('a', 20000)) }).FetchAsync(u, default)).Ok);
        var chunk = new Stub { F = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new InfiniteStream()) { Headers = { ContentType = new("application/json") } } } };   // sem Content-Length
        Assert.False((await Fx(chunk).FetchAsync(u, default)).Ok);
        Assert.False((await Fx(new Stub()).FetchAsync(new Uri("http://chatgpt.com/a.json"), default)).Ok);
        Assert.True((await Fx(new Stub { F = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) }).FetchAsync(u, default)).Transient);
    }
    sealed class InfiniteStream : Stream
    {
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false; public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override int Read(byte[] b, int o, int c) { Array.Fill(b, (byte)'a', o, c); return c; }
        public override void Flush() { } public override long Seek(long o, SeekOrigin s) => 0; public override void SetLength(long v) { } public override void Write(byte[] b, int o, int c) { }
    }

    [Fact]
    public async Task Real_fetcher_never_connects_to_loopback_even_when_a_server_listens_there()
    {
        var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
        try
        {
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            var f = new CimdFetcher(Cfg(), new SystemHostResolver());
            var r = await f.FetchAsync(new Uri($"https://localhost:{port}/a.json"), default);
            Assert.False(r.Ok);
            Assert.False(l.Pending());                                                                  // nem uma ligacao chegou ao socket
        }
        finally { l.Stop(); }
    }
}

/// <summary>Tokens opacos, PKCE e politica de confianca (unitarios).</summary>
public class TokensAndTrustTests
{
    [Fact]
    public void Tokens_have_prefix_entropy_and_hash()
    {
        var a = Tokens.New(Tokens.AccessPrefix); var b = Tokens.New(Tokens.AccessPrefix);
        Assert.StartsWith("zma_", a); Assert.NotEqual(a, b); Assert.True(a.Length >= 47);
        Assert.Equal(32, Tokens.Hash(a).Length);
        Assert.StartsWith("zmr_", Tokens.New(Tokens.RefreshPrefix)); Assert.StartsWith("zmc_", Tokens.New(Tokens.CodePrefix));
    }

    [Fact]
    public void Pkce_s256_rfc7636_vector_and_negatives()
    {
        const string v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        Assert.True(Tokens.VerifyPkce(v, c));
        Assert.False(Tokens.VerifyPkce(v + "x", c)); Assert.False(Tokens.VerifyPkce("curto", c)); Assert.False(Tokens.VerifyPkce(null, c));
        Assert.True(Tokens.IsValidChallenge(c)); Assert.False(Tokens.IsValidChallenge("x")); Assert.False(Tokens.IsValidChallenge(null));
    }

    private static ClientTrust Trust(Action<TrustOptions>? t = null)
    {
        var o = new BrokerOptions(); t?.Invoke(o.Trust);
        return new ClientTrust(new BrokerConfig(o, new EntraBrokerOptions(), "https://mcp.test", "/mcp"));
    }

    [Theory]
    [InlineData("https://claude.ai/api/mcp/auth_callback", true)] [InlineData("https://chatgpt.com/connector_platform_oauth_redirect", true)] [InlineData("https://chatgpt.com/connector/oauth/abc123", true)]
    [InlineData("https://chatgpt.com/other", false)] [InlineData("http://claude.ai/api/mcp/auth_callback", false)] [InlineData("https://claude.ai:444/api/mcp/auth_callback", false)]
    [InlineData("https://claude.ai.evil.example/api/mcp/auth_callback", false)] [InlineData("https://127.0.0.1/api/mcp/auth_callback", false)] [InlineData("http://localhost:3000/cb", false)]
    [InlineData("https://u@claude.ai/api/mcp/auth_callback", false)] [InlineData("https://claude.ai/api/mcp/auth_callback#x", false)]
    public void Redirect_policy(string uri, bool ok) => Assert.Equal(ok, Trust().RedirectAllowed(uri, out _));
}

/// <summary>Validacao no arranque: configuracao insegura = o servidor nao arranca.</summary>
public class BrokerStartupValidationTests
{
    static (ZomeOptions, EntraBrokerOptions) Ok()
    {
        var x = new ZomeOptions { ConnectionString = "Server=a;Database=mcp;User Id=ro;Password=p", SessionSecret = new string('s', 40) };
        x.Broker.Enabled = true; x.Broker.ConnectionString = "Server=a;Database=mcp;User Id=oauth;Password=p";
        x.Mcp.PublicBaseUrl = "https://mcp.exemplo.pt"; x.Mcp.RequireAuthentication = true;
        return (x, new EntraBrokerOptions { TenantId = BrokerFactory.Tenant, ClientId = BrokerFactory.EntraClientId, ClientSecret = "s" });
    }
    static List<string> All(ZomeOptions x, EntraBrokerOptions e, bool dev) { var l = StartupChecks.Validate(x, dev).ToList(); l.AddRange(StartupChecks.ValidateBroker(x, e, dev)); return l; }

    [Fact] public void Valid_configuration_has_no_errors() { var (x, e) = Ok(); Assert.Empty(All(x, e, false)); }
    [Fact] public void Disabled_broker_is_not_validated() { var (x, e) = Ok(); x.Broker.Enabled = false; x.EntraId.Enabled = true; x.EntraId.TenantId = e.TenantId; x.EntraId.ClientId = e.ClientId; e.ClientSecret = ""; Assert.Empty(All(x, e, false)); }
    [Fact] public void Neither_entra_nor_broker_is_refused_when_authentication_is_required() { var (x, e) = Ok(); x.Broker.Enabled = false; Assert.NotEmpty(All(x, e, false)); }
    [Fact] public void Tenant_has_no_default_and_is_required() { Assert.Equal("", new EntraBrokerOptions().TenantId); var (x, e) = Ok(); e.TenantId = ""; Assert.Contains(All(x, e, false), m => m.Contains("TenantId")); }
    [Fact] public void Default_email_domain_is_zome_pt() => Assert.Equal("zome.pt", new EntraBrokerOptions().AllowedEmailDomain);
    [Fact] public void Missing_secret_or_client_id_or_bad_tenant() { var (x, e) = Ok(); e.ClientSecret = ""; e.ClientId = "x"; e.TenantId = "y"; Assert.True(BrokerSetup.Validate(x, e, false).Count >= 3); }
    [Fact] public void Broker_connection_must_differ_from_read_and_admin()
    {
        var (x, e) = Ok(); x.Broker.ConnectionString = x.ConnectionString; Assert.NotEmpty(BrokerSetup.Validate(x, e, false));
        x.Broker.ConnectionString = "Server=a;User Id=oauth"; x.Admin.ConnectionString = x.Broker.ConnectionString; Assert.NotEmpty(BrokerSetup.Validate(x, e, false));
        x.Broker.ConnectionString = ""; Assert.NotEmpty(BrokerSetup.Validate(x, e, false));
    }
    [Fact] public void Http_public_url_only_in_development_and_only_loopback()
    {
        var (x, e) = Ok(); x.Mcp.PublicBaseUrl = "http://localhost:8088"; Assert.NotEmpty(All(x, e, false)); Assert.Empty(All(x, e, true));
        x.Mcp.PublicBaseUrl = "http://mcp.exemplo.pt"; Assert.NotEmpty(All(x, e, true));
    }
    [Theory] [InlineData("https://mcp.exemplo.pt/mcp")] [InlineData("https://mcp.exemplo.pt?x=1")] [InlineData("mcp.exemplo.pt")] [InlineData("")]
    public void Public_url_must_be_origin_only(string u) { var (x, e) = Ok(); x.Mcp.PublicBaseUrl = u; Assert.NotEmpty(BrokerSetup.Validate(x, e, false)); }
    [Fact] public void Exclusive_with_entra_direct_and_requires_authentication_and_domain_without_at()
    {
        var (x, e) = Ok(); x.EntraId.Enabled = true; Assert.NotEmpty(BrokerSetup.Validate(x, e, false)); x.EntraId.Enabled = false;
        x.Mcp.RequireAuthentication = false; Assert.NotEmpty(BrokerSetup.Validate(x, e, false)); x.Mcp.RequireAuthentication = true;
        e.AllowedEmailDomain = "@zome.pt"; Assert.NotEmpty(BrokerSetup.Validate(x, e, false));
    }

    [Fact]
    public void Defaults_are_secure_and_broker_is_off_by_default()
    {
        var x = new ZomeOptions();
        Assert.False(x.Broker.Enabled); Assert.False(x.Broker.Trust.AllowUnknownClients); Assert.True(x.RequireUnprivilegedRole);
        Assert.Equal(new[] { "claude.ai", "claude.com", "chatgpt.com" }, x.Broker.Trust.AllowedRedirectHosts);
    }
}
