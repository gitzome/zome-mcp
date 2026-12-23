using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ZomeMcp.Admin;
using ZomeMcp.Security;

namespace ZomeMcp.Tests;

public sealed class FakeAdminStore : IAdminStore
{
    public List<string> Calls { get; } = new();
    public Exception? Throw { get; set; }
    private static readonly Dictionary<string, object?> Row = new() { ["principal_id"] = 1, ["email"] = "a@zome.pt", ["nome"] = "Ana" };
    public Task<AdminPage> ListAccessAsync(string? q, string filtro, int? hub, int skip, int take, CancellationToken ct) { Calls.Add($"list:{filtro}:{hub}"); return Task.FromResult(new AdminPage(1, new[] { Row })); }
    public int DocVersao { get; set; } = 3;
    public Task<IReadOnlyList<Dictionary<string, object?>>> DocsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(new[] { new Dictionary<string, object?> { ["slug"] = "business_rules" } });
    public Task<Dictionary<string, object?>?> DocAsync(string slug, CancellationToken ct) => Task.FromResult<Dictionary<string, object?>?>(new Dictionary<string, object?> { ["slug"] = slug, ["conteudo"] = "texto", ["versao"] = DocVersao });
    public Task<IReadOnlyList<Dictionary<string, object?>>> DocHistoryAsync(string slug, int top, CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(Array.Empty<Dictionary<string, object?>>());
    public Task<Dictionary<string, object?>?> DocVersionAsync(string slug, int versao, CancellationToken ct) => Task.FromResult<Dictionary<string, object?>?>(versao == 1 ? new Dictionary<string, object?> { ["versao"] = 1, ["conteudo"] = "v1" } : null);
    public Task<int> SaveDocAsync(string slug, string conteudo, int versaoEsperada, string? nota, string by, CancellationToken ct) { if (Throw != null) throw Throw; Calls.Add($"doc:{slug}:{versaoEsperada}:{conteudo.Length}:by={by}"); return Task.FromResult(versaoEsperada + 1); }
    public Task<Dictionary<string, object?>> SummaryAsync(CancellationToken ct) => Task.FromResult(new Dictionary<string, object?> { ["total"] = 3, ["masters"] = 1 });
    public Task<IReadOnlyList<Dictionary<string, object?>>> ListGrantsAsync(int p, CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(new[] { Row });
    public Task<IReadOnlyList<Dictionary<string, object?>>> OptionsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(new[] { Row });
    public Task<int> AddGrantAsync(GrantRequest r, string by, CancellationToken ct) { if (Throw != null) throw Throw; Calls.Add($"add:{r.PrincipalId}:{r.Nivel}:{r.Valor}:by={by}"); return Task.FromResult(7); }
    public Task RevokeGrantAsync(int id, string by, CancellationToken ct) { Calls.Add($"revoke:{id}:by={by}"); return Task.CompletedTask; }
    public Task SetPrincipalRevokedAsync(int id, bool rev, string? note, string by, CancellationToken ct) { Calls.Add($"block:{id}:{rev}:by={by}"); return Task.CompletedTask; }
    public Task<IReadOnlyList<Dictionary<string, object?>>> ChangesAsync(int t, CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(Array.Empty<Dictionary<string, object?>>());
    public Task<IReadOnlyList<Dictionary<string, object?>>> EtlLogAsync(int t, CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(Array.Empty<Dictionary<string, object?>>());
    public Task<IReadOnlyList<Dictionary<string, object?>>> QueryLogAsync(int t, CancellationToken ct) => Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>(Array.Empty<Dictionary<string, object?>>());
}

/// <summary>Host de teste: Development, sem Entra, /admin ligado (ou nao), BD substituida por FakeAdminStore. O IP do cliente vem do cabecalho X-Test-Ip.</summary>
public sealed class AdminFactory : WebApplicationFactory<Program>
{
    public FakeAdminStore Store { get; } = new();
    private readonly bool _adminEnabled;
    private readonly Dictionary<string, string?> _saved = new();
    public AdminFactory() : this(true) { }
    public static AdminFactory Create(bool adminEnabled) => new(adminEnabled);
    private AdminFactory(bool adminEnabled)
    {
        _adminEnabled = adminEnabled;
        var env = new Dictionary<string, string>
        {
            ["ZOME__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=x;Password=x;Connect Timeout=1",
            ["ZOME__SessionSecret"] = new string('s', 40),
            ["ZOME__RequireUnprivilegedRole"] = "false",
            ["ZOME__Mcp__RequireAuthentication"] = "false",
            ["ZOME__DevEmail"] = "teste@zome.pt",
            ["ZOME__Admin__Enabled"] = adminEnabled ? "true" : "false",
            ["ZOME__Admin__ConnectionString"] = "Server=127.0.0.1,1;Database=mcp;User Id=adm;Password=x;Connect Timeout=1",
        };
        foreach (var (k, v) in env) { _saved[k] = Environment.GetEnvironmentVariable(k); Environment.SetEnvironmentVariable(k, v); }
    }
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureServices(s =>
        {
            s.RemoveAll<IAdminStore>(); s.AddSingleton<IAdminStore>(Store);
            s.AddTransient<IStartupFilter>(_ => new IpFilter());
        });
    }
    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        foreach (var (k, v) in _saved) Environment.SetEnvironmentVariable(k, v);
    }
    private sealed class IpFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((ctx, n) => { ctx.Connection.RemoteIpAddress = IPAddress.Parse(ctx.Request.Headers["X-Test-Ip"].FirstOrDefault() ?? "127.0.0.1"); return n(); });
            next(app);
        };
    }
}

[Collection("admin-host")]   // as factories usam variaveis de ambiente globais: nao correm em paralelo
public class AdminTests : IClassFixture<AdminFactory>
{
    private readonly AdminFactory _f;
    public AdminTests(AdminFactory f) { _f = f; _f.Store.Calls.Clear(); _f.Store.Throw = null; }

    private HttpClient Client(string? ip = null, bool csrf = false)
    {
        var c = _f.CreateClient();
        if (ip != null) c.DefaultRequestHeaders.Add("X-Test-Ip", ip);
        if (csrf) c.DefaultRequestHeaders.Add("X-Requested-With", "zome-admin");
        return c;
    }

    [Fact]
    public async Task Spa_servida_com_cabecalhos_de_seguranca()
    {
        var r = await Client().GetAsync("/admin");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.StartsWith("text/html", r.Content.Headers.ContentType!.MediaType + "");
        Assert.Contains("Gestão de acessos", await r.Content.ReadAsStringAsync());
        Assert.Contains("frame-ancestors 'none'", r.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("no-store", r.Headers.CacheControl!.ToString());
    }

    [Theory] [InlineData("/admin/app.js", "text/javascript")] [InlineData("/admin/app.css", "text/css")]
    public async Task Ficheiros_estaticos_servidos(string path, string mime)
    {
        var r = await Client().GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.StartsWith(mime, r.Content.Headers.ContentType!.MediaType + "");
    }

    [Fact] public async Task Barra_final_tambem_serve_a_spa() => Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/admin/")).StatusCode);

    [Fact] public async Task Ficheiro_desconhecido_404() => Assert.Equal(HttpStatusCode.NotFound, (await Client().GetAsync("/admin/segredo.txt")).StatusCode);

    [Theory] [InlineData("8.8.8.8")] [InlineData("203.0.113.9")]
    public async Task Rede_externa_recusada_no_html_e_na_api(string ip)
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ip).GetAsync("/admin")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ip).GetAsync("/admin/api/access")).StatusCode);
    }

    [Fact]
    public async Task Proxy_nao_confiavel_com_x_forwarded_for_e_recusado()
    {
        var c = Client("10.0.0.9"); c.DefaultRequestHeaders.Add("X-Forwarded-For", "8.8.8.8");
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin")).StatusCode);
    }

    [Theory] [InlineData("10.20.30.40")] [InlineData("192.168.1.5")] [InlineData("172.20.0.3")] [InlineData("127.0.0.1")]
    public async Task Redes_internas_permitidas(string ip) => Assert.Equal(HttpStatusCode.OK, (await Client(ip).GetAsync("/admin/api/whoami")).StatusCode);

    [Fact]
    public async Task Pedido_que_altera_sem_cabecalho_csrf_recusado_e_nao_chega_ao_store()
    {
        var r = await Client().PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "master" });
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.Empty(_f.Store.Calls);
    }

    [Fact]
    public async Task Grant_com_cabecalho_chega_ao_store_com_o_autor_anonimo_e_ip()
    {
        var r = await Client("10.1.1.1", csrf: true).PostAsJsonAsync("/admin/api/grants", new { principalId = 5, nivel = "hub", valor = 12, motivo = "x" });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("add:5:hub:12:by=anonimo@10.1.1.1", Assert.Single(_f.Store.Calls));
    }

    [Fact]
    public async Task Nivel_invalido_400()
    {
        var r = await Client(csrf: true).PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "deus" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Empty(_f.Store.Calls);
    }

    [Fact]
    public async Task Erro_de_validacao_da_BD_vira_400_com_mensagem()
    {
        _f.Store.Throw = new AdminValidationException("Ja existe um grant ativo igual para este utilizador.");
        var r = await Client(csrf: true).PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "master" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Contains("Ja existe um grant ativo", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Erro_inesperado_nao_expoe_detalhes()
    {
        _f.Store.Throw = new InvalidOperationException("Server=segredo;Password=abc");
        var r = await Client(csrf: true).PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "master" });
        Assert.Equal(HttpStatusCode.InternalServerError, r.StatusCode);
        var body = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("segredo", body); Assert.DoesNotContain("Password", body);
    }

    [Fact]
    public async Task Revogar_e_bloquear()
    {
        var c = Client(csrf: true);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsJsonAsync("/admin/api/grants/9/revoke", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsJsonAsync("/admin/api/principals/3/revoked", new { revoked = true, note = "saiu" })).StatusCode);
        Assert.Equal(new[] { "revoke:9:by=anonimo@127.0.0.1", "block:3:True:by=anonimo@127.0.0.1" }, _f.Store.Calls);
    }

    [Fact]
    public async Task Listagem_devolve_total_e_itens()
    {
        var j = await Client().GetFromJsonAsync<System.Text.Json.JsonElement>("/admin/api/access");
        Assert.Equal(1, j.GetProperty("total").GetInt32());
        Assert.Equal("a@zome.pt", j.GetProperty("items")[0].GetProperty("email").GetString());
    }

    [Fact]
    public async Task Filtro_e_resumo()
    {
        var j = await Client().GetFromJsonAsync<System.Text.Json.JsonElement>("/admin/api/access?filtro=master");
        Assert.Equal(1, j.GetProperty("total").GetInt32());
        Assert.Contains("list:master:", _f.Store.Calls);
        var r = await Client().GetFromJsonAsync<System.Text.Json.JsonElement>("/admin/api/summary");
        Assert.Equal(3, r.GetProperty("total").GetInt32());
    }

    [Fact]
    public async Task Nivel_rede_ja_nao_existe_e_pessoa_foi_renomeado()
    {
        var c = Client(csrf: true);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "rede" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "pessoa", valor = 3 })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "consultor", valor = 3 })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsJsonAsync("/admin/api/grants", new { principalId = 1, nivel = "equipa", valor = 12 })).StatusCode);
    }

    [Fact]
    public async Task Filtro_por_hub_chega_ao_store()
    {
        await Client().GetAsync("/admin/api/access?hub=12");
        Assert.Contains("list:ativos:12", _f.Store.Calls);
        Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/admin/api/access?hub=")).StatusCode);   // vazio = sem filtro
        Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/admin/api/access?hub=abc")).StatusCode);
        Assert.Contains("list:ativos:", _f.Store.Calls);
    }

    [Fact]
    public async Task Documento_business_rules_traz_o_texto_base_do_servidor()
    {
        var j = await Client().GetFromJsonAsync<System.Text.Json.JsonElement>("/admin/api/docs/business_rules");
        Assert.Equal(3, j.GetProperty("versao").GetInt32());
        Assert.False(string.IsNullOrWhiteSpace(j.GetProperty("padrao").GetString()));
        var m = await Client().GetFromJsonAsync<System.Text.Json.JsonElement>("/admin/api/docs/manual_procedimentos");
        Assert.Equal(System.Text.Json.JsonValueKind.Null, m.GetProperty("padrao").ValueKind);
    }

    [Fact] public async Task Documento_com_slug_invalido_404() => Assert.Equal(HttpStatusCode.NotFound, (await Client().GetAsync("/admin/api/docs/../x")).StatusCode);
    [Fact] public async Task Documento_arbitrario_404() => Assert.Equal(HttpStatusCode.NotFound, (await Client().GetAsync("/admin/api/docs/outro")).StatusCode);

    [Fact]
    public async Task Versao_antiga_e_historico()
    {
        Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/admin/api/docs/manual_procedimentos/versions/1")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Client().GetAsync("/admin/api/docs/manual_procedimentos/versions/9")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/admin/api/docs/manual_procedimentos/history")).StatusCode);
    }

    [Fact]
    public async Task Gravar_documento_exige_csrf_e_regista_autor_e_versao()
    {
        var sem = await Client().PostAsJsonAsync("/admin/api/docs/manual_procedimentos", new { conteudo = "x", versaoEsperada = 3 });
        Assert.Equal(HttpStatusCode.Forbidden, sem.StatusCode);
        var r = await Client("10.2.2.2", csrf: true).PostAsJsonAsync("/admin/api/docs/manual_procedimentos", new { conteudo = "# Manual", versaoEsperada = 3, nota = "n" });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("doc:manual_procedimentos:3:8:by=anonimo@10.2.2.2", Assert.Single(_f.Store.Calls));
    }

    [Fact]
    public async Task Gravar_documento_com_conflito_de_versao_da_400_com_mensagem()
    {
        _f.Store.Throw = new AdminValidationException("O documento foi alterado por outra pessoa entretanto.");
        var r = await Client(csrf: true).PostAsJsonAsync("/admin/api/docs/business_rules", new { conteudo = "x", versaoEsperada = 1 });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Contains("outra pessoa", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Gravar_documento_invalido()
    {
        var c = Client(csrf: true);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsJsonAsync("/admin/api/docs/business_rules", new { versaoEsperada = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsJsonAsync("/admin/api/docs/business_rules", new { conteudo = new string('a', 400_001), versaoEsperada = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await c.PostAsJsonAsync("/admin/api/docs/outro", new { conteudo = "x", versaoEsperada = 1 })).StatusCode);
        Assert.Empty(_f.Store.Calls);
    }

    [Fact] public async Task O_mcp_e_o_healthz_continuam_a_funcionar() => Assert.Equal(HttpStatusCode.OK, (await Client().GetAsync("/healthz")).StatusCode);
}

[Collection("admin-host")]
public class AdminDesligadoTests
{
    [Fact]
    public async Task Com_admin_desligado_a_rota_nao_existe()
    {
        using var f = AdminFactory.Create(adminEnabled: false);
        Assert.Equal(HttpStatusCode.NotFound, (await f.CreateClient().GetAsync("/admin")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await f.CreateClient().GetAsync("/admin/api/access")).StatusCode);
    }
}

public class AdminConfigTests
{
    [Theory]
    [InlineData("10.1.2.3", true)] [InlineData("192.168.0.1", true)] [InlineData("172.16.5.5", true)] [InlineData("172.32.0.1", false)]
    [InlineData("8.8.8.8", false)] [InlineData("127.0.0.1", true)] [InlineData("::1", true)] [InlineData("::ffff:10.0.0.5", true)] [InlineData("2001:db8::1", false)]
    public void Redes_por_defeito(string ip, bool esperado)
        => Assert.Equal(esperado, AdminNetworkGuard.IsAllowed(IPAddress.Parse(ip), AdminNetworkGuard.Parse(new AdminOptions().AllowedNetworks)));

    [Fact] public void Ip_nulo_e_recusado() => Assert.False(AdminNetworkGuard.IsAllowed(null, AdminNetworkGuard.Parse("0.0.0.0/0")));
    [Fact] public void Aberto_a_todos_quando_configurado()
        => Assert.True(AdminNetworkGuard.IsAllowed(IPAddress.Parse("8.8.8.8"), AdminNetworkGuard.Parse("0.0.0.0/0,::/0")));
    [Fact] public void Cidr_invalido_falha() => Assert.ThrowsAny<FormatException>(() => AdminNetworkGuard.Parse("10.0.0.0/8, lixo"));

    private static ZomeOptions Base() => new()
    {
        ConnectionString = "Server=x;Database=mcp;User Id=u;Password=p;", SessionSecret = new string('a', 40),
        Mcp = new McpOptions { RequireAuthentication = false }, DevEmail = "a@zome.pt",
        Admin = new AdminOptions { Enabled = true, ConnectionString = "Server=x;Database=mcp;User Id=adm;Password=q;" },
    };

    [Fact] public void Config_admin_valida() => Assert.Empty(StartupChecks.Validate(Base(), true));
    [Fact] public void Admin_sem_connection_string() { var o = Base(); o.Admin.ConnectionString = ""; Assert.Contains(StartupChecks.Validate(o, true), e => e.Contains("Admin__ConnectionString")); }
    [Fact] public void Admin_nao_pode_usar_o_login_do_mcp() { var o = Base(); o.Admin.ConnectionString = o.ConnectionString; Assert.Contains(StartupChecks.Validate(o, true), e => e.Contains("mesma")); }
    [Fact] public void Fora_de_development_o_admin_exige_sso() { var o = Base(); o.Admin.RequireAuthentication = false; o.Mcp = new McpOptions { RequireAuthentication = true, PublicBaseUrl = "https://mcp.zome.pt" }; Assert.Contains(StartupChecks.Validate(o, false), e => e.Contains("exige SSO")); }
    [Fact] public void Admin_sso_sem_config_falha() { var o = Base(); o.Admin.RequireAuthentication = true; var e = StartupChecks.Validate(o, true); Assert.Contains(e, x => x.Contains("TenantId")); Assert.Contains(e, x => x.Contains("ClientSecret")); Assert.Contains(e, x => x.Contains("Admins")); Assert.Contains(e, x => x.Contains("PublicBaseUrl")); }
    [Fact] public void Admin_sso_config_completa_valida() { var o = Base(); o.Admin.RequireAuthentication = true; o.Admin.TenantId = Guid.NewGuid().ToString(); o.Admin.ClientId = Guid.NewGuid().ToString(); o.Admin.ClientSecret = "s"; o.Admin.Admins = "a@zome.pt"; o.Mcp.PublicBaseUrl = "https://mcp.zome.pt"; Assert.Empty(StartupChecks.Validate(o, true)); }
    [Fact]
    public void Catalogo_de_ferramentas_lista_as_tools_reais()
    {
        var c = ToolCatalog.Build();
        var nomes = c.Ferramentas.Select(t => t.Nome).ToList();
        Assert.Contains("executar_consulta", nomes); Assert.Contains("listar_vistas", nomes); Assert.Contains("descrever_vista", nomes);
        Assert.Contains("obter_instrucoes", nomes); Assert.Contains("manual_de_procedimentos", nomes);
        var exec = c.Ferramentas.Single(t => t.Nome == "executar_consulta");
        Assert.Contains(exec.Parametros, p => p.Nome == "sql" && p.Obrigatorio);
        Assert.DoesNotContain(exec.Parametros, p => p.Tipo == "CancellationToken");
        Assert.All(c.Ferramentas, t => Assert.False(string.IsNullOrWhiteSpace(t.Descricao)));
        Assert.Contains(c.Recursos, r => r.Uri == "zome://instrucoes");
    }

    [Fact] public void Admin_com_redes_invalidas() { var o = Base(); o.Admin.AllowedNetworks = "lixo"; Assert.Contains(StartupChecks.Validate(o, true), e => e.Contains("AllowedNetworks")); }
    [Fact] public void Admin_desligado_nao_valida_nada() { var o = Base(); o.Admin = new AdminOptions { Enabled = false, ConnectionString = "", AllowedNetworks = "lixo" }; Assert.Empty(StartupChecks.Validate(o, true)); }
}


public class KnowledgeTests
{
    private sealed class Kb : IKnowledgeStore
    {
        public string? Texto; public bool Falha;
        public Task<KnowledgeDoc?> GetAsync(string slug, CancellationToken ct) { if (Falha) throw new InvalidOperationException("bd"); return Task.FromResult(Texto is null ? null : new KnowledgeDoc(slug, "t", Texto, 1)); }
    }
    private static ZomeOptions Opt() => new() { InstructionsPath = Path.Combine(AppContext.BaseDirectory, "instructions.md") };

    [Fact] public async Task Usa_o_texto_da_BD_quando_existe() => Assert.Equal("regras novas", await InstructionsProvider.LoadAsync(Opt(), new Kb { Texto = "regras novas" }, default));
    [Theory] [InlineData(null)] [InlineData("")] [InlineData("   ")]
    public async Task Sem_texto_na_BD_usa_o_ficheiro(string? vazio)
        => Assert.Equal(InstructionsProvider.Load(Opt()), await InstructionsProvider.LoadAsync(Opt(), new Kb { Texto = vazio }, default));
    [Fact] public async Task Se_a_BD_falha_usa_o_ficheiro() => Assert.Equal(InstructionsProvider.Load(Opt()), await InstructionsProvider.LoadAsync(Opt(), new Kb { Falha = true }, default));
    [Fact] public void So_tres_documentos_validos() { Assert.True(KnowledgeSlugs.IsValid("business_rules")); Assert.True(KnowledgeSlugs.IsValid("manual_procedimentos")); Assert.True(KnowledgeSlugs.IsValid("regras_adicionais")); Assert.False(KnowledgeSlugs.IsValid("../x")); Assert.False(KnowledgeSlugs.IsValid(null)); }

    [Fact] public void Regras_so_as_ativas_e_prevalecem()
    {
        var r = InstructionsProvider.ActiveRules("[x] Consultas sobre registos ativos.\r\n[ ] Regra desligada.\n[X] Sem datas, perguntar.\nlixo sem marca");
        Assert.NotNull(r);
        Assert.Contains("PREVALECEM", r);
        Assert.Contains("- Consultas sobre registos ativos.", r);
        Assert.Contains("- Sem datas, perguntar.", r);
        Assert.DoesNotContain("desligada", r);
        Assert.DoesNotContain("lixo", r);
    }
    [Theory] [InlineData(null)] [InlineData("")] [InlineData("[ ] so desligada")] public void Regras_sem_ativas_nao_acrescentam_nada(string? c) => Assert.Null(InstructionsProvider.ActiveRules(c));
}
