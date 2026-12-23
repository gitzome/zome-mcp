using System.ComponentModel;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using ZomeMcp.Security;

namespace ZomeMcp;

/// <summary>Ferramentas MCP. Requer no DI: ISqlGuard, IQueryExecutor, ISchemaCatalog, IOptions&lt;ZomeOptions&gt;, ICallerIdentityProvider.</summary>
[McpServerToolType]
public sealed class ZomeTools
{
    private static readonly JsonSerializerOptions Json = new()
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly ISqlGuard _guard;
    private readonly IQueryExecutor _exec;
    private readonly ISchemaCatalog _catalog;
    private readonly ZomeOptions _opt;
    private readonly ICallerIdentityProvider _who;
    private readonly IKnowledgeStore _kb;

    public ZomeTools(ISqlGuard guard, IQueryExecutor exec, ISchemaCatalog catalog, IOptions<ZomeOptions> opt, ICallerIdentityProvider who, IKnowledgeStore kb)
    {
        _guard = guard; _exec = exec; _catalog = catalog; _opt = opt.Value; _who = who; _kb = kb;
    }

    private static CallToolResult Ok(string text) => new() { Content = [new TextContentBlock { Text = text }] };
    private static CallToolResult Err(string text) => new() { IsError = true, Content = [new TextContentBlock { Text = text }] };

    [McpServerTool(Name = "listar_vistas", ReadOnly = true, Idempotent = true, OpenWorld = false),
     Description("ZOME MCP (rede Zome: angariacoes, consultores/staff, hubs, income, pedidos de site; nao tem royalties). Lista as vistas semanticas disponiveis no schema 'sem' (nome e descricao em portugues). Chama isto primeiro para saber que dados existem.")]
    public async Task<CallToolResult> ListarVistas(CancellationToken ct)
    {
        try
        {
            var views = await _catalog.ListViewsAsync(ct);
            return Ok(JsonSerializer.Serialize(views.Select(v => new { nome = v.Name, tipo = v.Kind, comentario = v.Comment }), Json));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return Err("Erro ao listar vistas: " + Safe(ex)); }
    }

    [McpServerTool(Name = "descrever_vista", ReadOnly = true, Idempotent = true, OpenWorld = false),
     Description("ZOME MCP (rede Zome: angariacoes, consultores/staff, hubs, income, pedidos de site; nao tem royalties). Descreve uma vista do schema 'sem': descricao e colunas (nome, tipo, descricao). Usa antes de escrever SQL.")]
    public async Task<CallToolResult> DescreverVista(
        [Description("Nome da vista, apenas [a-z0-9_], com ou sem prefixo 'sem.' (ex.: angariacao).")] string nome,
        CancellationToken ct)
    {
        try
        {
            var d = await _catalog.DescribeAsync(nome, ct);
            if (d is null) return Err($"Vista '{nome}' nao existe (ou nome invalido). Usa listar_vistas.");
            return Ok(JsonSerializer.Serialize(new
            {
                nome = d.Name,
                comentario = d.Comment,
                colunas = d.Columns.Select(c => new { nome = c.Name, tipo = c.Type, comentario = c.Comment }),
            }, Json));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return Err("Erro ao descrever vista: " + Safe(ex)); }
    }

    [McpServerTool(Name = "executar_consulta", ReadOnly = true, Idempotent = true, OpenWorld = false),
     Description("ZOME MCP (rede Zome: angariacoes, consultores/staff, hubs, income, pedidos de site; nao tem royalties). Executa UMA consulta SELECT (ou WITH ... SELECT) em T-SQL (SQL Server) sobre as vistas sem.* (so leitura; so o schema 'sem'; resultado limitado a um maximo de linhas). " +
                 "So ves os dados do teu ambito (consultor: os teus; Hub Director: o teu hub; outros ambitos conforme as permissoes atribuidas): os totais sao os do teu ambito, nao os da rede. " +
                 "REGRAS CRITICAS: (1) em QUALQUER pergunta sobre dados em que o utilizador nao indicou um intervalo de datas, PERGUNTA \"Em que intervalo de datas?\" ANTES de consultar, sugerindo opcoes ja com as datas calculadas (este mes, este trimestre, este ano, ano passado) - nao assumas 'tudo' nem 'este ano'; " +
                 "(2) em caso de duvida sobre o significado (income, volume, clientes, media, que data usar...) faz perguntas de esclarecimento; " +
                 "(3) diz sempre na resposta o que assumiste e as limitacoes. Chama obter_instrucoes para as regras completas e descrever_vista para as colunas. " +
                 "Sintaxe T-SQL: TOP (n) em vez de LIMIT; usa sempre sem.<vista>. Devolve JSON compacto {colunas:[...], linhas:[[...]], n, truncado, ms}. Se for rejeitada, o erro explica o motivo: corrige o SQL.")]
    public async Task<CallToolResult> ExecutarConsulta(
        [Description("SQL SELECT/WITH sobre sem.<vista>. Uma unica instrucao.")] string sql,
        CancellationToken ct)
    {
        var g = _guard.Validate(sql ?? "");
        if (!g.Ok) return Err("Consulta rejeitada: " + (g.Reason ?? "SQL invalido"));
        var who = _who.Current;
        if (who is null) return Err("Sem identidade: autentica-te para consultar dados.");
        try
        {
            var r = await _exec.ExecuteAsync(g.NormalizedSql ?? sql!, who, ct);
            var o = new Dictionary<string, object?>
            {
                ["colunas"] = r.Columns.Select(c => c.Name).ToArray(),
                ["tipos"] = r.Columns.Select(c => c.Type).ToArray(),
                ["linhas"] = r.Rows,
                ["n"] = r.RowCount,
                ["truncado"] = r.Truncated,
                ["ms"] = r.ElapsedMs,
            };
            if (r.Truncated) o["aviso"] = $"Resultado truncado a {r.RowCount} linhas. Agrega (GROUP BY) ou filtra para obter o total correcto.";
            if (r.RowCount == 0) o["nota"] = "0 linhas: pode ser que nao haja dados, ou que estejam fora do teu ambito de acesso. Nao concluas que 'nao existe' sem o dizer ao utilizador.";
            return Ok(JsonSerializer.Serialize(o, Json));
        }
        catch (OperationCanceledException) { throw; }
        catch (AccessDeniedException ex) { return Err(ex.Message); }
        catch (Exception ex) { return Err("Erro na execucao: " + Safe(ex)); }
    }

    [McpServerTool(Name = "obter_instrucoes", ReadOnly = true, Idempotent = true, OpenWorld = false),
     Description("ZOME MCP (rede Zome: angariacoes, consultores/staff, hubs, income, pedidos de site; nao tem royalties). Devolve as instrucoes e as business rules da Zome para consultar esta base (perguntar o intervalo de datas, regras de negocio, glossario, limitacoes). Le-as antes da primeira consulta.")]
    public async Task<CallToolResult> ObterInstrucoes(CancellationToken ct) => Ok(await InstructionsProvider.LoadAsync(_opt, _kb, ct));

    [McpServerTool(Name = "manual_de_procedimentos", ReadOnly = true, Idempotent = true, OpenWorld = false),
     Description("ZOME MCP. Devolve o manual de procedimentos da Zome (como se faz cada processo na rede). Consulta-o quando a pergunta for sobre COMO fazer algo ou sobre regras de funcionamento, e nao sobre numeros.")]
    public async Task<CallToolResult> ManualDeProcedimentos(CancellationToken ct)
    {
        try
        {
            var d = await _kb.GetAsync(KnowledgeSlugs.Manual, ct);
            return Ok(string.IsNullOrWhiteSpace(d?.Conteudo) ? "O manual de procedimentos ainda nao foi preenchido." : d!.Conteudo);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return Err("Manual indisponivel de momento (" + ex.GetType().Name + ")."); }
    }

    /// <summary>Mensagem de erro sem detalhes internos (ligacao, hosts); excepcoes InvalidOperation ja trazem texto seguro.</summary>
    private static string Safe(Exception ex) => ex is InvalidOperationException ? ex.Message : "falha interna (" + ex.GetType().Name + ").";
}

/// <summary>Resource MCP com as instrucoes.</summary>
[McpServerResourceType]
public sealed class ZomeResources
{
    private readonly ZomeOptions _opt;
    private readonly IKnowledgeStore _kb;
    public ZomeResources(IOptions<ZomeOptions> opt, IKnowledgeStore kb) { _opt = opt.Value; _kb = kb; }

    [McpServerResource(UriTemplate = "zome://instrucoes", Name = "instrucoes", MimeType = "text/markdown"),
     Description("Instrucoes e regras para o LLM consultar a BD mcp da Zome.")]
    public Task<string> Instrucoes(CancellationToken ct) => InstructionsProvider.LoadAsync(_opt, _kb, ct);
}

public static class InstructionsProvider
{
    /// <summary>Business rules guardadas na BD (editaveis na SPA); se ainda nao ha texto (ou a BD falha), usa o ficheiro instructions.md do servidor.</summary>
    public static async Task<string> LoadAsync(ZomeOptions options, IKnowledgeStore kb, CancellationToken ct)
    {
        string? baseText = null, regras = null;
        try
        {
            var d = await kb.GetAsync(KnowledgeSlugs.BusinessRules, ct);
            if (!string.IsNullOrWhiteSpace(d?.Conteudo)) baseText = d!.Conteudo;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { /* BD indisponivel: texto base */ }
        try { regras = ActiveRules((await kb.GetAsync(KnowledgeSlugs.Regras, ct))?.Conteudo); }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { /* sem regras adicionais */ }
        var texto = baseText ?? Load(options);
        return regras is null ? texto : texto.TrimEnd() + "\n\n" + regras;
    }

    /// <summary>Regras adicionais geridas na SPA: uma por linha, "[x] texto" (ativa) ou "[ ] texto" (desligada). Devolve so as ativas, num bloco que prevalece sobre o texto base; null se nao houver.</summary>
    public static string? ActiveRules(string? conteudo)
    {
        if (string.IsNullOrWhiteSpace(conteudo)) return null;
        var ativas = conteudo.Replace("\r", "").Split('\n')
            .Select(l => l.Trim()).Where(l => l.StartsWith("[x] ", StringComparison.OrdinalIgnoreCase))
            .Select(l => l[4..].Trim()).Where(l => l.Length > 0).ToList();
        return ativas.Count == 0 ? null
            : "## Regras adicionais (PREVALECEM sobre qualquer indicacao em contrario acima)\n" + string.Join("\n", ativas.Select(r => "- " + r));
    }

    public static string Load(ZomeOptions options)
    {
        var path = options.InstructionsPath;
        if (!Path.IsPathRooted(path)) path = Path.Combine(AppContext.BaseDirectory, path);
        try { return File.ReadAllText(path); }
        catch (Exception)
        {
            return "Instrucoes indisponiveis. Consulta apenas o schema '" + options.AllowedSchema +
                   "' com SELECT. Em qualquer pergunta sem intervalo de datas, pergunta ao utilizador: \"Em que intervalo de datas?\"";
        }
    }
}
