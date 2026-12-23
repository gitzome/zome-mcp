using System.Collections;
using System.Reflection;
using Microsoft.Extensions.Options;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace ZomeMcp;

/// <summary>
/// Valida o T-SQL vindo do LLM com o parser oficial (ScriptDom): trabalha sobre a AST, nao sobre texto, por isso
/// comentarios, espacos, maiusculas e identificadores entre [] nao enganam a validacao.
///
/// Regras:
///  - exactamente 1 instrucao, e tem de ser um SELECT (com ou sem WITH); sem SELECT INTO, sem FOR XML/JSON, sem OPTION, sem hints;
///  - tabelas: so {schema}.objeto (2 partes, sem servidor/BD) ou CTE definida na propria query; so tipos de tabela seguros
///    (nada de OPENROWSET/OPENQUERY/OPENJSON/OPENXML/funcoes de tabela);
///  - funcoes: ALLOWLIST (agregados, janela, matematicas, texto, datas); nenhuma funcao qualificada;
///    sem variaveis (@x, @@x), sem CURRENT_USER/SESSION_USER/..., sem NEXT VALUE FOR;
///  - o SQL devolvido e REGENERADO a partir da AST: o que corre e exactamente o que foi validado.
/// O guard e a 1.a barreira. A GARANTIA de isolamento esta na BD: role mcp_runtime (so SELECT em sem), views com
/// acl.fn_scope_* e SESSION_CONTEXT read_only (ver sql/14 e sql/15).
/// </summary>
public sealed class SqlGuard : ISqlGuard
{
    private const int MaxLength = 20000;
    private readonly string _schema;

    public SqlGuard() { _schema = "sem"; }
    public SqlGuard(IOptions<ZomeOptions> options)
    {
        var s = options.Value.AllowedSchema;
        _schema = string.IsNullOrWhiteSpace(s) ? "sem" : s.Trim().ToLowerInvariant();
    }

    private static readonly HashSet<string> AllowedFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        // agregados
        "count","count_big","sum","avg","min","max","stdev","stdevp","var","varp","string_agg","approx_count_distinct","grouping","grouping_id",
        "percentile_cont","percentile_disc",
        // janela
        "row_number","rank","dense_rank","percent_rank","cume_dist","ntile","lag","lead","first_value","last_value",
        // condicionais / nulos
        "isnull","iif","choose",
        // matematicas
        "abs","ceiling","floor","round","power","sqrt","square","exp","log","log10","sign",
        // texto
        "len","lower","upper","ltrim","rtrim","trim","replace","concat","concat_ws","substring","charindex","patindex","stuff",
        "reverse","left","right","str",
        // datas
        "getdate","sysdatetime","getutcdate","sysutcdatetime","dateadd","datediff","datediff_big","datepart","datename","eomonth",
        "year","month","day","datefromparts","datetimefromparts","isdate","switchoffset","todatetimeoffset",
    };

    /// <summary>So para testes.</summary>
    internal static IReadOnlyCollection<string> AllowedFunctionNamesForTests => AllowedFunctions;

    private static readonly HashSet<Type> AllowedTableReferences = new()
    {
        typeof(NamedTableReference), typeof(QualifiedJoin), typeof(UnqualifiedJoin), typeof(JoinParenthesisTableReference),
        typeof(QueryDerivedTable), typeof(InlineDerivedTable), typeof(PivotedTableReference), typeof(UnpivotedTableReference),
    };

    private static readonly HashSet<Type> ForbiddenExpressions = new()
    {
        typeof(VariableReference), typeof(GlobalVariableExpression), typeof(NextValueForExpression),
        typeof(OdbcFunctionCall), typeof(PartitionFunctionCall),
    };

    private static GuardResult Fail(string reason) => new(false, reason, null);

    public GuardResult Validate(string sql)
    {
        if (string.IsNullOrWhiteSpace(sql)) return Fail("A query esta vazia.");
        if (sql.Length > MaxLength) return Fail($"A query excede {MaxLength} caracteres; simplifica-a.");
        if (sql.Contains('\0')) return Fail("A query contem caracteres nulos.");

        var parser = new TSql160Parser(initialQuotedIdentifiers: true);
        TSqlFragment fragment;
        IList<ParseError> errors;
        using (var rd = new StringReader(sql)) fragment = parser.Parse(rd, out errors);
        if (errors.Count > 0)
            return Fail($"SQL invalido (T-SQL): {errors[0].Message} (linha {errors[0].Line}, coluna {errors[0].Column}).");

        if (fragment is not TSqlScript script) return Fail("SQL invalido.");
        var statements = script.Batches.SelectMany(b => b.Statements).ToList();
        if (script.Batches.Count != 1 || statements.Count != 1)
            return Fail("Apenas 1 instrucao SELECT por consulta (sem ';' no meio, sem GO).");
        if (statements[0] is not SelectStatement select)
            return Fail("So sao permitidas consultas SELECT (ou WITH ... SELECT).");

        if (select.Into is not null) return Fail("SELECT ... INTO nao e permitido.");
        if (select.OptimizerHints is { Count: > 0 }) return Fail("OPTION (...) nao e permitido.");
        if (select.ComputeClauses is { Count: > 0 }) return Fail("COMPUTE nao e permitido.");

        // nomes de CTE definidos na propria query
        var cteNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in Walk(select))
            if (n is CommonTableExpression cte && cte.ExpressionName?.Value is { } cn) cteNames.Add(cn);

        foreach (var node in Walk(select))
        {
            var reason = Check(node, cteNames);
            if (reason is not null) return Fail(reason);
        }

        var gen = new Sql160ScriptGenerator(new SqlScriptGeneratorOptions
        {
            KeywordCasing = KeywordCasing.Uppercase,
            IncludeSemicolons = false,
            NewLineBeforeFromClause = false,
            NewLineBeforeWhereClause = false,
        });
        gen.GenerateScript(select, out var normalized);
        return new GuardResult(true, null, normalized.Trim());
    }

    private string? Check(TSqlFragment node, HashSet<string> cteNames)
    {
        switch (node)
        {
            case NamedTableReference t:
            {
                if (t.TableHints is { Count: > 0 }) return "Hints de tabela (WITH (NOLOCK)...) nao sao permitidos.";
                var so = t.SchemaObject;
                if (so.ServerIdentifier is not null || so.DatabaseIdentifier is not null)
                    return "Nomes com servidor/base de dados (a.b.c.d) nao sao permitidos: usa " + _schema + ".<vista>.";
                if (so.SchemaIdentifier is null)
                    return cteNames.Contains(so.BaseIdentifier.Value) ? null
                        : $"Usa sempre o schema: {_schema}.{so.BaseIdentifier.Value} (so existe o schema '{_schema}').";
                if (!string.Equals(so.SchemaIdentifier.Value, _schema, StringComparison.OrdinalIgnoreCase))
                    return $"So o schema '{_schema}' e consultavel (recebi '{so.SchemaIdentifier.Value}').";
                return null;
            }
            case TableReference tr when !AllowedTableReferences.Contains(tr.GetType()):
                return "Tipo de origem de dados nao permitido (" + tr.GetType().Name + "): usa so vistas " + _schema + ".*.";
            case FunctionCall f:
            {
                if (f.CallTarget is not null) return "Funcoes qualificadas (schema.funcao) nao sao permitidas.";
                var name = f.FunctionName?.Value ?? "";
                if (!AllowedFunctions.Contains(name)) return $"Funcao '{name}' nao permitida.";
                return null;
            }
            case ParameterlessCall p when p.ParameterlessCallType != ParameterlessCallType.CurrentTimestamp:
                return "CURRENT_USER / SESSION_USER / SYSTEM_USER e semelhantes nao sao permitidos.";
            case ForClause:
                return "FOR XML / FOR JSON / FOR BROWSE nao sao permitidos.";
            case ScalarExpression e when ForbiddenExpressions.Contains(e.GetType()):
                return e is VariableReference or GlobalVariableExpression
                    ? "Variaveis (@x, @@x) nao sao permitidas."
                    : "Expressao nao permitida (" + e.GetType().Name + ").";
            default:
                return null;
        }
    }

    /// <summary>Percorre a AST por reflexao (independente da cadeia de Visit do ScriptDom): propriedades que sejam fragmentos ou listas de fragmentos.</summary>
    private static IEnumerable<TSqlFragment> Walk(TSqlFragment root)
    {
        var stack = new Stack<TSqlFragment>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var n = stack.Pop();
            yield return n;
            foreach (var p in Props(n.GetType()))
            {
                var v = p.GetValue(n);
                if (v is TSqlFragment f) stack.Push(f);
                else if (v is IEnumerable e and not string)
                    foreach (var item in e)
                        if (item is TSqlFragment cf) stack.Push(cf);
            }
        }
    }

    private static readonly Dictionary<Type, PropertyInfo[]> PropCache = new();
    private static PropertyInfo[] Props(Type t)
    {
        lock (PropCache)
        {
            if (!PropCache.TryGetValue(t, out var ps))
            {
                ps = t.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                      .Where(p => p.GetIndexParameters().Length == 0 && p.Name != "ScriptTokenStream"
                               && (typeof(TSqlFragment).IsAssignableFrom(p.PropertyType)
                                   || (typeof(IEnumerable).IsAssignableFrom(p.PropertyType) && p.PropertyType != typeof(string))))
                      .ToArray();
                PropCache[t] = ps;
            }
            return ps;
        }
    }
}
