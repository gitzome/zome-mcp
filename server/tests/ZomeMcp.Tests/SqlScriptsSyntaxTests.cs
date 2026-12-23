using System.Text.RegularExpressions;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace ZomeMcp.Tests;

/// <summary>Verifica a SINTAXE T-SQL dos scripts sql/*.sql (nao executa nada, nao valida nomes de objectos nem semantica).</summary>
public class SqlScriptsSyntaxTests
{
    private static string SqlDir()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !Directory.Exists(Path.Combine(d.FullName, "sql"))) d = d.Parent;
        return d is null ? throw new DirectoryNotFoundException("pasta sql/ nao encontrada") : Path.Combine(d.FullName, "sql");
    }

    public static IEnumerable<object[]> Scripts() =>
        Directory.GetFiles(SqlDir(), "*.sql").OrderBy(f => f).Select(f => new object[] { Path.GetFileName(f) });

    [Theory]
    [MemberData(nameof(Scripts))]
    public void Script_tem_sintaxe_valida(string file)
    {
        var text = File.ReadAllText(Path.Combine(SqlDir(), file));
        var batches = Regex.Split(text, @"^\s*GO\s*(--.*)?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        var parser = new TSql160Parser(initialQuotedIdentifiers: true);
        var problems = new List<string>();
        int i = 0;
        foreach (var b in batches.Where(b => !string.IsNullOrWhiteSpace(b)))
        {
            i++;
            using var rd = new StringReader(b);
            parser.Parse(rd, out var errors);
            foreach (var e in errors) problems.Add($"lote {i}, linha {e.Line}: {e.Message}  >> {b.Split('\n').ElementAtOrDefault(e.Line - 1)?.Trim()}");
        }
        Assert.True(problems.Count == 0, file + ":\n" + string.Join("\n", problems));
    }

    [Fact]
    public void O_parser_apanha_erros_de_sintaxe()
    {
        var parser = new TSql160Parser(true);
        parser.Parse(new StringReader("IF 1 = 1 BEGIN SELECT 1 FROM WHERE END ELSE"), out var errors);
        Assert.NotEmpty(errors);
    }
}
