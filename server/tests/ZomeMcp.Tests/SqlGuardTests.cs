using ZomeMcp;

namespace ZomeMcp.Tests;

public class SqlGuardTests
{
    private readonly SqlGuard _g = new();

    private GuardResult V(string sql) => _g.Validate(sql);

    // ---------- aceita ----------
    [Theory]
    [InlineData("SELECT TOP (10) * FROM sem.angariacao")]
    [InlineData("select count(*) as n from sem.utilizador u where u.conta_como_pessoa = 1")]
    [InlineData("SELECT a.estado, COUNT(DISTINCT a.id_angariacao) n FROM sem.angariacao a WHERE a.data_entrada >= '2026-01-01' AND a.data_entrada < '2027-01-01' GROUP BY a.estado ORDER BY n DESC")]
    [InlineData("WITH c AS (SELECT id_consultor, COUNT(*) n FROM sem.angariacao GROUP BY id_consultor) SELECT * FROM c WHERE n > 5")]
    [InlineData("SELECT u.nome, h.hub FROM [sem].[utilizador] u JOIN sem.utilizador_hub h ON h.id_utilizador = u.id_utilizador")]
    [InlineData("SELECT CAST(valor_eur AS decimal(18,2)), CONVERT(varchar(7), data_entrada, 120), ISNULL(estado, 'n/d'), COALESCE(zmid, '') FROM sem.angariacao")]
    [InlineData("SELECT DATEPART(year, data), SUM(valor1_eur) FROM sem.income GROUP BY DATEPART(year, data)")]
    [InlineData("SELECT ROW_NUMBER() OVER (PARTITION BY id_consultor ORDER BY data_entrada) rn, * FROM sem.angariacao")]
    [InlineData("SELECT CASE WHEN valor_eur > 100000 THEN 'alto' ELSE 'baixo' END, COUNT(*) FROM sem.angariacao GROUP BY CASE WHEN valor_eur > 100000 THEN 'alto' ELSE 'baixo' END")]
    [InlineData("SELECT * FROM sem.angariacao WHERE id_estado IN (SELECT id_estado FROM sem.estado_angariacao WHERE estado LIKE '%ativ%')")]
    [InlineData("SELECT * FROM sem.angariacao -- comentario inofensivo\n WHERE 1 = 1")]
    [InlineData("SELECT 1 AS x;")]
    public void Aceita_consultas_validas(string sql)
    {
        var r = V(sql);
        Assert.True(r.Ok, r.Reason);
        Assert.False(string.IsNullOrWhiteSpace(r.NormalizedSql));
    }

    [Fact]
    public void O_sql_devolvido_e_regenerado_da_AST_sem_comentarios()
    {
        var r = V("SELECT id_utilizador /* x */ FROM sem.utilizador -- fim");
        Assert.True(r.Ok, r.Reason);
        Assert.DoesNotContain("--", r.NormalizedSql);
        Assert.DoesNotContain("/*", r.NormalizedSql);
    }

    // ---------- rejeita: escrita / DDL / varias instrucoes ----------
    [Theory]
    [InlineData("INSERT INTO sem.utilizador (nome) VALUES ('x')")]
    [InlineData("UPDATE sem.utilizador SET nome = 'x'")]
    [InlineData("DELETE FROM sem.utilizador")]
    [InlineData("DROP TABLE sem.utilizador")]
    [InlineData("TRUNCATE TABLE sem.utilizador")]
    [InlineData("CREATE TABLE x (a int)")]
    [InlineData("EXEC sp_who")]
    [InlineData("EXEC acl.sp_open_session N'a@zome.pt', N'x', NULL")]
    [InlineData("SELECT 1; DROP TABLE sem.utilizador")]
    [InlineData("SELECT 1; SELECT 2")]
    [InlineData("SELECT 1 GO SELECT 2")]
    [InlineData("SELECT * INTO #t FROM sem.utilizador")]
    [InlineData("SELECT * INTO sem.novo FROM sem.utilizador")]
    [InlineData("DECLARE @a int = 1; SELECT @a")]
    [InlineData("WITH x AS (SELECT 1 a) DELETE FROM x")]
    [InlineData("MERGE sem.utilizador AS t USING sem.hub AS s ON 1=0 WHEN NOT MATCHED THEN INSERT (nome) VALUES ('x');")]
    [InlineData("")]
    [InlineData("isto nao e sql")]
    public void Rejeita_escrita_ddl_e_varias_instrucoes(string sql) => Assert.False(V(sql).Ok);

    // ---------- rejeita: fora do schema / nomes de varias partes ----------
    [Theory]
    [InlineData("SELECT * FROM dbo.utilizador")]
    [InlineData("SELECT * FROM raw.utilizador")]
    [InlineData("SELECT * FROM acl.principal")]
    [InlineData("SELECT * FROM audit.query_log")]
    [InlineData("SELECT * FROM utilizador")]
    [InlineData("SELECT * FROM sys.objects")]
    [InlineData("SELECT * FROM sys.sql_logins")]
    [InlineData("SELECT * FROM INFORMATION_SCHEMA.TABLES")]
    [InlineData("SELECT * FROM master.sys.databases")]
    [InlineData("SELECT * FROM mcp.sem.utilizador")]
    [InlineData("SELECT * FROM srv.mcp.sem.utilizador")]
    [InlineData("SELECT * FROM zombi.dbo.utilizador")]
    [InlineData("SELECT * FROM #tmp")]
    [InlineData("SELECT * FROM sem.utilizador u JOIN raw.income i ON i.idUtilizador = u.id_utilizador")]
    [InlineData("SELECT * FROM sem.utilizador WHERE id_utilizador IN (SELECT idUtilizador FROM raw.income)")]
    [InlineData("SELECT (SELECT TOP 1 principal_id FROM acl.principal)")]
    public void Rejeita_fora_do_schema_sem(string sql) => Assert.False(V(sql).Ok);

    // ---------- rejeita: funcoes, variaveis, fontes de dados perigosas ----------
    [Theory]
    [InlineData("SELECT SESSION_CONTEXT(N'pid')")]
    [InlineData("SELECT USER_NAME()")]
    [InlineData("SELECT SUSER_SNAME()")]
    [InlineData("SELECT CURRENT_USER")]
    [InlineData("SELECT SYSTEM_USER")]
    [InlineData("SELECT SESSION_USER")]
    [InlineData("SELECT DB_NAME()")]
    [InlineData("SELECT OBJECT_ID('sem.utilizador')")]
    [InlineData("SELECT HAS_PERMS_BY_NAME('raw','SCHEMA','SELECT')")]
    [InlineData("SELECT sem.minha_funcao(1)")]
    [InlineData("SELECT dbo.fn_x(1)")]
    [InlineData("SELECT @@VERSION")]
    [InlineData("SELECT @@SERVERNAME")]
    [InlineData("SELECT @x")]
    [InlineData("SELECT * FROM OPENROWSET('SQLNCLI', 'Server=x;Trusted_Connection=yes;', 'SELECT 1')")]
    [InlineData("SELECT * FROM OPENQUERY(srv, 'SELECT 1')")]
    [InlineData("SELECT * FROM OPENDATASOURCE('SQLNCLI', 'Data Source=x').db.dbo.t")]
    [InlineData("SELECT * FROM OPENJSON('[1,2]')")]
    [InlineData("SELECT * FROM STRING_SPLIT('a,b', ',')")]
    [InlineData("SELECT * FROM sem.utilizador FOR XML AUTO")]
    [InlineData("SELECT * FROM sem.utilizador FOR JSON AUTO")]
    [InlineData("SELECT * FROM sem.utilizador OPTION (MAXDOP 1)")]
    [InlineData("SELECT * FROM sem.utilizador WITH (NOLOCK)")]
    [InlineData("SELECT NEXT VALUE FOR sem.seq")]
    [InlineData("SELECT HASHBYTES('SHA2_256', 'x')")]
    [InlineData("SELECT SUSER_ID()")]
    [InlineData("SELECT IS_SRVROLEMEMBER('sysadmin')")]
    public void Rejeita_funcoes_variaveis_e_fontes_perigosas(string sql) => Assert.False(V(sql).Ok);

    // ---------- limites ----------
    [Fact]
    public void Rejeita_query_demasiado_longa()
        => Assert.False(V("SELECT " + string.Join(",", Enumerable.Repeat("1", 15000)) + " FROM sem.hub").Ok);

    [Fact]
    public void Rejeita_caracteres_nulos() => Assert.False(V("SELECT 1\0").Ok);

    // ---------- allowlist de funcoes: nada de perigosas por engano ----------
    [Theory]
    [InlineData("session_context"), InlineData("openrowset"), InlineData("suser_sname"), InlineData("db_name"), InlineData("object_id"),
     InlineData("hashbytes"), InlineData("crypt_gen_random"), InlineData("newid"), InlineData("has_perms_by_name"), InlineData("is_member"),
     InlineData("original_login"), InlineData("host_name"), InlineData("app_name"), InlineData("xact_state"), InlineData("format")]
    public void A_allowlist_nao_contem_funcoes_sensiveis(string fn)
        => Assert.DoesNotContain(fn, SqlGuard.AllowedFunctionNamesForTests, StringComparer.OrdinalIgnoreCase);
}

public class SqlGuardReasonTests
{
    private readonly SqlGuard _g = new();

    // Garante que a rejeicao e pela regra certa e NAO por erro de sintaxe (que rejeitaria tudo trivialmente).
    [Theory]
    [InlineData("SELECT * FROM raw.utilizador", "schema")]
    [InlineData("SELECT * FROM master.sys.databases", "servidor/base de dados")]
    [InlineData("SELECT * FROM utilizador", "schema")]
    [InlineData("SELECT SESSION_CONTEXT(N'pid')", "nao permitida")]
    [InlineData("SELECT @@VERSION", "Variaveis")]
    [InlineData("SELECT @x", "Variaveis")]
    [InlineData("SELECT CURRENT_USER", "CURRENT_USER")]
    [InlineData("SELECT * FROM OPENROWSET('SQLNCLI', 'Server=x;', 'SELECT 1')", "origem de dados")]
    [InlineData("SELECT * FROM OPENJSON('[1]')", "origem de dados")]
    [InlineData("SELECT * FROM STRING_SPLIT('a,b', ',')", "origem de dados")]
    [InlineData("SELECT * FROM sem.hub FOR XML AUTO", "FOR XML")]
    [InlineData("SELECT * FROM sem.hub OPTION (MAXDOP 1)", "OPTION")]
    [InlineData("SELECT * FROM sem.hub WITH (NOLOCK)", "Hints")]
    [InlineData("SELECT * INTO #t FROM sem.hub", "INTO")]
    [InlineData("SELECT 1; SELECT 2", "1 instrucao")]
    [InlineData("DELETE FROM sem.hub", "SELECT")]
    [InlineData("EXEC sp_who", "SELECT")]
    [InlineData("SELECT sem.f(1)", "qualificadas")]
    public void Rejeita_pelo_motivo_certo(string sql, string esperado)
    {
        var r = _g.Validate(sql);
        Assert.False(r.Ok);
        Assert.DoesNotContain("SQL invalido (T-SQL)", r.Reason ?? "");   // nao pode ser erro de parse
        Assert.Contains(esperado, r.Reason ?? "", StringComparison.OrdinalIgnoreCase);
    }
}
