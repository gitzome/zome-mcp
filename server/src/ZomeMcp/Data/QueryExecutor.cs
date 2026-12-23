using System.Data;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;

namespace ZomeMcp;

/// <summary>
/// Executa SQL ja validado pelo guard. Uma ligacao NOVA por pedido (Pooling=False: SESSION_CONTEXT em modo read_only nao
/// se pode repor, por isso nunca se reutiliza uma ligacao entre utilizadores). Fluxo:
///   1. acl.sp_open_session(email, segredo): a BD valida o segredo, resolve o principal e fixa a identidade (read_only);
///   2. audit.sp_log_start (antes de executar);
///   3. SELECT com timeout e limite de linhas (le MaxRows+1 para detectar truncagem);
///   4. audit.sp_log_end.
/// O ambito (que linhas ve) e aplicado na BD pelas views sem.* (acl.fn_scope_*). Nunca expoe a connection string.
/// </summary>
public sealed class QueryExecutor : IQueryExecutor
{
    private readonly ZomeOptions _opt;
    private readonly ISqlGuard _guard;

    public QueryExecutor(IOptions<ZomeOptions> options, ISqlGuard guard)
    {
        _opt = options.Value;
        _guard = guard;
    }

    internal static SqlConnection NewConnection(ZomeOptions o)
    {
        var b = new SqlConnectionStringBuilder(o.ConnectionString) { Pooling = false, ApplicationName = "zome-mcp", ConnectTimeout = 10 };
        return new SqlConnection(b.ConnectionString);
    }

    public async Task<QueryResult> ExecuteAsync(string sql, CallerIdentity who, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(who);
        var g = _guard.Validate(sql);
        if (!g.Ok || g.NormalizedSql is null) throw new InvalidOperationException(g.Reason ?? "Query rejeitada pelo validador.");
        if (string.IsNullOrWhiteSpace(_opt.ConnectionString)) throw new InvalidOperationException("Ligacao a base de dados nao configurada (Zome:ConnectionString).");
        if (string.IsNullOrWhiteSpace(_opt.SessionSecret)) throw new InvalidOperationException("Segredo de sessao nao configurado (Zome:SessionSecret).");

        var sw = Stopwatch.StartNew();
        int timeoutS = Math.Clamp(_opt.StatementTimeoutSeconds, 1, 600);
        int maxRows = Math.Max(1, _opt.MaxRows);
        long auditId = 0; int rowCount = 0; string result = "erro";

        try
        {
            await using var conn = NewConnection(_opt);
            await conn.OpenAsync(ct).ConfigureAwait(false);

            var pid = await OpenSessionAsync(conn, who.Email, _opt.SessionSecret, ct).ConfigureAwait(false);
            auditId = await LogStartAsync(conn, pid, who.Email, g.NormalizedSql, ct).ConfigureAwait(false);

            try
            {
                await using var cmd = new SqlCommand(g.NormalizedSql, conn) { CommandTimeout = timeoutS };
                await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

                var cols = new List<QueryColumn>(reader.FieldCount);
                for (int i = 0; i < reader.FieldCount; i++) cols.Add(new QueryColumn(reader.GetName(i), reader.GetDataTypeName(i)));

                var rows = new List<object?[]>();
                bool truncated = false;
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (rows.Count >= maxRows) { truncated = true; break; }
                    var row = new object?[reader.FieldCount];
                    for (int i = 0; i < row.Length; i++) row[i] = reader.IsDBNull(i) ? null : ToJsonFriendly(reader.GetValue(i));
                    rows.Add(row);
                }
                if (truncated) { try { cmd.Cancel(); } catch { /* resto do resultado descartado */ } }
                try { await reader.DisposeAsync().ConfigureAwait(false); } catch (Exception) when (truncated) { }

                sw.Stop();
                rowCount = rows.Count;
                result = truncated ? "truncado" : "ok";
                return new QueryResult(cols, rows, truncated, rows.Count, sw.ElapsedMilliseconds);
            }
            finally
            {
                if (auditId > 0) await LogEndAsync(conn, auditId, rowCount, (int)Math.Min(int.MaxValue, sw.ElapsedMilliseconds), result).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (AccessDeniedException) { throw; }
        catch (SqlException ex) { throw new InvalidOperationException(Describe(ex)); }
    }

    /// <summary>Abre a sessao na BD; devolve o principal_id. Falha fechada: qualquer estado diferente de 'ok' recusa.</summary>
    internal static async Task<int> OpenSessionAsync(SqlConnection conn, string email, string secret, CancellationToken ct)
    {
        await using var cmd = new SqlCommand("acl.sp_open_session", conn) { CommandType = CommandType.StoredProcedure, CommandTimeout = 10 };
        cmd.Parameters.Add(new SqlParameter("@email", SqlDbType.NVarChar, 320) { Value = email });
        cmd.Parameters.Add(new SqlParameter("@secret", SqlDbType.NVarChar, 200) { Value = secret });
        var estado = new SqlParameter("@estado", SqlDbType.VarChar, 20) { Direction = ParameterDirection.Output };
        var pid = new SqlParameter("@principal_id", SqlDbType.Int) { Direction = ParameterDirection.Output };
        cmd.Parameters.Add(estado); cmd.Parameters.Add(pid);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        return (estado.Value as string) switch
        {
            "ok" when pid.Value is int p => p,
            "sem_acesso" => throw new AccessDeniedException(),
            _ => throw new InvalidOperationException("Nao foi possivel abrir a sessao na base de dados (estado: " + (estado.Value as string ?? "?") + ")."),
        };
    }

    private static async Task<long> LogStartAsync(SqlConnection conn, int pid, string email, string sql, CancellationToken ct)
    {
        await using var cmd = new SqlCommand("audit.sp_log_start", conn) { CommandType = CommandType.StoredProcedure, CommandTimeout = 10 };
        cmd.Parameters.Add(new SqlParameter("@principal_id", SqlDbType.Int) { Value = pid });
        cmd.Parameters.Add(new SqlParameter("@email", SqlDbType.NVarChar, 320) { Value = email });
        cmd.Parameters.Add(new SqlParameter("@tool", SqlDbType.VarChar, 40) { Value = "executar_consulta" });
        cmd.Parameters.Add(new SqlParameter("@sql", SqlDbType.NVarChar, -1) { Value = sql });
        var id = new SqlParameter("@audit_id", SqlDbType.BigInt) { Direction = ParameterDirection.Output };
        cmd.Parameters.Add(id);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return id.Value is long l ? l : 0;
    }

    private static async Task LogEndAsync(SqlConnection conn, long auditId, int rows, int ms, string result)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await using var cmd = new SqlCommand("audit.sp_log_end", conn) { CommandType = CommandType.StoredProcedure, CommandTimeout = 5 };
            cmd.Parameters.Add(new SqlParameter("@audit_id", SqlDbType.BigInt) { Value = auditId });
            cmd.Parameters.Add(new SqlParameter("@row_count", SqlDbType.BigInt) { Value = (long)rows });
            cmd.Parameters.Add(new SqlParameter("@duration_ms", SqlDbType.Int) { Value = ms });
            cmd.Parameters.Add(new SqlParameter("@result", SqlDbType.VarChar, 20) { Value = result });
            await cmd.ExecuteNonQueryAsync(cts.Token).ConfigureAwait(false);
        }
        catch { /* a auditoria de fim nao deve esconder o resultado; o registo de inicio ja existe */ }
    }

    internal static string Describe(SqlException ex) => ex.Number switch
    {
        -2 => "A query excedeu o tempo limite. Simplifica-a, filtra por datas ou agrega.",
        207 => "Coluna inexistente: " + ex.Message + " Confirma as colunas com descrever_vista.",
        208 => "Vista inexistente: " + ex.Message + " Usa sem.<vista> existente (listar_vistas).",
        229 or 230 or 262 or 297 => "Sem permissao para aceder a esse objecto.",
        _ when ex.Number is 2 or 53 or 258 or 1231 or 10053 or 10054 or 10060 or 10061 or 18456 or 4060 or -1 =>"Falha de ligacao a base de dados. Tenta novamente mais tarde.",   // nunca incluir host/utilizador
        _ => "Erro SQL (" + ex.Number + "): " + ex.Message,
    };

    private static object? ToJsonFriendly(object v) => v switch
    {
        string or bool or int or long or short or byte or sbyte => v,
        double d => double.IsNaN(d) || double.IsInfinity(d) ? d.ToString(CultureInfo.InvariantCulture) : d,
        float f => float.IsNaN(f) || float.IsInfinity(f) ? f.ToString(CultureInfo.InvariantCulture) : f,
        decimal m => m,
        DateTime dt => dt.TimeOfDay == TimeSpan.Zero ? dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                                                      : dt.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF", CultureInfo.InvariantCulture),
        DateTimeOffset dto => dto.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture),
        DateOnly d2 => d2.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        TimeOnly t => t.ToString("HH:mm:ss.FFFFFFF", CultureInfo.InvariantCulture),
        TimeSpan ts => ts.ToString("c", CultureInfo.InvariantCulture),
        Guid g => g.ToString(),
        byte[] b => "0x" + Convert.ToHexString(b).ToLowerInvariant(),
        _ => Convert.ToString(v, CultureInfo.InvariantCulture),
    };
}
