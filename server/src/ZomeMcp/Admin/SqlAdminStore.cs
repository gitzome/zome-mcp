using System.Data;
using System.Globalization;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;

namespace ZomeMcp.Admin;

/// <summary>Acesso a BD da SPA de administracao: so procedures de escrita (validam e auditam) e views de leitura. Tudo parametrizado.</summary>
public sealed class SqlAdminStore : IAdminStore
{
    private readonly ZomeOptions _opt;
    public SqlAdminStore(IOptions<ZomeOptions> options) { _opt = options.Value; }

    private SqlConnection Conn()
    {
        var b = new SqlConnectionStringBuilder(_opt.Admin.ConnectionString) { ApplicationName = "zome-mcp-admin", ConnectTimeout = 10 };
        return new SqlConnection(b.ConnectionString);
    }

    private static string FilterSql(string? filtro) => (filtro ?? "ativos").ToLowerInvariant() switch
    {
        "todos" => "1 = 1",
        "grants" => "grants_ativos > 0",
        "master" => "tem_master = 1",
        "bloqueados" => "revoked = 1",
        _ => "ativo = 1 AND revoked = 0",      // ativos (por defeito: quem ja saiu da rede nao polui a lista)
    };

    public async Task<AdminPage> ListAccessAsync(string? q, string filtro, int? hub, int skip, int take, CancellationToken ct)
    {
        // o fragmento do filtro vem de uma allowlist fixa (FilterSql), nunca do cliente
        var sql = $"""
            SELECT principal_id, email, id_utilizador, nome, ativo, revoked, grants_ativos, tem_master, tipo, cargos, hubs, COUNT(*) OVER() AS total
            FROM acl.v_acesso
            WHERE (@like IS NULL OR email LIKE @like ESCAPE N'\' OR nome LIKE @like ESCAPE N'\' OR hubs LIKE @like ESCAPE N'\' OR cargos LIKE @like ESCAPE N'\' OR tipo LIKE @like ESCAPE N'\')
              AND {FilterSql(filtro)}
              {(hub is null ? "" : "AND principal_id IN (SELECT principal_id FROM acl.v_acesso_hub WHERE id_hub = @hub)")}
            ORDER BY tem_master DESC, grants_ativos DESC, nome, email
            OFFSET @skip ROWS FETCH NEXT @take ROWS ONLY
            """;
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 20 };
        // LIKE com ESCAPE '\': escapar \ % _ [
        var like = string.IsNullOrWhiteSpace(q) ? null : "%" + q.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_").Replace("[", "\\[") + "%";
        cmd.Parameters.Add(new SqlParameter("@like", SqlDbType.NVarChar, 400) { Value = (object?)like ?? DBNull.Value });
        if (hub is not null) cmd.Parameters.Add(new SqlParameter("@hub", SqlDbType.Int) { Value = hub.Value });   // so existe no SQL quando ha filtro (evita planos maus do padrao "@p IS NULL OR ...")
        cmd.Parameters.Add(new SqlParameter("@skip", SqlDbType.Int) { Value = Math.Max(0, skip) });
        cmd.Parameters.Add(new SqlParameter("@take", SqlDbType.Int) { Value = Math.Clamp(take, 1, 500) });
        var rows = await ReadAsync(cmd, ct);
        var total = rows.Count > 0 && rows[0].TryGetValue("total", out var t) && t is not null ? Convert.ToInt32(t, CultureInfo.InvariantCulture) : 0;
        foreach (var r in rows) r.Remove("total");
        return new AdminPage(total, rows);
    }

    public async Task<Dictionary<string, object?>> SummaryAsync(CancellationToken ct)
    {
        var acc = await QueryAsync("""
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN ativo = 1 AND revoked = 0 THEN 1 ELSE 0 END) AS ativos,
                   SUM(CASE WHEN ativo = 1 AND revoked = 0 AND grants_ativos > 0 THEN 1 ELSE 0 END) AS com_grants,
                   SUM(CASE WHEN tem_master = 1 THEN 1 ELSE 0 END) AS masters,
                   SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS bloqueados
            FROM acl.v_acesso
            """, ct);
        var etl = await QueryAsync("SELECT TOP (1) run_id, started_at, finished_at, duration_ms, status, tables_loaded, rows_loaded FROM etl.v_etl_log ORDER BY run_id DESC", ct);
        var d = acc.Count > 0 ? new Dictionary<string, object?>(acc[0]) : new Dictionary<string, object?>();
        d["etl"] = etl.Count > 0 ? etl[0] : null;
        return d;
    }

    public Task<IReadOnlyList<Dictionary<string, object?>>> ListGrantsAsync(int principalId, CancellationToken ct) =>
        QueryAsync("SELECT grant_id, nivel, valor, valor_desc, valid_from, valid_to, granted_by, motivo, created_at, estado FROM acl.v_grants WHERE principal_id = @p ORDER BY created_at DESC",
                   ct, new SqlParameter("@p", SqlDbType.Int) { Value = principalId });

    public Task<IReadOnlyList<Dictionary<string, object?>>> OptionsAsync(CancellationToken ct) =>
        QueryAsync("SELECT tipo, id, nome FROM acl.v_opcoes ORDER BY tipo, nome", ct);

    public Task<IReadOnlyList<Dictionary<string, object?>>> ChangesAsync(int top, CancellationToken ct) =>
        QueryAsync("SELECT TOP (@n) c.change_id, c.at, c.changed_by, c.action, c.principal_id, a.email, c.grant_id, c.nivel, c.valor, c.detail FROM audit.acl_change c LEFT JOIN acl.v_acesso a ON a.principal_id = c.principal_id ORDER BY c.change_id DESC",
                   ct, new SqlParameter("@n", SqlDbType.Int) { Value = Math.Clamp(top, 1, 500) });

    public Task<IReadOnlyList<Dictionary<string, object?>>> EtlLogAsync(int top, CancellationToken ct) =>
        QueryAsync("SELECT TOP (@n) run_id, started_at, finished_at, duration_ms, status, disparado_por, tables_loaded, rows_loaded, message FROM etl.v_etl_log ORDER BY run_id DESC",
                   ct, new SqlParameter("@n", SqlDbType.Int) { Value = Math.Clamp(top, 1, 500) });

    public Task<IReadOnlyList<Dictionary<string, object?>>> QueryLogAsync(int top, CancellationToken ct) =>
        QueryAsync("SELECT TOP (@n) audit_id, at, email_norm AS email, tool, row_count, duration_ms, result, LEFT(sql_text, 300) AS sql_text FROM audit.query_log ORDER BY audit_id DESC",
                   ct, new SqlParameter("@n", SqlDbType.Int) { Value = Math.Clamp(top, 1, 500) });

    public Task<IReadOnlyList<Dictionary<string, object?>>> DocsAsync(CancellationToken ct) =>
        QueryAsync("SELECT slug, titulo, versao, updated_by, updated_at, tamanho FROM kb.v_documento ORDER BY titulo", ct);

    public async Task<Dictionary<string, object?>?> DocAsync(string slug, CancellationToken ct)
    {
        var r = await QueryAsync("SELECT slug, titulo, conteudo, versao, updated_by, updated_at FROM kb.documento WHERE slug = @s", ct, new SqlParameter("@s", SqlDbType.VarChar, 40) { Value = slug });
        return r.Count > 0 ? r[0] : null;
    }

    public Task<IReadOnlyList<Dictionary<string, object?>>> DocHistoryAsync(string slug, int top, CancellationToken ct) =>
        QueryAsync("SELECT TOP (@n) versao, nota, saved_by, saved_at, tamanho FROM kb.v_historico WHERE slug = @s ORDER BY versao DESC", ct,
                   new SqlParameter("@s", SqlDbType.VarChar, 40) { Value = slug }, new SqlParameter("@n", SqlDbType.Int) { Value = Math.Clamp(top, 1, 200) });

    public async Task<Dictionary<string, object?>?> DocVersionAsync(string slug, int versao, CancellationToken ct)
    {
        var r = await QueryAsync("SELECT versao, conteudo, nota, saved_by, saved_at FROM kb.documento_versao WHERE slug = @s AND versao = @v", ct,
                                 new SqlParameter("@s", SqlDbType.VarChar, 40) { Value = slug }, new SqlParameter("@v", SqlDbType.Int) { Value = versao });
        return r.Count > 0 ? r[0] : null;
    }

    public async Task<int> SaveDocAsync(string slug, string conteudo, int versaoEsperada, string? nota, string by, CancellationToken ct)
    {
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand("kb.sp_doc_save", c) { CommandType = CommandType.StoredProcedure, CommandTimeout = 30 };
        cmd.Parameters.Add(new SqlParameter("@slug", SqlDbType.VarChar, 40) { Value = slug });
        cmd.Parameters.Add(new SqlParameter("@conteudo", SqlDbType.NVarChar, -1) { Value = conteudo });
        cmd.Parameters.Add(new SqlParameter("@versao_esperada", SqlDbType.Int) { Value = versaoEsperada });
        cmd.Parameters.Add(new SqlParameter("@by", SqlDbType.NVarChar, 320) { Value = by });
        cmd.Parameters.Add(new SqlParameter("@nota", SqlDbType.NVarChar, 400) { Value = (object?)nota ?? DBNull.Value });
        var v = new SqlParameter("@versao", SqlDbType.Int) { Direction = ParameterDirection.Output };
        cmd.Parameters.Add(v);
        await Exec(cmd, ct);
        return v.Value is int i ? i : 0;
    }

    public async Task<int> AddGrantAsync(GrantRequest r, string by, CancellationToken ct)
    {
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand("acl.sp_grant_add", c) { CommandType = CommandType.StoredProcedure, CommandTimeout = 20 };
        cmd.Parameters.Add(new SqlParameter("@principal_id", SqlDbType.Int) { Value = r.PrincipalId });
        cmd.Parameters.Add(new SqlParameter("@nivel", SqlDbType.VarChar, 10) { Value = r.Nivel });
        cmd.Parameters.Add(new SqlParameter("@valor", SqlDbType.Int) { Value = (object?)r.Valor ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@valid_to", SqlDbType.DateTime2) { Value = (object?)r.ValidTo ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@motivo", SqlDbType.NVarChar, 400) { Value = (object?)r.Motivo ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@by", SqlDbType.NVarChar, 320) { Value = by });
        var id = new SqlParameter("@grant_id", SqlDbType.Int) { Direction = ParameterDirection.Output };
        cmd.Parameters.Add(id);
        await Exec(cmd, ct);
        return id.Value is int i ? i : 0;
    }

    public async Task RevokeGrantAsync(int grantId, string by, CancellationToken ct)
    {
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand("acl.sp_grant_revoke", c) { CommandType = CommandType.StoredProcedure, CommandTimeout = 20 };
        cmd.Parameters.Add(new SqlParameter("@grant_id", SqlDbType.Int) { Value = grantId });
        cmd.Parameters.Add(new SqlParameter("@by", SqlDbType.NVarChar, 320) { Value = by });
        await Exec(cmd, ct);
    }

    public async Task SetPrincipalRevokedAsync(int principalId, bool revoked, string? note, string by, CancellationToken ct)
    {
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand("acl.sp_principal_set_revoked", c) { CommandType = CommandType.StoredProcedure, CommandTimeout = 20 };
        cmd.Parameters.Add(new SqlParameter("@principal_id", SqlDbType.Int) { Value = principalId });
        cmd.Parameters.Add(new SqlParameter("@revoked", SqlDbType.Bit) { Value = revoked });
        cmd.Parameters.Add(new SqlParameter("@by", SqlDbType.NVarChar, 320) { Value = by });
        cmd.Parameters.Add(new SqlParameter("@note", SqlDbType.NVarChar, 400) { Value = (object?)note ?? DBNull.Value });
        await Exec(cmd, ct);
    }

    // erros 50101-50111 (THROW das procedures) sao validacoes de negocio com mensagem segura
    private static async Task Exec(SqlCommand cmd, CancellationToken ct)
    {
        try { await cmd.ExecuteNonQueryAsync(ct); }
        catch (SqlException ex) when (ex.Number is >= 50101 and <= 50129) { throw new AdminValidationException(ex.Message); }
    }

    private async Task<IReadOnlyList<Dictionary<string, object?>>> QueryAsync(string sql, CancellationToken ct, params SqlParameter[] ps)
    {
        await using var c = Conn(); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 20 };
        cmd.Parameters.AddRange(ps);
        return await ReadAsync(cmd, ct);
    }

    private static async Task<List<Dictionary<string, object?>>> ReadAsync(SqlCommand cmd, CancellationToken ct)
    {
        var list = new List<Dictionary<string, object?>>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var row = new Dictionary<string, object?>(r.FieldCount, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < r.FieldCount; i++)
            {
                if (r.IsDBNull(i)) { row[r.GetName(i)] = null; continue; }
                var v = r.GetValue(i);
                row[r.GetName(i)] = v switch
                {
                    DateTime d => d.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture),
                    DateTimeOffset o => o.ToString("O", CultureInfo.InvariantCulture),
                    decimal m => m,
                    byte[] b => "0x" + Convert.ToHexString(b),
                    _ => v,
                };
            }
            list.Add(row);
        }
        return list;
    }
}
