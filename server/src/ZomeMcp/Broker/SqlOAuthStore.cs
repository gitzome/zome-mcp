using System.Data;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.SqlClient;

namespace ZomeMcp.Broker;

/// <summary>
/// Acesso ao schema oauth em SQL Server (login do role mcp_oauth). SQL parametrizado; os tokens so existem em hash (varbinary(32)).
/// Datas em UTC (datetime2(3) com SYSUTCDATETIME()). Operacoes de uso unico (code, refresh) sao UPDATE ... OUTPUT atomicos.
/// </summary>
public sealed class SqlOAuthStore : IOAuthStore, IAccessResolver
{
    private readonly string _cs;
    private readonly ILogger<SqlOAuthStore> _log;

    public SqlOAuthStore(BrokerConfig cfg, ILogger<SqlOAuthStore> log)
    {
        if (string.IsNullOrWhiteSpace(cfg.Options.ConnectionString)) throw new InvalidOperationException("Zome:Broker:ConnectionString nao configurada.");
        _cs = cfg.Options.ConnectionString;
        _log = log;
    }

    // ---- helpers ----
    private async Task<SqlConnection> OpenAsync(CancellationToken ct) { var c = new SqlConnection(_cs); await c.OpenAsync(ct); return c; }
    private static SqlCommand Cmd(SqlConnection c, string sql, SqlTransaction? tx = null) => new(sql, c, tx) { CommandTimeout = 10 };
    private static SqlParameter Id(SqlCommand c, string n, string? v) { var p = c.Parameters.Add(n, SqlDbType.VarChar, 512); p.Value = (object?)v ?? DBNull.Value; return p; }
    private static void Txt(SqlCommand c, string n, string? v, int size = 4000) => c.Parameters.Add(n, SqlDbType.NVarChar, size).Value = (object?)v ?? DBNull.Value;
    private static void GuidP(SqlCommand c, string n, Guid? v) => c.Parameters.Add(n, SqlDbType.UniqueIdentifier).Value = v is null ? DBNull.Value : v.Value;
    private static void Dt(SqlCommand c, string n, DateTime? v) => c.Parameters.Add(n, SqlDbType.DateTime2).Value = v is null ? DBNull.Value : DateTime.SpecifyKind(v.Value, DateTimeKind.Unspecified);
    private static void Bin(SqlCommand c, string n, byte[] v) => c.Parameters.Add(n, SqlDbType.VarBinary, 32).Value = v;
    private static DateTime Utc(SqlDataReader r, int i) => DateTime.SpecifyKind(r.GetDateTime(i), DateTimeKind.Utc);
    private static DateTime? UtcN(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Utc(r, i);

    // ---- clientes ----
    public async Task<ClientRecord?> GetClientAsync(string clientId, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "SELECT client_id, origem, client_name, redirect_uris, bloqueado, doc_expira_em, doc_sha256 FROM oauth.cliente WHERE client_id = @c");
        Id(cmd, "@c", clientId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        return new ClientRecord(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2),
            JsonSerializer.Deserialize<string[]>(r.GetString(3)) ?? Array.Empty<string>(), r.GetBoolean(4), UtcN(r, 5), r.IsDBNull(6) ? null : r.GetString(6));
    }

    public async Task<bool> UpsertClientAsync(ClientRecord c, string? ipHash, DateTime? docExpira, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var tx = (SqlTransaction)await conn.BeginTransactionAsync(ct);
        string[]? old = null;
        await using (var q = Cmd(conn, "SELECT redirect_uris FROM oauth.cliente WITH (UPDLOCK, HOLDLOCK) WHERE client_id = @c", tx))
        {
            Id(q, "@c", c.ClientId);
            if (await q.ExecuteScalarAsync(ct) is string js) old = JsonSerializer.Deserialize<string[]>(js);
        }
        var uris = JsonSerializer.Serialize(c.RedirectUris);
        if (old is null)
        {
            await using var i = Cmd(conn, @"INSERT INTO oauth.cliente (client_id, origem, client_name, redirect_uris, auth_method, doc_sha256, doc_obtido_em, doc_expira_em, ip_hash)
                VALUES (@c, @o, @n, @r, 'none', @h, CASE WHEN @o = 'cimd' THEN SYSUTCDATETIME() END, @e, @ip)", tx);
            Id(i, "@c", c.ClientId); i.Parameters.Add("@o", SqlDbType.VarChar, 10).Value = c.Origem;
            Txt(i, "@n", c.Name, 200); Txt(i, "@r", uris, -1); i.Parameters.Add("@h", SqlDbType.VarChar, 64).Value = (object?)c.DocSha256 ?? DBNull.Value;
            Dt(i, "@e", docExpira); i.Parameters.Add("@ip", SqlDbType.VarChar, 32).Value = (object?)ipHash ?? DBNull.Value;
            await i.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
            return false;
        }
        await using (var u = Cmd(conn, @"UPDATE oauth.cliente SET client_name = @n, redirect_uris = @r, doc_sha256 = @h,
                doc_obtido_em = CASE WHEN origem = 'cimd' THEN SYSUTCDATETIME() END, doc_expira_em = @e WHERE client_id = @c", tx))
        {
            Id(u, "@c", c.ClientId); Txt(u, "@n", c.Name, 200); Txt(u, "@r", uris, -1);
            u.Parameters.Add("@h", SqlDbType.VarChar, 64).Value = (object?)c.DocSha256 ?? DBNull.Value; Dt(u, "@e", docExpira);
            await u.ExecuteNonQueryAsync(ct);
        }
        var changed = !old.OrderBy(x => x, StringComparer.Ordinal).SequenceEqual(c.RedirectUris.OrderBy(x => x, StringComparer.Ordinal));
        if (changed)
        {
            await using var d = Cmd(conn, "DELETE FROM oauth.consentimento WHERE client_id = @c", tx);
            Id(d, "@c", c.ClientId);
            await d.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
        return changed;
    }

    public async Task TouchClientAsync(string clientId, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "UPDATE oauth.cliente SET usado_em = SYSUTCDATETIME() WHERE client_id = @c");
        Id(cmd, "@c", clientId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RevokeSessionsOfClientAsync(string clientId, string motivo, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = @m WHERE client_id = @c AND revogada_em IS NULL");
        Id(cmd, "@c", clientId); Txt(cmd, "@m", motivo, 100);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<(int Total, int Day, int IpHour)> DcrCountsAsync(string ipHash, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, @"SELECT COUNT(*),
              ISNULL(SUM(CASE WHEN criado_em > DATEADD(DAY, -1, SYSUTCDATETIME()) THEN 1 ELSE 0 END), 0),
              ISNULL(SUM(CASE WHEN ip_hash = @ip AND criado_em > DATEADD(HOUR, -1, SYSUTCDATETIME()) THEN 1 ELSE 0 END), 0)
            FROM oauth.cliente WHERE origem = 'dcr'");
        cmd.Parameters.Add("@ip", SqlDbType.VarChar, 32).Value = ipHash;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return (r.GetInt32(0), r.GetInt32(1), r.GetInt32(2));
    }

    // ---- consentimento ----
    public async Task<bool> HasConsentAsync(Guid oid, string clientId, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "SELECT 1 FROM oauth.consentimento WHERE subject_oid = @o AND client_id = @c");
        GuidP(cmd, "@o", oid); Id(cmd, "@c", clientId);
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    public async Task SaveConsentAsync(Guid oid, string clientId, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, @"MERGE oauth.consentimento WITH (HOLDLOCK) AS t USING (SELECT @o AS subject_oid, @c AS client_id) AS s
              ON t.subject_oid = s.subject_oid AND t.client_id = s.client_id
            WHEN MATCHED THEN UPDATE SET dado_em = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (subject_oid, client_id) VALUES (s.subject_oid, s.client_id);");
        GuidP(cmd, "@o", oid); Id(cmd, "@c", clientId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---- sessoes e tokens ----
    public async Task<Guid> CreateSessionWithCodeAsync(string clientId, Guid oid, Guid tid, string email, string resource, string scope,
        DateTime sessaoExpira, byte[] codeHash, DateTime codeExpira, string redirectUri, string challenge, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await using var conn = await OpenAsync(ct);
        await using var tx = (SqlTransaction)await conn.BeginTransactionAsync(ct);
        await using (var s = Cmd(conn, @"INSERT INTO oauth.sessao (id, client_id, subject_oid, tid, email, resource, scope, expira_em)
            VALUES (@i, @c, @o, @t, @e, @r, @s, @x)", tx))
        {
            GuidP(s, "@i", id); Id(s, "@c", clientId); GuidP(s, "@o", oid); GuidP(s, "@t", tid);
            Txt(s, "@e", email, 320); Txt(s, "@r", resource, 512); Txt(s, "@s", scope, 200); Dt(s, "@x", sessaoExpira);
            await s.ExecuteNonQueryAsync(ct);
        }
        await using (var t = Cmd(conn, @"INSERT INTO oauth.token (hash, tipo, sessao_id, expira_em, redirect_uri, code_challenge)
            VALUES (@h, 'code', @s, @x, @u, @ch)", tx))
        {
            Bin(t, "@h", codeHash); GuidP(t, "@s", id); Dt(t, "@x", codeExpira); Txt(t, "@u", redirectUri, 1024);
            t.Parameters.Add("@ch", SqlDbType.VarChar, 64).Value = challenge;
            await t.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
        return id;
    }

    public async Task<(RedeemOutcome Outcome, CodeRedeem? Code)> RedeemCodeAsync(byte[] hash, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using (var cmd = Cmd(conn, @"UPDATE oauth.token SET usado_em = SYSUTCDATETIME() OUTPUT inserted.sessao_id, inserted.redirect_uri, inserted.code_challenge
            WHERE hash = @h AND tipo = 'code' AND usado_em IS NULL AND revogado_em IS NULL AND expira_em > SYSUTCDATETIME()"))
        {
            Bin(cmd, "@h", hash);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            if (await r.ReadAsync(ct)) return (RedeemOutcome.Ok, new CodeRedeem(r.GetGuid(0), r.GetString(1), r.GetString(2)));
        }
        return await MarkReuseIfUsedAsync(conn, hash, "code", ct) is not null ? (RedeemOutcome.Reused, null) : (RedeemOutcome.Invalid, null);
    }

    public async Task<(RedeemOutcome Outcome, Guid SessaoId)> RotateRefreshAsync(byte[] hash, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using (var cmd = Cmd(conn, @"UPDATE oauth.token SET usado_em = SYSUTCDATETIME() OUTPUT inserted.sessao_id
            WHERE hash = @h AND tipo = 'refresh' AND usado_em IS NULL AND revogado_em IS NULL AND expira_em > SYSUTCDATETIME()"))
        {
            Bin(cmd, "@h", hash);
            if (await cmd.ExecuteScalarAsync(ct) is Guid g) return (RedeemOutcome.Ok, g);
        }
        return await MarkReuseIfUsedAsync(conn, hash, "refresh", ct) is { } s ? (RedeemOutcome.Reused, s) : (RedeemOutcome.Invalid, Guid.Empty);
    }

    /// <summary>Token ja usado: revoga a sessao (se ainda nao estava) e devolve o id da sessao; null se o token nao foi usado.</summary>
    private static async Task<Guid?> MarkReuseIfUsedAsync(SqlConnection conn, byte[] hash, string tipo, CancellationToken ct)
    {
        await using (var cmd = Cmd(conn, @"UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = @m OUTPUT inserted.id
            WHERE id = (SELECT sessao_id FROM oauth.token WHERE hash = @h AND tipo = @t AND usado_em IS NOT NULL) AND revogada_em IS NULL"))
        {
            Bin(cmd, "@h", hash); cmd.Parameters.Add("@t", SqlDbType.VarChar, 10).Value = tipo; Txt(cmd, "@m", tipo + "_reutilizado", 100);
            if (await cmd.ExecuteScalarAsync(ct) is Guid g) return g;
        }
        // sessao ja revogada mas o token foi usado: continua a ser reutilizacao
        await using var chk = Cmd(conn, "SELECT sessao_id FROM oauth.token WHERE hash = @h AND tipo = @t AND usado_em IS NOT NULL");
        Bin(chk, "@h", hash); chk.Parameters.Add("@t", SqlDbType.VarChar, 10).Value = tipo;
        return await chk.ExecuteScalarAsync(ct) as Guid?;
    }

    public async Task<SessaoRecord?> GetSessionAsync(Guid id, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "SELECT id, client_id, subject_oid, tid, email, resource, scope, expira_em, revogada_em FROM oauth.sessao WHERE id = @i");
        GuidP(cmd, "@i", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        return new SessaoRecord(r.GetGuid(0), r.GetString(1), r.GetGuid(2), r.GetGuid(3), r.GetString(4), r.GetString(5), r.GetString(6), Utc(r, 7), UtcN(r, 8));
    }

    public async Task RevokeSessionAsync(Guid id, string motivo, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = @m WHERE id = @i AND revogada_em IS NULL");
        GuidP(cmd, "@i", id); Txt(cmd, "@m", motivo, 100);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task InsertTokensAsync(Guid sessaoId, byte[] accessHash, DateTime accessExp, byte[] refreshHash, DateTime refreshExp, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var tx = (SqlTransaction)await conn.BeginTransactionAsync(ct);
        foreach (var (h, tipo, exp) in new[] { (accessHash, "access", accessExp), (refreshHash, "refresh", refreshExp) })
        {
            await using var cmd = Cmd(conn, "INSERT INTO oauth.token (hash, tipo, sessao_id, expira_em) VALUES (@h, @t, @s, @x)", tx);
            Bin(cmd, "@h", h); cmd.Parameters.Add("@t", SqlDbType.VarChar, 10).Value = tipo; GuidP(cmd, "@s", sessaoId); Dt(cmd, "@x", exp);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public async Task<AccessInfo?> ValidateAccessAsync(byte[] hash, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, @"SELECT s.id, s.subject_oid, s.tid, s.email, s.resource, s.scope, s.client_id
            FROM oauth.token t JOIN oauth.sessao s ON s.id = t.sessao_id JOIN oauth.cliente c ON c.client_id = s.client_id
            WHERE t.hash = @h AND t.tipo = 'access' AND t.revogado_em IS NULL AND t.expira_em > SYSUTCDATETIME()
              AND s.revogada_em IS NULL AND s.expira_em > SYSUTCDATETIME() AND c.bloqueado = 0");
        Bin(cmd, "@h", hash);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        return new AccessInfo(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6));
    }

    public async Task RevokeTokenAsync(byte[] hash, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, @"DECLARE @t TABLE (tipo varchar(10), sessao_id uniqueidentifier);
            UPDATE oauth.token SET revogado_em = SYSUTCDATETIME() OUTPUT inserted.tipo, inserted.sessao_id INTO @t WHERE hash = @h AND revogado_em IS NULL;
            UPDATE oauth.sessao SET revogada_em = SYSUTCDATETIME(), revogada_motivo = 'revogacao'
             WHERE id IN (SELECT sessao_id FROM @t WHERE tipo = 'refresh') AND revogada_em IS NULL;");
        Bin(cmd, "@h", hash);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---- auditoria ----
    public async Task AuditAsync(string tipo, string? clientId, Guid? oid, string? ipHash, object? detalhe)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await using var conn = await OpenAsync(cts.Token);
            await using var cmd = Cmd(conn, "INSERT INTO oauth.audit_event (tipo, client_id, subject_oid, ip_hash, detalhe) VALUES (@t, @c, @o, @ip, @d)");
            cmd.Parameters.Add("@t", SqlDbType.VarChar, 60).Value = tipo;
            Id(cmd, "@c", clientId); GuidP(cmd, "@o", oid);
            cmd.Parameters.Add("@ip", SqlDbType.VarChar, 32).Value = (object?)ipHash ?? DBNull.Value;
            Txt(cmd, "@d", detalhe is null ? null : JsonSerializer.Serialize(detalhe), -1);
            await cmd.ExecuteNonQueryAsync(cts.Token);
        }
        catch (Exception ex) { _log.LogWarning("Falha ao gravar auditoria ({Type})", ex.GetType().Name); }
    }

    // ---- manutencao ----
    public async Task<int> PruneAsync(BrokerOptions o, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "oauth.sp_prune");
        cmd.CommandType = CommandType.StoredProcedure;
        cmd.CommandTimeout = 60;
        cmd.Parameters.Add("@dcr_unused_hours", SqlDbType.Int).Value = Math.Max(1, o.Dcr.UnusedTtlHours);
        cmd.Parameters.Add("@audit_days", SqlDbType.Int).Value = Math.Max(1, o.AuditRetentionDays);
        var rows = cmd.Parameters.Add("@rows", SqlDbType.Int); rows.Direction = ParameterDirection.Output;
        await cmd.ExecuteNonQueryAsync(ct);
        return rows.Value is int n ? n : 0;
    }

    // ---- acesso (login) ----
    public async Task<AccessResult> ResolveAsync(string email, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var cmd = Cmd(conn, "oauth.sp_check_access");
        cmd.CommandType = CommandType.StoredProcedure;
        Txt(cmd, "@email", email, 320);
        var pid = cmd.Parameters.Add("@principal_id", SqlDbType.Int); pid.Direction = ParameterDirection.Output;
        var estado = cmd.Parameters.Add("@estado", SqlDbType.VarChar, 20); estado.Direction = ParameterDirection.Output;
        await cmd.ExecuteNonQueryAsync(ct);
        return estado.Value as string == "ok" && pid.Value is int p ? new AccessResult(AccessEstado.Ok, p) : new AccessResult(AccessEstado.SemAcesso, null);
    }

    // ---- DataProtection (sincrono por contrato do IXmlRepository) ----
    public IReadOnlyCollection<XElement> GetDataProtectionKeys()
    {
        var list = new List<XElement>();
        using var conn = new SqlConnection(_cs); conn.Open();
        using var cmd = Cmd(conn, "SELECT xml FROM oauth.dp_keys ORDER BY id");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(XElement.Parse(r.GetString(0)));
        return list;
    }

    public void StoreDataProtectionKey(string friendlyName, XElement element)
    {
        using var conn = new SqlConnection(_cs); conn.Open();
        using var cmd = Cmd(conn, @"SET XACT_ABORT ON; BEGIN TRAN;
            UPDATE oauth.dp_keys WITH (UPDLOCK, HOLDLOCK) SET xml = @x WHERE nome = @n;
            IF @@ROWCOUNT = 0 INSERT INTO oauth.dp_keys (nome, xml) VALUES (@n, @x);
            COMMIT;");
        Txt(cmd, "@n", friendlyName, 200); Txt(cmd, "@x", element.ToString(SaveOptions.DisableFormatting), -1);
        cmd.ExecuteNonQuery();
    }
}
