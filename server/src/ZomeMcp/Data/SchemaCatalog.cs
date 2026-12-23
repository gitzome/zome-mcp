using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;

namespace ZomeMcp;

/// <summary>Descoberta do schema semantico via catalogo do SQL Server (views do schema permitido + MS_Description). Nao precisa de identidade: so metadados.</summary>
public sealed partial class SchemaCatalog : ISchemaCatalog
{
    private readonly ZomeOptions _opt;

    public SchemaCatalog(IOptions<ZomeOptions> options) { _opt = options.Value; }

    [GeneratedRegex("^[a-z0-9_]+$")]
    private static partial Regex NameRx();

    /// <summary>facto = tem dados por pessoa/linha; dimensao = lookups e estrutura; sem prefixos a infereir: usa o nome.</summary>
    internal static string InferKind(string name) =>
        name.StartsWith("dim_", StringComparison.Ordinal) ? "dimensao"
        : name.StartsWith("v_", StringComparison.Ordinal) ? "facto"
        : "vista";

    public async Task<IReadOnlyList<ViewInfo>> ListViewsAsync(CancellationToken ct)
    {
        const string sql = """
            SELECT v.name, CAST(ep.value AS nvarchar(4000))
            FROM sys.views v
            LEFT JOIN sys.extended_properties ep ON ep.class = 1 AND ep.major_id = v.object_id AND ep.minor_id = 0 AND ep.name = N'MS_Description'
            WHERE v.schema_id = SCHEMA_ID(@schema)
            ORDER BY v.name
            """;
        var list = new List<ViewInfo>();
        await using var conn = QueryExecutor.NewConnection(_opt);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@schema", _opt.AllowedSchema);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var name = r.GetString(0);
            list.Add(new ViewInfo(name, InferKind(name), r.IsDBNull(1) ? null : r.GetString(1)));
        }
        return list;
    }

    public async Task<ViewDescription?> DescribeAsync(string viewName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(viewName)) return null;
        var name = viewName.Trim().ToLowerInvariant();
        var prefix = _opt.AllowedSchema + ".";
        if (name.StartsWith(prefix, StringComparison.Ordinal)) name = name[prefix.Length..];
        if (!NameRx().IsMatch(name)) return null;

        const string sql = """
            SELECT CAST(vp.value AS nvarchar(4000)), c.name,
                   CASE WHEN t.name IN (N'nvarchar', N'nchar') THEN t.name + N'(' + CASE WHEN c.max_length = -1 THEN N'max' ELSE CAST(c.max_length / 2 AS nvarchar(10)) END + N')'
                        WHEN t.name IN (N'varchar', N'char', N'varbinary', N'binary') THEN t.name + N'(' + CASE WHEN c.max_length = -1 THEN N'max' ELSE CAST(c.max_length AS nvarchar(10)) END + N')'
                        WHEN t.name IN (N'decimal', N'numeric') THEN t.name + N'(' + CAST(c.precision AS nvarchar(10)) + N',' + CAST(c.scale AS nvarchar(10)) + N')'
                        ELSE t.name END,
                   CAST(cp.value AS nvarchar(4000))
            FROM sys.views v
            LEFT JOIN sys.extended_properties vp ON vp.class = 1 AND vp.major_id = v.object_id AND vp.minor_id = 0 AND vp.name = N'MS_Description'
            LEFT JOIN sys.columns c ON c.object_id = v.object_id
            LEFT JOIN sys.types t ON t.user_type_id = c.user_type_id
            LEFT JOIN sys.extended_properties cp ON cp.class = 1 AND cp.major_id = c.object_id AND cp.minor_id = c.column_id AND cp.name = N'MS_Description'
            WHERE v.schema_id = SCHEMA_ID(@schema) AND v.name = @name
            ORDER BY c.column_id
            """;
        await using var conn = QueryExecutor.NewConnection(_opt);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@schema", _opt.AllowedSchema);
        cmd.Parameters.AddWithValue("@name", name);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        string? viewComment = null; bool found = false;
        var cols = new List<ColumnInfo>();
        while (await r.ReadAsync(ct))
        {
            found = true;
            viewComment = r.IsDBNull(0) ? null : r.GetString(0);
            if (!r.IsDBNull(1)) cols.Add(new ColumnInfo(r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3)));
        }
        return found ? new ViewDescription(name, viewComment, cols) : null;
    }
}
