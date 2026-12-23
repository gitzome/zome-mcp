using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;

namespace ZomeMcp.Data;

/// <summary>Le os documentos editaveis (kb.documento) com o login de runtime (so SELECT neste objecto). Sem sessao de ambito: os documentos nao sao dados de utilizadores.</summary>
public sealed class SqlKnowledgeStore : IKnowledgeStore
{
    private readonly ZomeOptions _opt;
    public SqlKnowledgeStore(IOptions<ZomeOptions> options) { _opt = options.Value; }

    public async Task<KnowledgeDoc?> GetAsync(string slug, CancellationToken ct)
    {
        if (!KnowledgeSlugs.IsValid(slug) || string.IsNullOrWhiteSpace(_opt.ConnectionString)) return null;
        await using var c = QueryExecutor.NewConnection(_opt);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT slug, titulo, conteudo, versao FROM kb.documento WHERE slug = @s", c) { CommandTimeout = 10 };
        cmd.Parameters.Add(new SqlParameter("@s", System.Data.SqlDbType.VarChar, 40) { Value = slug });
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new KnowledgeDoc(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3)) : null;
    }
}
