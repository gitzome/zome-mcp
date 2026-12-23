using Microsoft.Data.SqlClient;

namespace ZomeMcp.Security;

/// <summary>Validacao de configuracao no arranque: qualquer erro = o servidor recusa arrancar (fail-closed).</summary>
public static class StartupChecks
{
    public static List<string> Validate(ZomeOptions x, bool isDevelopment)
    {
        var errs = new List<string>();
        if (string.IsNullOrWhiteSpace(x.ConnectionString)) errs.Add("ZOME__ConnectionString nao configurada.");
        if (string.IsNullOrWhiteSpace(x.SessionSecret) || x.SessionSecret.Length < 32)
            errs.Add("ZOME__SessionSecret tem de ter pelo menos 32 caracteres (o mesmo valor passado a acl.sp_set_secret).");

        if (x.Mcp.RequireAuthentication)
        {
            var e = x.EntraId;
            // Com o Broker a autenticacao e do proprio MCP (BrokerSetup.Validate faz as restantes verificacoes e a exclusao mutua com o Entra directo).
            if (!e.Enabled && !x.Broker.Enabled) errs.Add("Autenticacao obrigatoria mas ZOME__EntraId__Enabled=false (e ZOME__Broker__Enabled=false).");
            if (e.Enabled && (!Guid.TryParse(e.TenantId, out _) || !Guid.TryParse(e.ClientId, out _)))
                errs.Add("ZOME__EntraId__TenantId e ClientId tem de ser GUIDs.");
            if (e.Enabled && string.IsNullOrWhiteSpace(e.AllowedEmailDomain))
                errs.Add("ZOME__EntraId__AllowedEmailDomain nao pode ser vazio (SSO so com o email Zome).");
            if (!Uri.TryCreate(x.Mcp.PublicBaseUrl, UriKind.Absolute, out var u)
                || !(u.Scheme == Uri.UriSchemeHttps || (isDevelopment && u.IsLoopback)))
                errs.Add("ZOME__Mcp__PublicBaseUrl tem de ser um URL https (http so para localhost em Development).");
        }
        else
        {
            if (!isDevelopment) errs.Add("RequireAuthentication=false so e aceite em Development.");
            if (string.IsNullOrWhiteSpace(x.DevEmail)) errs.Add("Sem autenticacao e sem ZOME__DevEmail: nenhuma consulta devolvera dados.");
        }
        if (x.Admin.Enabled)
        {
            if (string.IsNullOrWhiteSpace(x.Admin.ConnectionString)) errs.Add("ZOME__Admin__ConnectionString nao configurada (login com o role mcp_admin).");
            if (!x.Admin.RequireAuthentication && !isDevelopment) errs.Add("Fora de Development o /admin exige SSO: ZOME__Admin__RequireAuthentication=true.");
            if (x.Admin.RequireAuthentication) errs.AddRange(Admin.AdminAuth.Validate(x));
            if (string.Equals(x.Admin.ConnectionString?.Trim(), x.ConnectionString?.Trim(), StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(x.Admin.ConnectionString))
                errs.Add("Admin.ConnectionString nao pode ser a mesma do login de leitura do MCP (sao roles diferentes).");
            try { Admin.AdminNetworkGuard.Parse(x.Admin.AllowedNetworks); }
            catch (FormatException) { errs.Add("ZOME__Admin__AllowedNetworks invalido (CIDRs separados por virgula, ex.: 10.0.0.0/8,192.168.0.0/16)."); }
        }
        return errs;
    }

    /// <summary>Validacao do modo Broker (EntraBroker__* + Zome:Broker). Vazia = ok (ou broker desligado).</summary>
    public static IReadOnlyList<string> ValidateBroker(ZomeOptions x, Broker.EntraBrokerOptions e, bool isDevelopment) => Broker.BrokerSetup.Validate(x, e, isDevelopment);

    /// <summary>O login de runtime nao pode ser sysadmin/db_owner nem ler raw/acl: senao o ambito (views + SESSION_CONTEXT) nao protege nada.</summary>
    public static async Task<bool> EnsureUnprivilegedRoleAsync(ZomeOptions x)
    {
        if (!x.RequireUnprivilegedRole) return true;
        try
        {
            await using var conn = QueryExecutor.NewConnection(x);
            await conn.OpenAsync();
            await using var cmd = new SqlCommand("""
                SELECT ISNULL(IS_SRVROLEMEMBER(N'sysadmin'), 0), ISNULL(IS_MEMBER(N'db_owner'), 0),
                       ISNULL(HAS_PERMS_BY_NAME(N'raw', N'SCHEMA', N'SELECT'), 0), ISNULL(HAS_PERMS_BY_NAME(N'acl', N'SCHEMA', N'SELECT'), 0),
                       ISNULL(HAS_PERMS_BY_NAME(N'sem', N'SCHEMA', N'SELECT'), 0)
                """, conn) { CommandTimeout = 10 };
            await using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync()) { Console.Error.WriteLine("ERRO: nao foi possivel verificar o role da BD. A recusar arrancar."); return false; }
            var errs = new List<string>();
            if (r.GetInt32(0) == 1) errs.Add("o login e sysadmin");
            if (r.GetInt32(1) == 1) errs.Add("o utilizador e db_owner");
            if (r.GetInt32(2) == 1) errs.Add("tem SELECT no schema raw (dados sem ambito)");
            if (r.GetInt32(3) == 1) errs.Add("tem SELECT no schema acl");
            if (r.GetInt32(4) != 1) errs.Add("nao tem SELECT no schema sem");
            foreach (var e in errs) Console.Error.WriteLine("ERRO: role de BD inseguro: " + e + ".");
            if (errs.Count > 0) { Console.Error.WriteLine("A recusar arrancar."); return false; }
            return true;
        }
        catch (SqlException)
        {
            Console.Error.WriteLine("ERRO: nao foi possivel ligar a BD para verificar o role. A recusar arrancar.");
            return false;
        }
    }
}
