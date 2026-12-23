using ZomeMcp;
using ZomeMcp.Security;

namespace ZomeMcp.Tests;

public class AuthTests
{
    [Theory]
    [InlineData("ana@zome.pt", "zome.pt", true)]
    [InlineData("ANA@ZOME.PT", "zome.pt", true)]
    [InlineData("ana@zome.pt.evil.com", "zome.pt", false)]
    [InlineData("ana@evilzome.pt", "zome.pt", false)]
    [InlineData("ana@gmail.com", "zome.pt", false)]
    [InlineData("ana_gmail.com#EXT#@zome.pt", "zome.pt", false)]   // convidado
    [InlineData("a@b@zome.pt", "zome.pt", false)]
    [InlineData("@zome.pt", "zome.pt", false)]
    [InlineData("", "zome.pt", false)]
    [InlineData(null, "zome.pt", false)]
    public void EmailAllowed_exige_dominio_exacto(string? email, string domain, bool expected)
        => Assert.Equal(expected, EntraAuthSetup.EmailAllowed(email, domain));

    private static ZomeOptions Good() => new()
    {
        ConnectionString = "Server=x;Database=mcp;User Id=u;Password=p;",
        SessionSecret = new string('a', 40),
        Mcp = new McpOptions { PublicBaseUrl = "https://mcp.exemplo.pt", RequireAuthentication = true },
        EntraId = new EntraOptions { Enabled = true, TenantId = Guid.NewGuid().ToString(), ClientId = Guid.NewGuid().ToString() },
    };

    [Fact] public void Config_valida_nao_da_erros() => Assert.Empty(StartupChecks.Validate(Good(), false));

    [Fact]
    public void Recusa_segredo_curto()
    {
        var o = Good(); o.SessionSecret = "curto";
        Assert.Contains(StartupChecks.Validate(o, false), e => e.Contains("SessionSecret"));
    }

    [Fact]
    public void Recusa_sem_connection_string()
    {
        var o = Good(); o.ConnectionString = "";
        Assert.Contains(StartupChecks.Validate(o, false), e => e.Contains("ConnectionString"));
    }

    [Fact]
    public void Recusa_autenticacao_desligada_fora_de_Development()
    {
        var o = Good(); o.Mcp.RequireAuthentication = false; o.DevEmail = "a@zome.pt";
        Assert.Contains(StartupChecks.Validate(o, false), e => e.Contains("Development"));
        Assert.Empty(StartupChecks.Validate(o, true));
    }

    [Fact]
    public void Recusa_http_em_producao()
    {
        var o = Good(); o.Mcp.PublicBaseUrl = "http://mcp.exemplo.pt";
        Assert.NotEmpty(StartupChecks.Validate(o, false));
    }

    [Fact]
    public void Exige_Entra_quando_ha_autenticacao()
    {
        var o = Good(); o.EntraId.Enabled = false;
        Assert.NotEmpty(StartupChecks.Validate(o, false));
    }
}
