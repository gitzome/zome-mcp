using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ZomeMcp.Broker;

/// <summary>Geracao e hash de tokens opacos (256 bits aleatorios; so o SHA-256 vai para a BD) e verificacao PKCE S256. Sem criptografia artesanal: so System.Security.Cryptography.</summary>
public static class Tokens
{
    public const string AccessPrefix = "zma_", RefreshPrefix = "zmr_", CodePrefix = "zmc_";

    public static string New(string prefix) => prefix + B64Url(RandomNumberGenerator.GetBytes(32));
    public static byte[] Hash(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));
    public static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static readonly Regex VerifierRx = new("^[A-Za-z0-9\\-._~]{43,128}$", RegexOptions.Compiled);
    private static readonly Regex ChallengeRx = new("^[A-Za-z0-9\\-_]{43}$", RegexOptions.Compiled);

    public static bool IsValidChallenge(string? c) => c is not null && ChallengeRx.IsMatch(c);

    /// <summary>PKCE S256: BASE64URL(SHA256(verifier)) == challenge, em tempo constante.</summary>
    public static bool VerifyPkce(string? verifier, string challenge)
    {
        if (verifier is null || !VerifierRx.IsMatch(verifier)) return false;
        var computed = Encoding.ASCII.GetBytes(B64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
        return CryptographicOperations.FixedTimeEquals(computed, Encoding.ASCII.GetBytes(challenge));
    }

    public static string IpHash(string? ip) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("ip|" + ip)))[..16].ToLowerInvariant();
}
