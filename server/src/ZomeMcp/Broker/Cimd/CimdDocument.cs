using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ZomeMcp.Broker.Cimd;

public sealed record CimdParsed(string Name, string[] RedirectUris, string DeclaredAuth, string Sha256);

/// <summary>Validacao do documento de metadados do cliente (CIMD). So aceita clientes publicos (PKCE); proibe segredos partilhados.</summary>
public static class CimdDocument
{
    public static bool TryParse(byte[] body, string expectedClientId, ClientTrust trust, out CimdParsed? parsed, out string error)
    {
        parsed = null; error = "";
        JsonDocument doc;
        try { doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 8, AllowTrailingCommas = false }); }
        catch (JsonException) { error = "JSON invalido"; return false; }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) { error = "documento nao e um objecto"; return false; }
            if (!root.TryGetProperty("client_id", out var cid) || cid.ValueKind != JsonValueKind.String || cid.GetString() != expectedClientId)
            { error = "client_id do documento diferente do URL"; return false; }
            foreach (var p in root.EnumerateObject())
                if (p.Name.StartsWith("client_secret", StringComparison.OrdinalIgnoreCase)) { error = "documento com client_secret"; return false; }

            string name = new Uri(expectedClientId).Host;
            if (root.TryGetProperty("client_name", out var nm) && nm.ValueKind == JsonValueKind.String)
            {
                var s = nm.GetString()!.Trim();
                if (s.Length is 0 or > 100 || s.Any(char.IsControl)) { error = "client_name invalido"; return false; }
                name = s;
            }
            if (!root.TryGetProperty("redirect_uris", out var ru) || ru.ValueKind != JsonValueKind.Array || ru.GetArrayLength() is < 1 or > 10)
            { error = "redirect_uris em falta ou invalidos"; return false; }
            var uris = new List<string>();
            foreach (var e in ru.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.String) { error = "redirect_uri nao e texto"; return false; }
                var s = e.GetString()!;
                if (!trust.RedirectAllowed(s, out var why)) { error = "redirect_uri nao permitido (" + why + ")"; return false; }
                uris.Add(s);
            }
            if (uris.Distinct(StringComparer.Ordinal).Count() != uris.Count) { error = "redirect_uris duplicados"; return false; }

            if (!ContainsIfPresent(root, "grant_types", "authorization_code")) { error = "grant_types sem authorization_code"; return false; }
            if (!ContainsIfPresent(root, "response_types", "code")) { error = "response_types sem code"; return false; }

            var method = "none";
            if (root.TryGetProperty("token_endpoint_auth_method", out var am))
            {
                if (am.ValueKind != JsonValueKind.String) { error = "token_endpoint_auth_method invalido"; return false; }
                method = am.GetString()!;
            }
            var supportsNone = method == "none";
            if (root.TryGetProperty("token_endpoint_auth_methods_supported", out var ams) && ams.ValueKind == JsonValueKind.Array)
                supportsNone |= ams.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == "none");
            if (!supportsNone)
            {
                // Intersecao com 'none' vazia. Excepcao (opcao a): private_key_jwt declarado por um host da allowlist e tratado como cliente publico (PKCE).
                if (method == "private_key_jwt" && trust.TreatPrivateKeyJwtAsPublic && trust.ClientIdHostAllowed(new Uri(expectedClientId).Host)) { /* aceite, ver docs */ }
                else { error = "metodo de autenticacao nao suportado (" + method + ")"; return false; }
            }
            var sha = Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant();
            parsed = new CimdParsed(name, uris.ToArray(), method, sha);
            return true;
        }
    }

    private static bool ContainsIfPresent(JsonElement root, string prop, string value)
    {
        if (!root.TryGetProperty(prop, out var a)) return true;
        return a.ValueKind == JsonValueKind.Array && a.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == value);
    }
}
