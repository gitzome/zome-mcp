using System.Net;
using System.Net.Sockets;

namespace ZomeMcp.Broker.Cimd;

public interface IHostResolver { Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct); }
public sealed class SystemHostResolver : IHostResolver
{
    public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) => Dns.GetHostAddressesAsync(host, ct);
}

public sealed record CimdFetchResult(bool Ok, byte[]? Body, string? Error, bool Transient, TimeSpan? MaxAge)
{
    public static CimdFetchResult Fail(string error, bool transient = false) => new(false, null, error, transient, null);
}

public interface ICimdFetcher { Task<CimdFetchResult> FetchAsync(Uri url, CancellationToken ct); }

/// <summary>
/// Fetch SSRF-safe: so https; o DNS e resolvido UMA vez no ConnectCallback, TODOS os enderecos tem de ser publicos e a ligacao e feita ao IP validado
/// (sem DNS rebinding); sem redirects, sem proxy, sem descompressao, timeout curto, tamanho maximo imposto na leitura (nao confia em Content-Length), so 200 application/json.
/// </summary>
public sealed class CimdFetcher : ICimdFetcher
{
    private readonly HttpClient _http;
    private readonly int _maxBytes;

    /// <param name="handlerFactory">So para testes (handler falso); em producao e o SocketsHttpHandler com a defesa SSRF.</param>
    public CimdFetcher(BrokerConfig cfg, IHostResolver resolver, Func<HttpMessageHandler>? handlerFactory = null)
    {
        _maxBytes = Math.Max(512, cfg.Options.Cimd.MaxBytes);
        HttpMessageHandler h = handlerFactory?.Invoke() ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            MaxResponseHeadersLength = 16,
            ConnectTimeout = TimeSpan.FromSeconds(Math.Max(1, cfg.Options.Cimd.TimeoutSeconds)),
            ConnectCallback = (ctx, ct) => SsrfConnect.ConnectAsync(resolver, ctx.DnsEndPoint, ct),
        };
        _http = new HttpClient(h, true) { Timeout = TimeSpan.FromSeconds(Math.Max(1, cfg.Options.Cimd.TimeoutSeconds)) };
    }

    public async Task<CimdFetchResult> FetchAsync(Uri url, CancellationToken ct)
    {
        if (url.Scheme != Uri.UriSchemeHttps) return CimdFetchResult.Fail("so https");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.TryAddWithoutValidation("Accept", "application/json");
            req.Headers.TryAddWithoutValidation("User-Agent", "ZomeMcp-OAuthBroker/1");
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (code >= 300 && code < 400) return CimdFetchResult.Fail("redirect nao seguido");
            if (code != 200) return CimdFetchResult.Fail("estado HTTP " + code, transient: code >= 500 || code == 429);
            var ctype = resp.Content.Headers.ContentType?.MediaType ?? "";
            if (!(ctype.Equals("application/json", StringComparison.OrdinalIgnoreCase) || ctype.EndsWith("+json", StringComparison.OrdinalIgnoreCase)))
                return CimdFetchResult.Fail("content-type nao e JSON");
            if (resp.Content.Headers.ContentLength is long cl && cl > _maxBytes) return CimdFetchResult.Fail("documento demasiado grande");
            await using var s = await resp.Content.ReadAsStreamAsync(ct);
            var buf = new byte[_maxBytes + 1];
            var n = 0;
            while (n < buf.Length)
            {
                var r = await s.ReadAsync(buf.AsMemory(n, buf.Length - n), ct);
                if (r == 0) break;
                n += r;
            }
            if (n > _maxBytes) return CimdFetchResult.Fail("documento demasiado grande");
            TimeSpan? maxAge = resp.Headers.CacheControl?.MaxAge;
            return new CimdFetchResult(true, buf[..n], null, false, maxAge);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (TaskCanceledException) { return CimdFetchResult.Fail("timeout", transient: true); }
        catch (SsrfBlockedException) { return CimdFetchResult.Fail("endereco nao permitido"); }
        catch (HttpRequestException ex) when (ex.InnerException is SsrfBlockedException) { return CimdFetchResult.Fail("endereco nao permitido"); }
        catch (HttpRequestException) { return CimdFetchResult.Fail("falha de ligacao", transient: true); }
        catch (Exception) { return CimdFetchResult.Fail("falha inesperada", transient: true); }
    }
}

public sealed class SsrfBlockedException : Exception { public SsrfBlockedException(string m) : base(m) { } }

public static class SsrfConnect
{
    /// <summary>Resolve UMA vez, recusa se QUALQUER endereco resolvido for de uso especial, e liga ao IP ja validado.</summary>
    public static async ValueTask<Stream> ConnectAsync(IHostResolver resolver, DnsEndPoint ep, CancellationToken ct)
    {
        IPAddress[] addrs;
        try { addrs = IPAddress.TryParse(ep.Host, out var lit) ? new[] { lit } : await resolver.ResolveAsync(ep.Host, ct); }
        catch (SocketException) { throw new HttpRequestException("falha de DNS"); }
        if (addrs.Length == 0) throw new HttpRequestException("sem enderecos");
        if (addrs.Any(SsrfGuard.IsSpecialUse)) throw new SsrfBlockedException("endereco de uso especial");
        Exception? last = null;
        foreach (var a in addrs)
        {
            var sock = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try { await sock.ConnectAsync(new IPEndPoint(a, ep.Port), ct); return new NetworkStream(sock, ownsSocket: true); }
            catch (Exception ex) { sock.Dispose(); last = ex; }
        }
        throw new HttpRequestException("ligacao falhou", last);
    }
}
