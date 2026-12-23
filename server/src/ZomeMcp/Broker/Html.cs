using System.Text;
using System.Text.Encodings.Web;

namespace ZomeMcp.Broker;

/// <summary>Paginas HTML do broker (PT, sem JS, sem recursos externos). Todo o texto dinamico passa por HtmlEncoder.</summary>
public static class Html
{
    private static string E(string? s) => HtmlEncoder.Default.Encode(s ?? "");

    public static string Page(string title, string body) =>
        "<!doctype html><html lang=\"pt\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
        "<meta name=\"referrer\" content=\"no-referrer\"><title>" + E(title) + "</title>" +
        "<style>body{font-family:system-ui,Segoe UI,sans-serif;background:#f4f5f7;margin:0}main{max-width:34rem;margin:8vh auto;background:#fff;padding:2rem;border-radius:10px;box-shadow:0 2px 10px #0002}" +
        "h1{font-size:1.3rem;margin-top:0}.host{font-weight:700;font-size:1.1rem}.muted{color:#666;font-size:.9rem}button{font-size:1rem;padding:.6rem 1.4rem;margin-right:.6rem;border-radius:6px;border:1px solid #888;cursor:pointer}" +
        "button.ok{background:#0b5cad;color:#fff;border-color:#0b5cad}</style></head><body><main>" + body + "</main></body></html>";

    public static string Error(string title, string message) =>
        Page(title, "<h1>" + E(title) + "</h1><p>" + E(message) + "</p><p class=\"muted\">Pode fechar esta janela e voltar &agrave; aplica&ccedil;&atilde;o.</p>");

    public static string Consent(string clientHost, bool dynamic, string antiforgeryField, string antiforgeryToken, IEnumerable<KeyValuePair<string, string>> hidden)
    {
        var sb = new StringBuilder();
        sb.Append("<h1>Autorizar acesso aos dados Zome</h1>");
        sb.Append("<p>A aplica&ccedil;&atilde;o com origem em <span class=\"host\">").Append(E(clientHost)).Append("</span> pede acesso de <b>leitura</b> aos dados Zome no seu &acirc;mbito:</p>");
        sb.Append("<p><b>S&oacute; v&ecirc; os dados do &acirc;mbito que lhe foi atribu&iacute;do (consultor, hub, business group ou master).</b></p>");
        if (dynamic) sb.Append("<p class=\"muted\">Esta aplica&ccedil;&atilde;o registou-se automaticamente; confirme que reconhece o endere&ccedil;o acima.</p>");
        sb.Append("<form method=\"post\" action=\"/oauth/authorize\">");
        sb.Append("<input type=\"hidden\" name=\"").Append(E(antiforgeryField)).Append("\" value=\"").Append(E(antiforgeryToken)).Append("\">");
        foreach (var (k, v) in hidden) sb.Append("<input type=\"hidden\" name=\"").Append(E(k)).Append("\" value=\"").Append(E(v)).Append("\">");
        sb.Append("<button class=\"ok\" type=\"submit\" name=\"decision\" value=\"allow\">Permitir</button><button type=\"submit\" name=\"decision\" value=\"deny\">Cancelar</button></form>");
        return Page("Autorizar acesso", sb.ToString());
    }
}
