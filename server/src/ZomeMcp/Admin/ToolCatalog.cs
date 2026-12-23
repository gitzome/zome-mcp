using System.ComponentModel;
using System.Reflection;
using ModelContextProtocol.Server;

namespace ZomeMcp.Admin;

public sealed record ToolParam(string Nome, string Tipo, bool Obrigatorio, string? Descricao);
public sealed record ToolInfo(string Nome, string? Descricao, bool SoLeitura, IReadOnlyList<ToolParam> Parametros);
public sealed record ResourceInfo(string Uri, string Nome, string? Descricao, string? Mime);
public sealed record ToolCatalogDto(IReadOnlyList<ToolInfo> Ferramentas, IReadOnlyList<ResourceInfo> Recursos);

/// <summary>Lista as ferramentas e recursos que o MCP expoe, lidos por reflexao dos mesmos tipos que o servidor regista
/// (assim a SPA nunca fica desatualizada em relacao ao que os assistentes veem).</summary>
public static class ToolCatalog
{
    public static ToolCatalogDto Build()
    {
        var ferramentas = typeof(ZomeTools).GetMethods(BindingFlags.Public | BindingFlags.Instance)
            .Select(m => (m, a: m.GetCustomAttribute<McpServerToolAttribute>())).Where(x => x.a != null)
            .Select(x => new ToolInfo(
                string.IsNullOrWhiteSpace(x.a!.Name) ? x.m.Name : x.a.Name!,
                x.m.GetCustomAttribute<DescriptionAttribute>()?.Description,
                x.a.ReadOnly,
                x.m.GetParameters().Where(p => p.ParameterType != typeof(CancellationToken))
                    .Select(p => new ToolParam(p.Name ?? "", TypeName(p.ParameterType), !p.IsOptional && !p.HasDefaultValue && Nullable.GetUnderlyingType(p.ParameterType) == null,
                        p.GetCustomAttribute<DescriptionAttribute>()?.Description)).ToList()))
            .OrderBy(t => t.Nome, StringComparer.Ordinal).ToList();
        var recursos = typeof(ZomeResources).GetMethods(BindingFlags.Public | BindingFlags.Instance)
            .Select(m => (m, a: m.GetCustomAttribute<McpServerResourceAttribute>())).Where(x => x.a != null)
            .Select(x => new ResourceInfo(x.a!.UriTemplate ?? "", x.a.Name ?? x.m.Name, x.m.GetCustomAttribute<DescriptionAttribute>()?.Description, x.a.MimeType)).ToList();
        return new ToolCatalogDto(ferramentas, recursos);
    }

    private static string TypeName(Type t)
    {
        t = Nullable.GetUnderlyingType(t) ?? t;
        return t == typeof(string) ? "texto" : t == typeof(int) || t == typeof(long) ? "inteiro" : t == typeof(bool) ? "booleano" : t == typeof(double) || t == typeof(decimal) ? "numero" : t.Name;
    }
}
