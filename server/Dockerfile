# Build context: pasta server/  (docker build -t zome-mcp server)
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY src/ZomeMcp/ZomeMcp.csproj src/ZomeMcp/
RUN dotnet restore src/ZomeMcp/ZomeMcp.csproj
COPY src/ZomeMcp/ src/ZomeMcp/
RUN dotnet publish src/ZomeMcp/ZomeMcp.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
# ICU: o Microsoft.Data.SqlClient precisa de globalizacao no Linux
RUN apt-get update && apt-get install -y --no-install-recommends curl libicu72 && rm -rf /var/lib/apt/lists/*
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    ZOME_MODE=http
USER $APP_UID
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://localhost:8080/healthz || exit 1
ENTRYPOINT ["dotnet", "ZomeMcp.dll", "--http"]
