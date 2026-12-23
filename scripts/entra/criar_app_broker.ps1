<#
.SYNOPSIS
  Cria a UNICA app do modelo "Broker": Zome MCP Broker (Web, single tenant, 1 redirect, 1 secret).
  NAO apaga nada.
  Modo -SoRedirect: so acrescenta/substitui o redirect URI (util quando o URL do tunel muda).

.DESCRIPTION
  No modelo Broker o MCP e o Authorization Server dos clientes (ChatGPT/Claude) e o Entra so faz o login.
  Por isso basta UMA app: redirect {PublicBaseUrl}/oauth/callback, secret, permissoes delegadas
  Microsoft Graph openid/profile/email (com consentimento de administrador). Sem "Expose an API".
  "Assignment required" fica desligado: quem decide o acesso e a BD mcp (acl.principal + acl.grant_manual, geridos na SPA /admin).

  O secret so aparece no ecra no fim. Nunca o guardes no repositorio.

.EXAMPLE
  .\criar_app_broker.ps1 -TenantId <guid do tenant Zome> -WhatIf
  .\criar_app_broker.ps1 -TenantId <guid do tenant Zome>
  .\criar_app_broker.ps1 -TenantId <guid> -SoRedirect -PublicBaseUrl https://outro.zome.pt

.NOTES
  Requer modulos Microsoft.Graph.Authentication, Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns
  (Install-Module Microsoft.Graph -Scope CurrentUser) e um utilizador Application Administrator +
  Privileged Role Administrator (ou Global Administrator) para o consentimento.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$TenantId,                  # GUID do tenant Entra da Zome (Portal Azure > Entra ID > Overview)
    [string]$PublicBaseUrl = 'https://mcp.zome.pt',
    [string]$NomeApp = 'Zome MCP Broker',
    [string[]]$RedirectLocal = @(),   # ex.: http://localhost:8088/oauth/callback para testar local; '' = so producao
    [int]$ValidadeSecretMeses = 480,   # 40 anos; se o tenant recusar, o script tenta 24 meses
    [switch]$SoRedirect,
    [switch]$SemConsentimentoAdmin
)

$ErrorActionPreference = 'Stop'

# --- validar o URL publico
$PublicBaseUrl = $PublicBaseUrl.TrimEnd('/')
$u = [Uri]$PublicBaseUrl
if ($u.Scheme -ne 'https' -and -not ($u.Scheme -eq 'http' -and $u.Host -in @('localhost', '127.0.0.1'))) {
    throw "PublicBaseUrl tem de ser https (http so para localhost). Recebido: $PublicBaseUrl"
}
if ($u.AbsolutePath -ne '/') { throw "PublicBaseUrl so pode ter a origem (sem caminho): $PublicBaseUrl" }
$redirects = @("$PublicBaseUrl/oauth/callback")
foreach ($r in $RedirectLocal) { if ($r -and $r -notin $redirects) { $redirects += $r } }

Import-Module Microsoft.Graph.Authentication, Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns
$scopes = @('Application.ReadWrite.All')
if (-not $SemConsentimentoAdmin) { $scopes += 'DelegatedPermissionGrant.ReadWrite.All' }
Connect-MgGraph -TenantId $TenantId -Scopes $scopes -NoWelcome
if ((Get-MgContext).TenantId -ne $TenantId) { throw "Ligado ao tenant errado." }

# ---------------------------------------------------------------- modo so-redirect
if ($SoRedirect) {
    $app = Get-MgApplication -Filter "displayName eq '$NomeApp'"
    if (-not $app) { throw "Nao encontrei a app '$NomeApp'. Corre o script sem -SoRedirect." }
    if (@($app).Count -gt 1) { throw "Ha mais de uma app '$NomeApp'. Resolve no portal." }
    if ($PSCmdlet.ShouldProcess($NomeApp, "Substituir redirect URIs por: $($redirects -join ', ')")) {
        Update-MgApplication -ApplicationId $app.Id -Web @{ RedirectUris = $redirects }
        Write-Host "Redirect URIs atualizados: $($redirects -join ', ')" -ForegroundColor Green
    }
    return
}

# ---------------------------------------------------------------- criar a app do Broker
if (Get-MgApplication -Filter "displayName eq '$NomeApp'") { throw "Ja existe '$NomeApp'. Usa -SoRedirect para mudar o redirect, ou apaga-a primeiro." }
if (-not $PSCmdlet.ShouldProcess($TenantId, "Criar app '$NomeApp' com redirect $($redirects -join ', ')")) { return }

# Microsoft Graph (appId fixo) e ids dos scopes delegados openid, profile, email
$graphAppId = '00000003-0000-0000-c000-000000000000'
$permIds = @{
    openid  = '37f7f235-527c-4136-accd-4a02d197296e'
    profile = '14dad69e-099b-42c9-810b-d002981feec1'
    email   = '64a6cdd6-aab1-4aaf-94b8-3cc8405e90d0'
}

$app = New-MgApplication -DisplayName $NomeApp -SignInAudience 'AzureADMyOrg' `
    -Web @{ RedirectUris = $redirects } `
    -RequiredResourceAccess @(@{
        ResourceAppId  = $graphAppId
        ResourceAccess = @($permIds.Values | ForEach-Object { @{ Id = $_; Type = 'Scope' } })
    }) `
    -OptionalClaims @{ IdToken = @(@{ Name = 'email' }, @{ Name = 'upn' }) }

$sp = New-MgServicePrincipal -AppId $app.AppId -AppRoleAssignmentRequired:$false
$secret = $null
foreach ($meses in @($ValidadeSecretMeses, 24)) {
    try {
        $secret = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{
            DisplayName = 'zome-mcp-broker'
            EndDateTime = (Get-Date).AddMonths($meses)
        }
        if ($meses -ne $ValidadeSecretMeses) { Write-Warning "O tenant recusou $ValidadeSecretMeses meses; secret criado com $meses meses. Regista a expiracao." }
        break
    } catch {
        if ($meses -eq 24) { throw }
        Write-Warning "Validade de $meses meses recusada ($($_.Exception.Message)); a tentar 24 meses."
    }
}
Write-Host "App criada: $NomeApp (appId $($app.AppId))" -ForegroundColor Green

if (-not $SemConsentimentoAdmin) {
    $graphSp = Get-MgServicePrincipal -Filter "appId eq '$graphAppId'"
    $feito = $false
    for ($i = 1; $i -le 6 -and -not $feito; $i++) {
        try {
            New-MgOauth2PermissionGrant -ClientId $sp.Id -ConsentType 'AllPrincipals' -ResourceId $graphSp.Id -Scope 'openid profile email' | Out-Null
            $feito = $true
        } catch {
            Start-Sleep -Seconds 5
            if ($i -eq 6) { Write-Warning "Consentimento falhou: $($_.Exception.Message). Faz 'Grant admin consent' no portal (API permissions)." }
        }
    }
    if ($feito) { Write-Host 'Consentimento de administrador concedido (openid profile email).' -ForegroundColor Green }
}

# ---------------------------------------------------------------- resumo
Write-Host ''
Write-Host '================ RESUMO (copia agora; o secret nao volta a aparecer) ================' -ForegroundColor Yellow
Write-Host "Tenant ID .......... $TenantId"
Write-Host "Client ID (app) .... $($app.AppId)"
Write-Host "Secret ............. $($secret.SecretText)   (expira $($secret.EndDateTime))"
Write-Host "Redirect URIs ...... $($redirects -join ', ')"
Write-Host ''
Write-Host 'Variaveis do servidor (o secret NUNCA vai para o repositorio):'
Write-Host "  ENTRA_TENANT_ID=$TenantId"
Write-Host "  ENTRA_CLIENT_ID=$($app.AppId)"
Write-Host '  ENTRA_CLIENT_SECRET=<o secret acima>'
Write-Host "  MCP_HOST=$($u.Host)"
Write-Host '(em server/deploy/.env; o ficheiro esta no .gitignore)'
Write-Host ''
Write-Host 'Confirma no portal: Enterprise applications > ' -NoNewline; Write-Host "$NomeApp > Properties > Assignment required = No."
Write-Host 'Se o URL mudar:  .\criar_app_broker.ps1 -TenantId <guid> -SoRedirect -PublicBaseUrl <novo URL>'
Write-Host 'Regista a data de expiracao do secret num lembrete.'
