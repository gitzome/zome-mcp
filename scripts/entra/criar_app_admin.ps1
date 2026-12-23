<#
.SYNOPSIS
  Cria a app "Zome MCP Admin" (login SSO da SPA /admin). Single tenant, 1 secret, "Assignment required" LIGADO:
  so entram os utilizadores atribuidos (1 ou 2). NAO apaga nada.

.DESCRIPTION
  Porque e uma app separada da do Broker: a app do Broker deixa entrar qualquer utilizador zome.pt (o acesso e decidido
  pela BD mcp), enquanto o /admin tem de ficar restrito a poucas pessoas, e "Assignment required" e por app.
  Redirect: {PublicBaseUrl}/admin/signin-oidc (+ localhost). Permissoes delegadas Graph: openid profile email.

  O secret so aparece no ecra no fim. Nunca o guardes no repositorio.

.EXAMPLE
  .\criar_app_admin.ps1 -TenantId <guid> -Admins andre.ferreira@zome.pt,nuno.pinto@zome.pt,bruno.braz@zome.pt,tiago.veloso@zome.pt -WhatIf
  .\criar_app_admin.ps1 -TenantId <guid> -Admins andre.ferreira@zome.pt,nuno.pinto@zome.pt,bruno.braz@zome.pt,tiago.veloso@zome.pt
  .\criar_app_admin.ps1 -TenantId <guid> -SoRedirect -PublicBaseUrl https://outro.zome.pt

.NOTES
  Requer Microsoft.Graph (Install-Module Microsoft.Graph -Scope CurrentUser) e Application Administrator +
  Privileged Role Administrator (ou Global Administrator) para o consentimento.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$TenantId,
    [string[]]$Admins = @(),                                           # UPNs/emails a atribuir (1 ou 2)
    [string]$PublicBaseUrl = 'https://mcp.zome.pt',
    [string]$NomeApp = 'Zome MCP Admin',
    [string[]]$RedirectLocal = @(),  # '' para nao registar
    [int]$ValidadeSecretMeses = 24,
    [switch]$SoRedirect,
    [switch]$SemConsentimentoAdmin
)

$ErrorActionPreference = 'Stop'

$PublicBaseUrl = $PublicBaseUrl.TrimEnd('/')
$u = [Uri]$PublicBaseUrl
if ($u.Scheme -ne 'https' -and -not ($u.Scheme -eq 'http' -and $u.Host -in @('localhost', '127.0.0.1'))) {
    throw "PublicBaseUrl tem de ser https (http so para localhost). Recebido: $PublicBaseUrl"
}
if ($u.AbsolutePath -ne '/') { throw "PublicBaseUrl so pode ter a origem (sem caminho): $PublicBaseUrl" }
$redirects = @("$PublicBaseUrl/admin/signin-oidc")
foreach ($r in $RedirectLocal) { if ($r -and $r -notin $redirects) { $redirects += $r } }

Import-Module Microsoft.Graph.Authentication, Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Users
$scopes = @('Application.ReadWrite.All', 'User.Read.All', 'AppRoleAssignment.ReadWrite.All')
if (-not $SemConsentimentoAdmin) { $scopes += 'DelegatedPermissionGrant.ReadWrite.All' }
Connect-MgGraph -TenantId $TenantId -Scopes $scopes -NoWelcome
if ((Get-MgContext).TenantId -ne $TenantId) { throw 'Ligado ao tenant errado.' }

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

if (Get-MgApplication -Filter "displayName eq '$NomeApp'") { throw "Ja existe '$NomeApp'. Usa -SoRedirect ou apaga-a primeiro." }
if (-not $PSCmdlet.ShouldProcess($TenantId, "Criar app '$NomeApp' (assignment required) com redirect $($redirects -join ', ') e atribuir: $($Admins -join ', ')")) { return }

# resolver os utilizadores ANTES de criar nada
$users = foreach ($a in $Admins) {
    $x = Get-MgUser -Filter "userPrincipalName eq '$a' or mail eq '$a'"
    if (@($x).Count -ne 1) { throw "Utilizador '$a' nao encontrado (ou ambiguo) no tenant." }
    $x
}

$graphAppId = '00000003-0000-0000-c000-000000000000'
$permIds = @('37f7f235-527c-4136-accd-4a02d197296e', '14dad69e-099b-42c9-810b-d002981feec1', '64a6cdd6-aab1-4aaf-94b8-3cc8405e90d0') # openid, profile, email

$app = New-MgApplication -DisplayName $NomeApp -SignInAudience 'AzureADMyOrg' `
    -Web @{ RedirectUris = $redirects; ImplicitGrantSettings = @{ EnableIdTokenIssuance = $false; EnableAccessTokenIssuance = $false } } `
    -RequiredResourceAccess @(@{ ResourceAppId = $graphAppId; ResourceAccess = @($permIds | ForEach-Object { @{ Id = $_; Type = 'Scope' } }) }) `
    -OptionalClaims @{ IdToken = @(@{ Name = 'email' }, @{ Name = 'upn' }) }

$sp = New-MgServicePrincipal -AppId $app.AppId -AppRoleAssignmentRequired:$true

$secret = Add-MgApplicationPassword -ApplicationId $app.Id -PasswordCredential @{
    DisplayName = 'zome-mcp-admin'
    EndDateTime = (Get-Date).AddMonths($ValidadeSecretMeses)
}
Write-Host "App criada: $NomeApp (appId $($app.AppId))" -ForegroundColor Green

foreach ($usr in $users) {
    New-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $sp.Id -PrincipalId $usr.Id -ResourceId $sp.Id -AppRoleId '00000000-0000-0000-0000-000000000000' | Out-Null
    Write-Host "Atribuido: $($usr.UserPrincipalName)" -ForegroundColor Green
}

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
    if ($feito) { Write-Host 'Consentimento de administrador concedido.' -ForegroundColor Green }
}

Write-Host ''
Write-Host '================ RESUMO (copia agora; o secret nao volta a aparecer) ================' -ForegroundColor Yellow
Write-Host "Tenant ID .......... $TenantId"
Write-Host "Client ID (app) .... $($app.AppId)"
Write-Host "Secret ............. $($secret.SecretText)   (expira $($secret.EndDateTime))"
Write-Host "Redirect URIs ...... $($redirects -join ', ')"
Write-Host "Admins ............. $(($users | ForEach-Object UserPrincipalName) -join ', ')"
Write-Host ''
Write-Host 'Variaveis do servidor (o secret NUNCA vai para o repositorio; server/deploy/.env esta no .gitignore):'
Write-Host "  ZOME__Admin__TenantId=$TenantId"
Write-Host "  ZOME__Admin__ClientId=$($app.AppId)"
Write-Host '  ZOME__Admin__ClientSecret=<o secret acima>'
Write-Host '  ZOME__Admin__RequireAuthentication=true'
Write-Host "  ZOME__Admin__Admins=$(($users | ForEach-Object UserPrincipalName) -join ',')"
Write-Host 'Confirma: Enterprise applications > Zome MCP Admin > Properties > Assignment required = Yes.'
Write-Host 'Regista a data de expiracao do secret num lembrete.'
