<#
.SYNOPSIS
  Cria as DUAS apps no Entra de uma vez: "Zome MCP Broker" (login dos clientes MCP) e "Zome MCP Admin" (SSO da SPA /admin).
  Chama criar_app_broker.ps1 e criar_app_admin.ps1 (na mesma pasta). NAO apaga nada.

.EXAMPLE
  .\criar_apps.ps1 -TenantId <guid> -Admins andre.ferreira@zome.pt,nuno.pinto@zome.pt,bruno.braz@zome.pt,tiago.veloso@zome.pt -WhatIf     # simulacao
  .\criar_apps.ps1 -TenantId <guid> -Admins andre.ferreira@zome.pt,nuno.pinto@zome.pt,bruno.braz@zome.pt,tiago.veloso@zome.pt

.NOTES
  Requer Microsoft.Graph (Install-Module Microsoft.Graph -Scope CurrentUser) e Application Administrator +
  Privileged Role Administrator (ou Global Administrator). Os 2 secrets aparecem no ecra (um resumo por app):
  copia-os para server/deploy/.env (gitignored). Nunca para o repositorio.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$TenantId,
    [Parameter(Mandatory = $true)][string[]]$Admins,       # 1 ou 2 utilizadores com acesso ao /admin
    [string]$PublicBaseUrl = 'https://mcp.zome.pt',
    [string]$RedirectLocalBase = 'http://localhost:8088',  # '' para nao registar redirects locais
    [string]$TunelUrl = 'https://recognised-alloy-respected-distant.trycloudflare.com',  # so Broker (o /admin nao passa no tunel); '' = sem tunel
    [switch]$SemConsentimentoAdmin
)
$ErrorActionPreference = 'Stop'
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$local = $RedirectLocalBase.TrimEnd('/')
$comum = @{ TenantId = $TenantId; PublicBaseUrl = $PublicBaseUrl; SemConsentimentoAdmin = $SemConsentimentoAdmin; WhatIf = [bool]$WhatIfPreference }

Write-Host '=== 1/2  Zome MCP Broker ===' -ForegroundColor Cyan
& "$aqui\criar_app_broker.ps1" @comum -RedirectLocal @(@($(if ($local) { "$local/oauth/callback" }), $(if ($TunelUrl) { $TunelUrl.TrimEnd('/') + '/oauth/callback' })) | Where-Object { $_ })

Write-Host ''
Write-Host '=== 2/2  Zome MCP Admin (SPA) ===' -ForegroundColor Cyan
& "$aqui\criar_app_admin.ps1" @comum -Admins $Admins -RedirectLocal @(@($(if ($local) { "$local/admin/signin-oidc" })) | Where-Object { $_ })

Write-Host ''
Write-Host 'Feito. Copia os 2 secrets para server/deploy/.env e diz-me quando estiver, para eu ligar o servidor.' -ForegroundColor Green
