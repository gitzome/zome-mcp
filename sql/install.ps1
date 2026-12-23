<#
.SYNOPSIS
  Instala (ou reinstala, e idempotente) o pipeline zombi -> mcp: BD, tabelas, ETL automatico, 1.a carga,
  seguranca (acl/sem) e o login de runtime do servidor MCP. Nada fica "para correr a mao" depois disto.

.EXAMPLE
  # Windows auth (na VM do SQL Server):
  .\install.ps1 -Server MHMBI01 -MasterEmail o.meu.email@zome.pt
  # SQL auth (a password vem da variavel MCP_SQL_PASSWORD ou e pedida; nunca na linha de comandos):
  $env:MCP_SQL_PASSWORD = '...' ; .\install.ps1 -Server 10.252.0.228 -User sa_ou_admin -MasterEmail o.meu.email@zome.pt
  # recomecar do zero (apaga a BD mcp e as event notifications):
  .\install.ps1 -Server MHMBI01 -Clean

.NOTES
  Precisa de sqlcmd.exe e de um login SYSADMIN (cria BD, event notification de servidor, logins, job).
  Escreve os segredos do servidor MCP em ..\server\deploy\.env (ignorado pelo git). Nao os imprime.
  Na 1.a execucao a carga demora alguns minutos (zombi ~1,6 GB).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Server,
    [string]$User,                                   # vazio = autenticacao Windows
    [string]$MasterEmail,                            # primeiro MASTER (tem de existir em zombi.dbo.utilizador)
    [switch]$Clean,                                  # corre 99_cleanup antes (apaga a BD mcp!)
    [switch]$SkipFirstLoad,
    [int]$LoadTimeoutMinutes = 60,
    [string]$RuntimeLogin = 'mcp_runtime_login',
    [string]$EnvFile = ''
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
if (-not $EnvFile) { $EnvFile = Join-Path $here '..\server\deploy\.env' }

function Step($m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "   OK  $m" -ForegroundColor Green }
function Warn($m) { Write-Host "   !!  $m" -ForegroundColor Yellow }

# --- sqlcmd -------------------------------------------------------------------------------------------------
$sqlcmd = (Get-Command sqlcmd.exe -ErrorAction SilentlyContinue).Source
if (-not $sqlcmd) { throw 'sqlcmd.exe nao encontrado. Instalar "Microsoft Command Line Utilities for SQL Server" (ou correr isto na VM, onde o SSMS esta).' }

if ($User) {
    $pw = $env:MCP_SQL_PASSWORD
    if (-not $pw) {
        $sec = Read-Host "Password de $User" -AsSecureString
        $pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
    $env:SQLCMDPASSWORD = $pw          # so no ambiente deste processo (nao aparece na linha de comandos)
    $auth = @('-U', $User)
} else { $auth = @('-E') }
$base = @('-S', $Server, '-C', '-b', '-I', '-f', '65001') + $auth      # -b: abortar no 1.o erro; -C: confiar no certificado

function Invoke-File([string]$file, [string[]]$extra = @()) {
    $ErrorActionPreference = 'Continue'   # PS 5.1: stderr do sqlcmd nao e excepcao; decide-se pelo exit code
    $out = & $sqlcmd @base @extra -i $file 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0) { $out | ForEach-Object { Write-Host "   $_" -ForegroundColor Red }; throw "Falhou: $(Split-Path $file -Leaf) (sqlcmd exit $code)" }
    return $out
}
function Invoke-Query([string]$q, [string]$db = 'master') {
    $ErrorActionPreference = 'Continue'
    $out = & $sqlcmd @base -d $db -h -1 -W -Q "SET NOCOUNT ON; $q" 2>&1
    if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { Write-Host "   $_" -ForegroundColor Red }; throw "Query falhou (sqlcmd exit $LASTEXITCODE): $q" }
    return (($out | Out-String).Trim())
}
# SQL com segredos: enviado por stdin (nem linha de comandos, nem ficheiro)
function Invoke-Stdin([string]$sql, [string]$db = 'master') {
    $ErrorActionPreference = 'Continue'
    $out = $sql | & $sqlcmd @base -d $db 2>&1
    if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { Write-Host "   $_" -ForegroundColor Red }; throw "Bloco SQL falhou (sqlcmd exit $LASTEXITCODE)." }
}
function New-Secret([int]$len) {
    $chars = [char[]]('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789')
    $bytes = New-Object byte[] ($len); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Get-EnvValue([string]$name) {
    if (Test-Path $EnvFile) { $m = Select-String -Path $EnvFile -Pattern "^$name=(.*)$" | Select-Object -First 1; if ($m) { return $m.Matches[0].Groups[1].Value } }
}

# --- 0. Pre-requisitos ---------------------------------------------------------------------------------------
Step 'A verificar a instancia'
$info = Invoke-Query "SELECT CONCAT(@@SERVERNAME, '|', CAST(SERVERPROPERTY('Edition') AS nvarchar(100)), '|', CAST(SERVERPROPERTY('EngineEdition') AS int), '|', IS_SRVROLEMEMBER('sysadmin'), '|', ISNULL(CAST(DB_ID('zombi') AS varchar(10)), 'NULL'))"
$p = $info.Trim().Split('|')
Ok "instancia $($p[0]) ($($p[1]))"
if ($p[3] -ne '1') { throw 'O login tem de ser sysadmin.' }
if ($p[4] -eq 'NULL') { throw 'A BD de origem "zombi" nao existe nesta instancia.' }

# --- 1. Estrutura -------------------------------------------------------------------------------------------
if ($Clean) { Step '99_cleanup (apaga a BD mcp)'; Invoke-File (Join-Path $here '99_cleanup.sql') | Out-Null; Ok 'limpo' }
foreach ($f in '10_mcp_core.sql', '11_mcp_event_queue.sql', '12_mcp_etl.sql') {
    Step $f; Invoke-File (Join-Path $here $f) | Out-Null; Ok 'aplicado'
}

# --- 2. Execucao automatica: ja ficou instalada no 11 (procedure ativada pela fila de eventos + timer do Service Broker).
#     Nao ha SQL Agent, tarefas agendadas nem scripts externos no runtime.

# --- 3. Manifesto + 1.a carga -------------------------------------------------------------------------------
Step 'Manifesto de tabelas/colunas da origem'
Invoke-Query 'EXEC etl.usp_seed_manifest;' 'mcp' | Out-Null; Ok 'registado (o ETL tambem o faz sozinho em cada carga)'
$pend = Invoke-Query "SELECT (SELECT COUNT(*) FROM etl.column_manifest WHERE is_included = 0 AND reason = N'novo - rever') + (SELECT COUNT(*) FROM etl.table_manifest WHERE is_included = 0 AND reason = N'novo - rever')" 'mcp'
if ($pend -ne '0') { Warn "$pend tabela(s)/coluna(s) novas na origem por rever (is_included = 0, 'novo - rever'): nao entram ate serem aprovadas." }

if (-not $SkipFirstLoad) {
    Step '1.a carga zombi -> mcp (pode demorar varios minutos)'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    # corre em sessao propria; o instalador acompanha o estado em etl.etl_run
    $job = Start-Job -ScriptBlock { param($sqlcmd, $base, $env_pw) $ErrorActionPreference = 'Continue'; if ($env_pw) { $env:SQLCMDPASSWORD = $env_pw }; & $sqlcmd @base -d mcp -Q 'EXEC etl.usp_run;' 2>&1 } -ArgumentList $sqlcmd, $base, $env:SQLCMDPASSWORD
    while ($job.State -eq 'Running') {
        if ($sw.Elapsed.TotalMinutes -gt $LoadTimeoutMinutes) { Stop-Job $job; throw "A carga excedeu $LoadTimeoutMinutes min." }
        Start-Sleep 10; Write-Host ("   ... {0:mm\:ss}" -f $sw.Elapsed)
    }
    Receive-Job $job | Out-Null; Remove-Job $job
    $last = Invoke-Query 'SELECT TOP 1 CONCAT(status, N''|'', ISNULL(tables_loaded, 0), N''|'', ISNULL(rows_loaded, 0), N''|'', ISNULL(message, N'''')) FROM etl.etl_run ORDER BY run_id DESC' 'mcp'
    $r = $last.Split('|', 4)
    if ($r[0] -ne 'success') { throw "A carga terminou com estado '$($r[0])': $($r[3])`n(ver mcp.etl.etl_run / etl.run_table)" }
    Ok ("{0} tabelas, {1:N0} linhas em {2:mm\:ss}" -f $r[1], [int64]$r[2], $sw.Elapsed)
    if ($r[3]) { Warn "avisos: $($r[3])" }
}

# --- 4. Seguranca e camada semantica -------------------------------------------------------------------------
foreach ($f in '14_mcp_acl.sql', '15_mcp_sem_views.sql', '16_mcp_access_admin.sql', '18_mcp_oauth.sql', '19_mcp_kb.sql', '20_mcp_nivel_equipa.sql') {
    if ($SkipFirstLoad -and $f -like '15*') { Warn 'Sem carga: 15_mcp_sem_views.sql adiado (precisa de raw.*).'; continue }
    Step $f; Invoke-File (Join-Path $here $f) | Out-Null; Ok 'aplicado'
}

# --- 5. Login de runtime + segredo (gerados, escritos so em .env) ----------------------------------------------
Step 'Login de leitura do servidor MCP e segredo de sessao'
$pwdRt = Get-EnvValue 'MCP_RUNTIME_PASSWORD'; $secret = Get-EnvValue 'ZOME_SESSION_SECRET'
$fresh = (-not $pwdRt) -or (-not $secret)
if ($fresh) { $pwdRt = New-Secret 32; $secret = New-Secret 48 }
$sqlLogin = @"
SET NOCOUNT ON;
IF SUSER_ID(N'$RuntimeLogin') IS NULL CREATE LOGIN [$RuntimeLogin] WITH PASSWORD = N'$pwdRt', CHECK_POLICY = ON, DEFAULT_DATABASE = mcp;
ELSE ALTER LOGIN [$RuntimeLogin] WITH PASSWORD = N'$pwdRt';
GO
USE mcp;
IF USER_ID(N'mcp_runtime_user') IS NULL CREATE USER mcp_runtime_user FOR LOGIN [$RuntimeLogin];
IF IS_ROLEMEMBER(N'mcp_runtime', N'mcp_runtime_user') <> 1 ALTER ROLE mcp_runtime ADD MEMBER mcp_runtime_user;
EXEC acl.sp_set_secret N'$secret';
GO
"@
Invoke-Stdin $sqlLogin
if ($fresh) {
    $dir = Split-Path $EnvFile -Parent; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $hostPart = $Server
    $conn = "Server=$hostPart;Database=mcp;User Id=$RuntimeLogin;Password=$pwdRt;Encrypt=true;TrustServerCertificate=true"
    @(
        '# Gerado por sql/install.ps1. NAO fazer commit. TrustServerCertificate=true: trocar pelo certificado real quando existir.',
        "ZOME_CONNECTION_STRING=$conn",
        "ZOME_SESSION_SECRET=$secret",
        "MCP_RUNTIME_PASSWORD=$pwdRt",
        'MCP_HOST=mcp.exemplo.pt', 'ENTRA_TENANT_ID=', 'ENTRA_CLIENT_ID=', 'ALLOWED_EMAIL_DOMAIN=zome.pt', 'MAX_ROWS=500'
    ) | Set-Content -Path $EnvFile -Encoding UTF8
    Ok "segredos novos escritos em $EnvFile (preencher MCP_HOST e ENTRA_*)"
} else { Ok "login/segredo reaplicados com os valores ja existentes em $EnvFile" }

# --- 5b. Login da SPA de administracao (role mcp_admin; diferente do login de leitura) -------------------------------
$pwdAdm = Get-EnvValue 'MCP_ADMIN_PASSWORD'
$newAdm = -not $pwdAdm
if ($newAdm) { $pwdAdm = New-Secret 32 }
Invoke-Stdin @"
SET NOCOUNT ON;
IF SUSER_ID(N'mcp_admin_login') IS NULL CREATE LOGIN [mcp_admin_login] WITH PASSWORD = N'$pwdAdm', CHECK_POLICY = ON, DEFAULT_DATABASE = mcp;
ELSE ALTER LOGIN [mcp_admin_login] WITH PASSWORD = N'$pwdAdm';
GO
USE mcp;
IF USER_ID(N'mcp_admin_user') IS NULL CREATE USER mcp_admin_user FOR LOGIN [mcp_admin_login];
IF IS_ROLEMEMBER(N'mcp_admin', N'mcp_admin_user') <> 1 ALTER ROLE mcp_admin ADD MEMBER mcp_admin_user;
GO
"@
if ($newAdm) {
    Add-Content -Path $EnvFile -Encoding UTF8 -Value @(
        "MCP_ADMIN_PASSWORD=$pwdAdm",
        "ZOME_ADMIN_CONNECTION_STRING=Server=$Server;Database=mcp;User Id=mcp_admin_login;Password=$pwdAdm;Encrypt=true;TrustServerCertificate=true")
    Ok "login mcp_admin_login criado; ligacao escrita em $EnvFile"
} else { Ok 'login mcp_admin_login reaplicado' }

# --- 6. Primeiro MASTER -----------------------------------------------------------------------------------------
if ($MasterEmail) {
    Step "MASTER: $MasterEmail"
    $e = $MasterEmail.Replace("'", "''").Trim().ToLowerInvariant()
    $n = Invoke-Query "SELECT COUNT(*) FROM acl.principal WHERE email_norm = N'$e'" 'mcp'
    if ($n -eq '0') { Warn 'Esse email nao existe em acl.principal (tem de existir em zombi.dbo.utilizador e ter passado pela carga). Nao atribuido.' }
    else {
        Invoke-Query "IF NOT EXISTS (SELECT 1 FROM acl.grant_manual g JOIN acl.principal p ON p.principal_id = g.principal_id WHERE p.email_norm = N'$e' AND g.nivel = 'master' AND g.revoked = 0) INSERT acl.grant_manual (principal_id, nivel, granted_by, motivo) SELECT principal_id, 'master', N'install.ps1', N'primeiro master' FROM acl.principal WHERE email_norm = N'$e'" 'mcp' | Out-Null
        Ok 'grant master atribuido'
    }
} else { Warn 'Sem -MasterEmail: ninguem tem acesso ate haver um grant (acl.grant_manual / futura SPA).' }

# --- 7. Resumo --------------------------------------------------------------------------------------------------
Step 'Estado final'
Write-Host (Invoke-Query "SELECT CONCAT(N'event notification: ', (SELECT COUNT(*) FROM sys.server_event_notifications WHERE name = N'en_mcp_events'), N' | views sem: ', (SELECT COUNT(*) FROM sys.views WHERE schema_id = SCHEMA_ID(N'sem')), N' | ultimo run: ', ISNULL((SELECT TOP 1 status FROM etl.etl_run ORDER BY run_id DESC), N'(nenhum)'))" 'mcp')
Write-Host "`nProcesso automatico: evento de rename da zombi -> etl.run_request -> procedure ativada (debounce) -> etl.usp_tick -> etl.usp_run -> swap raw -> views sem."
Write-Host 'Acompanhar: SELECT TOP 5 * FROM mcp.etl.etl_run ORDER BY 1 DESC;  /  mcp.etl.event_log  /  mcp.etl.run_request'
