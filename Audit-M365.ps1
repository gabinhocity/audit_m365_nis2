<#
.SYNOPSIS
  Audit M365 NIS 2 : audit de sécurité Microsoft 365 en lecture seule, avec un rapport HTML en français.
.DESCRIPTION
  Le script lit la configuration et écrit un rapport sur votre ordinateur. Il ne modifie rien.
  Il interroge Microsoft et, pour SPF et DMARC, le service DNS public de Google (nom de domaine seulement).
  Compte conseillé : rôle « Lecteur général ». La première fois, un administrateur général doit accepter les autorisations de lecture.
.PARAMETER Sans
  Services à ne pas interroger : Exchange, SharePoint, Teams.
.PARAMETER Code
  Connexion avec un code à saisir sur un autre appareil, au lieu du navigateur de cet ordinateur.
.PARAMETER Dossier
  Dossier où écrire le rapport. Par défaut, le dossier Documents.
.PARAMETER SansRegles
  Ne lit pas les règles de boîte aux lettres, ce qui est plus rapide avec beaucoup de boîtes.
.PARAMETER SansOuvrir
  N'ouvre pas le rapport à la fin.
.PARAMETER JetonGraph
  Jeton d'accès Microsoft Graph déjà obtenu, pour une utilisation automatisée.
.EXAMPLE
  .\Audit-M365.ps1
.EXAMPLE
  .\Audit-M365.ps1 -Sans Teams,SharePoint
.LINK
  https://www.gabinhocity.eu/
#>
[CmdletBinding()]
param(
    [ValidateSet('Exchange', 'SharePoint', 'Teams')][string[]]$Sans = @(),
    [switch]$Code,
    [string]$Dossier = [Environment]::GetFolderPath('MyDocuments'),
    [switch]$SansRegles,
    [switch]$SansOuvrir,
    [securestring]$JetonGraph,
    # Réservé au script, qui se relance lui-même pour isoler chaque module Microsoft
    [Parameter(DontShow)][string]$Service,
    [Parameter(DontShow)][string]$Echange
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Version = '0.4'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Resultats = [ordered]@{}

# ---------- Outils communs ----------
# États : imp = important, cor = à corriger, ok = conforme, man = à vérifier, na = sans objet
function Etat([string]$e, [string]$texte, $concernes = @()) {
    $l = @($concernes | Where-Object { $_ })
    [pscustomobject]@{ e = $e; r = $texte; c = @($l | Select-Object -First 100); n = $l.Count }
}
function Controle([string]$id, [scriptblock]$lecture) {
    try { $r = & $lecture | Select-Object -Last 1; if (-not $r.e) { throw 'réponse vide' } }
    catch { $r = Etat man "Lecture impossible : $(Raison $_)" }
    $script:Resultats[$id] = $r
    $couleur = @{ imp = 'Red'; cor = 'Yellow'; ok = 'Green'; man = 'Cyan'; na = 'DarkGray' }[$r.e]
    $mot = @{ imp = 'Important '; cor = 'A corriger'; ok = 'Conforme  '; man = 'A vérifier'; na = 'Sans objet' }[$r.e]
    Write-Host "  $mot" -ForegroundColor $couleur -NoNewline; Write-Host "  $id : $($r.r)"
}
function Raison($erreur) {
    $x = $erreur.Exception; while ($x -is [AggregateException] -and $x.InnerException) { $x = $x.InnerException }
    $m = "$($x.Message)"
    if ($m -match 'RequestFromNonPremiumTenant|NonPremium|premium license') { return 'il faut une licence Entra ID P1.' }
    if ($m -match '^HTTP 403|Forbidden|Authorization_RequestDenied|UnauthorizedAccess|Access.?Denied') { return 'le compte utilisé n''a pas le droit de lire ce réglage.' }
    if ($m -match 'No valid OAuth') { return 'la page de connexion n''a pas été validée à temps. Relancez le script.' }
    if ($m -match 'is not recognized|n.est pas reconnu') { return 'le compte utilisé n''a pas accès à cette commande.' }
    $m = ($m -replace '\s+', ' ').Trim()
    if ($m.Length -gt 160) { $m = $m.Substring(0, 160) + '…' }
    $m
}
function Pluriel([int]$n, [string]$un, [string]$plusieurs) { if ($n -gt 1) { "$n $plusieurs" } else { "$n $un" } }

# ---------- Exchange, SharePoint et Teams : chacun dans son propre processus ----------
if ($Service) {
    $ctx = Get-Content -LiteralPath $Echange -Raw -Encoding UTF8 | ConvertFrom-Json
    $sortie = { ConvertTo-Json -InputObject $Resultats -Depth 6 | Set-Content -LiteralPath $Echange -Encoding UTF8 }
    try {
        if ($Service -eq 'Exchange') {
            Import-Module ExchangeOnlineManagement
            $cmd = 'Get-AcceptedDomain', 'Get-Mailbox', 'Get-CASMailbox', 'Get-InboxRule', 'Get-Recipient', 'Get-HostedOutboundSpamFilterPolicy', 'Get-HostedOutboundSpamFilterRule', 'Get-DkimSigningConfig', 'Get-TransportConfig', 'Get-AntiPhishPolicy', 'Get-AntiPhishRule', 'Get-ATPProtectionPolicyRule', 'Get-ATPBuiltInProtectionRule', 'Get-SafeAttachmentRule', 'Get-SafeLinksRule', 'Get-AdminAuditLogConfig', 'Get-OrganizationConfig'
            $p = @{ ShowBanner = $false; UserPrincipalName = $ctx.compte; CommandName = $cmd }
            if ((Get-Command Connect-ExchangeOnline).Parameters.ContainsKey('DisableWAM')) { $p.DisableWAM = $true }
            Connect-ExchangeOnline @p
            $t = (Get-ConnectionInformation | Select-Object -First 1).TenantID
            if ("$t" -ne $ctx.tenant) { throw 'la connexion Exchange concerne une autre organisation.' }

            Controle transfert {
                $internes = @((Get-AcceptedDomain).DomainName | ForEach-Object { "$_".ToLower() })
                $externe = { param($a) $d = ("$a" -replace '^smtp:', '' -split '@')[-1].Trim().ToLower(); $d -and $internes -notcontains $d }
                $boites = @(Get-Mailbox -ResultSize Unlimited)
                $trouves = @(); $echecs = 0
                foreach ($b in $boites) {
                    if ($b.ForwardingSmtpAddress -and (& $externe $b.ForwardingSmtpAddress)) { $trouves += "$($b.PrimarySmtpAddress) vers $("$($b.ForwardingSmtpAddress)" -replace '^smtp:','')" }
                    if ($b.ForwardingAddress) {
                        $d = Get-Recipient -Identity $b.ForwardingAddress -ErrorAction SilentlyContinue
                        if ($d.RecipientTypeDetails -in 'MailContact', 'MailUser', 'GuestMailUser') { $trouves += "$($b.PrimarySmtpAddress) vers $("$($d.ExternalEmailAddress)" -replace '^smtp:','')" }
                    }
                    if (-not $SansRegles) {
                        try {
                            foreach ($r in @(Get-InboxRule -Mailbox $b.UserPrincipalName -WarningAction SilentlyContinue | Where-Object Enabled)) {
                                foreach ($dest in @($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo)) {
                                    if ("$dest" -match '\[SMTP:([^\]]+)\]' -and (& $externe $Matches[1])) { $trouves += "$($b.PrimarySmtpAddress) vers $($Matches[1]) (règle de boîte)" }
                                }
                            }
                        } catch { $echecs++ }
                    }
                }
                $actives = @(Get-HostedOutboundSpamFilterRule | Where-Object State -eq 'Enabled').HostedOutboundSpamFilterPolicy
                $ouvert = @(Get-HostedOutboundSpamFilterPolicy | Where-Object { $_.AutoForwardingMode -eq 'On' -and ($_.IsDefault -or $actives -contains $_.Name) })
                $trouves = @($trouves | Select-Object -Unique)
                $nb = Pluriel @($trouves | ForEach-Object { ($_ -split ' vers ')[0] } | Select-Object -Unique).Count 'boîte transfère' 'boîtes transfèrent'
                if ($trouves -and $ouvert) { return Etat imp "$nb des messages vers l'extérieur, et la stratégie de courrier sortant l'autorise." $trouves }
                if ($trouves) { return Etat cor "$nb des messages vers l'extérieur. La stratégie de courrier sortant les bloque, mais le transfert reste à retirer." $trouves }
                if ($ouvert) { return Etat cor 'Aucun transfert trouvé, mais la stratégie de courrier sortant les autorise.' @($ouvert.Name) }
                if ($SansRegles) { return Etat man 'Aucun transfert sur les boîtes, qui sont bloqués vers l''extérieur. Les règles de boîte n''ont pas été lues.' }
                if ($echecs) { return Etat man "Aucun transfert trouvé, mais les règles de $(Pluriel $echecs 'boîte n''ont' 'boîtes n''ont') pas pu être lues." }
                Etat ok "Aucun transfert sur $(Pluriel $boites.Count 'boîte' 'boîtes'), et ils sont bloqués vers l'extérieur."
            }
            Controle dkim {
                if (-not $ctx.domaines) { return Etat na 'Aucun domaine personnalisé dans cette organisation.' }
                $actifs = @(Get-DkimSigningConfig | Where-Object Enabled | ForEach-Object { "$($_.Domain)".ToLower() })
                $manque = @($ctx.domaines | Where-Object { $actifs -notcontains $_ })
                if ($manque) { return Etat cor "La signature n'est pas activée pour $(Pluriel $manque.Count 'domaine' 'domaines')." $manque }
                Etat ok 'La signature est activée pour tous vos domaines.'
            }
            Controle smtp {
                $coupe = (Get-TransportConfig).SmtpClientAuthenticationDisabled
                $boites = @(Get-CASMailbox -ResultSize Unlimited)
                if (-not $coupe) { return Etat cor 'Autorisé pour toute l''organisation.' }
                $ex = @($boites | Where-Object { $_.SmtpClientAuthenticationDisabled -eq $false } | ForEach-Object { "$($_.PrimarySmtpAddress)" })
                if ($ex) { return Etat cor "Coupé pour l'organisation, mais encore autorisé pour $(Pluriel $ex.Count 'boîte' 'boîtes')." $ex }
                Etat ok 'Coupé pour toute l''organisation.'
            }
            Controle hameconnage {
                if (-not $ctx.defender) { return Etat man 'Il faut une licence Defender for Office 365. Sans elle, seule la protection de base s''applique.' }
                $regles = @(Get-AntiPhishRule | Where-Object State -eq 'Enabled').AntiPhishPolicy
                $modeles = @(Get-ATPProtectionPolicyRule -ErrorAction SilentlyContinue | Where-Object State -eq 'Enabled')
                $pol = @(Get-AntiPhishPolicy | Where-Object { $_.Enabled -and ($_.IsDefault -or $regles -contains $_.Name) -and ($_.EnableTargetedUserProtection -or $_.EnableOrganizationDomainsProtection) })
                if ($modeles) { return Etat ok 'Une stratégie de sécurité prédéfinie de Microsoft est active. Vérifiez qu''elle couvre tout le monde.' @($modeles.Name) }
                if ($pol) { return Etat ok 'La protection contre l''usurpation d''identité est active. Vérifiez qu''elle couvre tout le monde.' @($pol.Name) }
                Etat cor 'Aucune protection contre l''usurpation des dirigeants ou de vos domaines.'
            }
            Controle pieces {
                if (-not $ctx.defender) { return Etat man 'Il faut une licence Defender for Office 365.' }
                $base = Get-ATPBuiltInProtectionRule | Select-Object -First 1
                $sauf = @($base.ExceptIfSentTo) + @($base.ExceptIfSentToMemberOf) + @($base.ExceptIfRecipientDomainIs) | Where-Object { $_ }
                if ($base.State -eq 'Enabled' -and -not $sauf) { return Etat ok 'La protection intégrée de Microsoft est active pour toutes les boîtes.' }
                if ($base.State -eq 'Enabled') { return Etat cor 'La protection intégrée est active, avec des exceptions.' $sauf }
                $a = @(Get-SafeAttachmentRule | Where-Object State -eq 'Enabled').Count; $l = @(Get-SafeLinksRule | Where-Object State -eq 'Enabled').Count
                if ($a -and $l) { return Etat man 'Des règles personnalisées sont actives. Vérifiez qu''elles couvrent toutes les boîtes.' }
                Etat cor 'L''analyse avancée des pièces jointes et des liens n''est pas active.'
            }
            Controle audit {
                $u = (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled; $o = (Get-OrganizationConfig).AuditDisabled
                if (-not $u) { return Etat cor 'Le journal d''audit de l''organisation est désactivé.' }
                if ($o) { return Etat cor 'L''audit des boîtes aux lettres est désactivé pour l''organisation.' }
                Etat ok 'Actif pour l''organisation et les boîtes aux lettres.'
            }
            Disconnect-ExchangeOnline -Confirm:$false
        }
        if ($Service -eq 'SharePoint') {
            Import-Module Microsoft.Online.SharePoint.PowerShell -DisableNameChecking -WarningAction SilentlyContinue
            $p = @{ Url = "https://$($ctx.initial)-admin.sharepoint.com" }
            if ((Get-Command Connect-SPOService).Parameters.ContainsKey('UseSystemBrowser')) { $p.ModernAuth = $true; $p.UseSystemBrowser = $true }
            # La page de connexion n'est valable que peu de temps : une seconde chance si elle expire
            try { Connect-SPOService @p } catch {
                if ("$($_.Exception.Message)" -notmatch 'No valid OAuth') { throw }
                Write-Host '  La connexion a expiré. Une nouvelle page va s''ouvrir.' -ForegroundColor Yellow
                Connect-SPOService @p
            }
            Controle expiration {
                $j = (Get-SPOTenant).RequireAnonymousLinksExpireInDays
                if ($null -eq $j) { throw 'réglage absent de la réponse.' }
                if ($j -le 0) { return Etat cor 'Les liens « Tout le monde » n''expirent jamais.' }
                Etat ok "Les liens « Tout le monde » expirent après $(Pluriel $j 'jour' 'jours')."
            }
            Disconnect-SPOService
        }
        if ($Service -eq 'Teams') {
            Import-Module MicrosoftTeams
            # Sans AccountId : avec ce paramètre, le module tente une connexion silencieuse et n'ouvre pas la page
            $p = @{ TenantId = $ctx.tenant }
            if ((Get-Command Connect-MicrosoftTeams).Parameters.ContainsKey('DisableWAM')) { $p.DisableWAM = $true }
            $cx = Connect-MicrosoftTeams @p
            if ("$($cx.TenantId)" -ne $ctx.tenant) { throw 'la connexion Teams concerne une autre organisation.' }
            Controle teams {
                $f = Get-CsTenantFederationConfiguration
                $dom = $f.AllowedDomains; $forme = "$dom $($dom.AllowedDomain) $(if ($dom) { $dom.GetType().FullName })"
                $tous = $forme -match 'AllowAllKnownDomains'; $liste = @($dom.AllowedDomain | Where-Object { $_ }).Count + @($f.AllowedDomainsAsAList | Where-Object { $_ }).Count
                $pb = @()
                if ($f.AllowFederatedUsers -and $tous) { $pb += 'toutes les organisations Teams' }
                if ($f.AllowTeamsConsumer -and $f.AllowTeamsConsumerInbound) { $pb += 'les comptes Teams personnels' }
                if ($pb) { return Etat cor "Peuvent contacter vos utilisateurs : $($pb -join ' et ')." }
                if ($f.AllowFederatedUsers -and $liste) { return Etat ok 'Limité à une liste de domaines partenaires.' }
                if ($f.AllowFederatedUsers) { throw "liste de domaines illisible ($($forme.Trim()))." }
                Etat ok 'Les organisations externes ne peuvent pas contacter vos utilisateurs.'
            }
            $null = Disconnect-MicrosoftTeams
        }
    } catch {
        $r = Raison $_
        foreach ($id in $ctx.controles) { if (-not $Resultats.Contains($id)) { Controle $id { Etat man "Connexion à $Service impossible : $r" } } }
    }
    & $sortie
    exit 0
}

# ---------- Connexion à Microsoft Graph ----------
$Client = '14d82eec-204b-4c2f-b7e8-296a70dab67e' # « Microsoft Graph Command Line Tools », application de Microsoft
$Droits = 'Directory.Read.All', 'Policy.Read.All', 'AuditLog.Read.All', 'SharePointTenantSettings.Read.All', 'DeviceManagementManagedDevices.Read.All'
$Base = 'https://login.microsoftonline.com/organizations/oauth2/v2.0'
function Connecter {
    $portee = (($Droits | ForEach-Object { "https://graph.microsoft.com/$_" }) -join ' ') + ' openid profile'
    if ($Code) {
        $d = Invoke-RestMethod -Method Post "$Base/devicecode" -Body @{ client_id = $Client; scope = $portee }
        Write-Host "Ouvrez $($d.verification_uri) et saisissez le code $($d.user_code)" -ForegroundColor Yellow
        $fin = (Get-Date).AddSeconds($d.expires_in); $attente = $d.interval
        while ((Get-Date) -lt $fin) {
            Start-Sleep $attente
            try { return (Invoke-RestMethod -Method Post "$Base/token" -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $Client; device_code = $d.device_code }).access_token }
            catch {
                $e = $null; try { $e = $_.ErrorDetails.Message | ConvertFrom-Json } catch { }
                if ($e.error -eq 'slow_down') { $attente += 5 } elseif ($e.error -ne 'authorization_pending') { throw "Connexion refusée : $($e.error_description)" }
            }
        }
        throw 'Le code a expiré, relancez le script.'
    }
    $b64 = { param($o) [Convert]::ToBase64String($o).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $alea = { $o = [byte[]]::new(32); $g = [Security.Cryptography.RandomNumberGenerator]::Create(); $g.GetBytes($o); $g.Dispose(); & $b64 $o }
    $secret = & $alea; $etatCx = & $alea
    $sha = [Security.Cryptography.SHA256]::Create(); $defi = & $b64 $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($secret)); $sha.Dispose()
    $s = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $s.Start(); $port = $s.LocalEndpoint.Port; $s.Stop()
    $retour = "http://localhost:$port/"
    $ecoute = [Net.HttpListener]::new(); $ecoute.Prefixes.Add($retour); $ecoute.Start()
    try {
        $e = { param($x) [Uri]::EscapeDataString($x) }
        Start-Process "$Base/authorize?client_id=$Client&response_type=code&redirect_uri=$(& $e $retour)&scope=$(& $e $portee)&state=$etatCx&code_challenge=$defi&code_challenge_method=S256&prompt=select_account"
        Write-Host 'Connectez-vous dans la page qui vient de s''ouvrir (5 minutes maximum).' -ForegroundColor Yellow
        $fin = (Get-Date).AddMinutes(5); $q = $null
        while (-not $q) {
            $a = $ecoute.BeginGetContext($null, $null)
            while (-not $a.AsyncWaitHandle.WaitOne(500)) { if ((Get-Date) -gt $fin) { throw 'Aucune connexion au bout de 5 minutes.' } }
            $c = $ecoute.EndGetContext($a)
            if ($c.Request.QueryString['state'] -eq $etatCx) { $q = $c.Request.QueryString }
            $o = [Text.Encoding]::UTF8.GetBytes('<!DOCTYPE html><meta charset="utf-8"><title>Audit M365 NIS 2</title><p style="font:18px sans-serif;margin:3em">Vous pouvez fermer cet onglet et revenir à la fenêtre du script.</p>')
            $c.Response.ContentType = 'text/html; charset=utf-8'; $c.Response.OutputStream.Write($o, 0, $o.Length); $c.Response.Close()
        }
    } finally { $ecoute.Close() }
    if ($q['error']) { throw "Connexion refusée : $($q['error_description'])" }
    (Invoke-RestMethod -Method Post "$Base/token" -Body @{ grant_type = 'authorization_code'; client_id = $Client; code = $q['code']; redirect_uri = $retour; code_verifier = $secret; scope = $portee }).access_token
}
# Seule fonction qui parle à Graph, et seulement en lecture (GET)
function Lire([string]$url, [switch]$Un) {
    $u = "https://graph.microsoft.com/$url"; $tout = [Collections.Generic.List[object]]::new()
    while ($u) {
        for ($essai = 1; ; $essai++) {
            try { $w = Invoke-WebRequest -Method Get -Uri $u -Headers @{ Authorization = "Bearer $script:Jeton" } -UseBasicParsing; break }
            catch {
                $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
                if ($code -in 429, 503, 504 -and $essai -lt 5) { Start-Sleep (5 * $essai); continue }
                $d = "$($_.ErrorDetails.Message)"; try { $j = $d | ConvertFrom-Json; $d = "$($j.error.code) $($j.error.message)" } catch { }
                throw "HTTP $code $d $(if (-not $d) { $_.Exception.Message })"
            }
        }
        $r = [Text.Encoding]::UTF8.GetString($w.RawContentStream.ToArray()) | ConvertFrom-Json
        if ($Un) { return $r }
        foreach ($v in $r.value) { $tout.Add($v) }
        $u = $r.'@odata.nextLink'
    }
    $tout.ToArray()
}
# Lecture gardée en mémoire : plusieurs contrôles utilisent la même liste, et la même erreur le cas échéant
$Memoire = @{}
function Garder([string]$nom, [scriptblock]$lecture) {
    if (-not $Memoire.ContainsKey($nom)) { try { $Memoire[$nom] = @{ v = @(& $lecture) } } catch { $Memoire[$nom] = @{ x = $_.Exception.Message } } }
    if ($Memoire[$nom].x) { throw $Memoire[$nom].x }
    $Memoire[$nom].v
}
function Dns([string]$nom) {
    $r = Invoke-RestMethod "https://dns.google/resolve?name=$([Uri]::EscapeDataString($nom))&type=TXT" -TimeoutSec 20
    if ($r.Status -notin 0, 3) { throw "le DNS ne répond pas pour $nom (code $($r.Status))." }
    @($r.Answer | Where-Object type -eq 16 | ForEach-Object { $_.data -replace '"\s*"', '' -replace '^"|"$', '' })
}
if ($MyInvocation.InvocationName -eq '.') { return }

$Modele = Join-Path $PSScriptRoot 'rapport.html'
if (-not (Test-Path -LiteralPath $Modele)) { throw "Le fichier rapport.html doit être dans le même dossier que le script." }
if (-not (Test-Path -LiteralPath $Dossier)) { throw "Le dossier $Dossier n'existe pas." }
Write-Host "Audit M365 NIS 2, version $Version, en lecture seule`n"
$Services = [ordered]@{
    Exchange   = @{ module = 'ExchangeOnlineManagement'; controles = 'transfert', 'dkim', 'smtp', 'hameconnage', 'pieces', 'audit' }
    SharePoint = @{ module = 'Microsoft.Online.SharePoint.PowerShell'; controles = @('expiration') }
    Teams      = @{ module = 'MicrosoftTeams'; controles = @('teams') }
}
$Absents = @($Services.Keys | Where-Object { $Sans -notcontains $_ -and -not (Get-Module -ListAvailable $Services[$_].module) })
if ($Absents) {
    Write-Host "Modules absents : les contrôles de $($Absents -join ', ') ne seront pas faits. Pour les ajouter :" -ForegroundColor Yellow
    $Absents | ForEach-Object { Write-Host "  Install-Module $($Services[$_].module) -Scope CurrentUser" }
    Write-Host ''
}
$Jeton = if ($JetonGraph) { [Net.NetworkCredential]::new('', $JetonGraph).Password } else { Connecter }

$Moi = Lire 'v1.0/me?$select=userPrincipalName' -Un
$Org = (Lire 'v1.0/organization?$select=id,displayName,verifiedDomains,assignedPlans')[0]
$Initial = ($Org.verifiedDomains | Where-Object isInitial).name -replace '\.onmicrosoft\..*$', ''
$Domaines = @($Org.verifiedDomains.name | Where-Object { $_ -notmatch '\.onmicrosoft\.(com|us|de)$' } | ForEach-Object { $_.ToLower() })
$Defender = [bool]@($Org.assignedPlans | Where-Object { $_.capabilityStatus -eq 'Enabled' -and $_.servicePlanId -in 'f20fedf3-f3c3-43c3-8267-2bfdd51c0939', '8e0c0a52-6a6c-4d40-8370-dd62790dcd70' })
$Principal = ($Org.verifiedDomains | Where-Object isDefault).name
Write-Host "Organisation : $($Org.displayName) ($Principal)`n"
$Seuil = (Get-Date).ToUniversalTime().AddDays(-90)

function Utilisateurs { Garder utilisateurs { Lire 'v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,createdDateTime,assignedLicenses,assignedPlans&$top=999' } }
function Methodes { Garder methodes { $h = @{}; Lire 'v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999' | ForEach-Object { $h[$_.id] = $_ }; , $h } }
function Strategies { Garder strategies { Lire 'v1.0/identity/conditionalAccess/policies' } }
function ParDefaut { [bool](Garder pardefaut { (Lire 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -Un).isEnabled }) }
# Personnes qui portent un rôle actif, directement ou par un groupe
function Administrateurs {
    Garder admins {
        $exclus = 'd29b2b05-8046-44ba-8758-1e26182fcf32', '88d8e3e3-8f55-4a1e-953a-9b9898b8876b' # synchronisation d'annuaire, lecteurs d'annuaire
        foreach ($a in Lire 'v1.0/roleManagement/directory/roleAssignments?$expand=principal') {
            if ($a.roleDefinitionId -in $exclus) { continue }
            $gens = switch ($a.principal.'@odata.type') { '#microsoft.graph.user' { $a.principal } '#microsoft.graph.group' { Lire "v1.0/groups/$($a.principalId)/transitiveMembers/microsoft.graph.user?`$select=id,userPrincipalName" } }
            foreach ($g in $gens) { [pscustomobject]@{ id = $g.id; upn = $g.userPrincipalName; role = $a.roleDefinitionId } }
        }
    }
}
function Generaux { $actifs = @(Utilisateurs | Where-Object accountEnabled).id; @(Administrateurs | Where-Object { $_.role -eq '62e90394-69f5-4237-9190-012177145e10' -and $actifs -contains $_.id } | Sort-Object id -Unique) }
function Connexions { Garder connexions { $h = @{}; Lire 'v1.0/users?$select=id,signInActivity&$top=500' | ForEach-Object { $h[$_.id] = $_.signInActivity }; , $h } }
function Inactifs($gens) {
    $c = Connexions
    if (-not @($c.Values | Where-Object { $_ }) -and @($gens | Where-Object { [datetime]$_.createdDateTime -le $Seuil })) { throw 'Microsoft n''a renvoyé aucune date de connexion.' }
    foreach ($u in $gens) {
        if ([datetime]$u.createdDateTime -gt $Seuil) { continue }
        $s = $c[$u.id]; $dates = @($s.lastSignInDateTime, $s.lastNonInteractiveSignInDateTime, $s.lastSuccessfulSignInDateTime | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() })
        $der = $dates | Sort-Object | Select-Object -Last 1
        if (-not $der) { "$($u.userPrincipalName), aucune connexion connue" } elseif ($der -lt $Seuil) { "$($u.userPrincipalName), dernière connexion le $($der.ToString('dd/MM/yyyy'))" }
    }
}
function PourTous($p) { $p.conditions.users.includeUsers -contains 'All' -and $p.conditions.applications.includeApplications -contains 'All' }
function Exceptions($p) { @($p.conditions.users.excludeUsers).Count + @($p.conditions.users.excludeGroups).Count + @($p.conditions.users.excludeRoles).Count }

Write-Host 'Comptes et administrateurs' -ForegroundColor White
Controle mfa {
    $m = Methodes; $gens = @(Utilisateurs | Where-Object { $_.accountEnabled -and $_.userType -ne 'Guest' -and @($_.assignedLicenses).Count })
    if (-not $gens) { return Etat na 'Aucun compte actif avec une licence.' }
    $sans = @($gens | Where-Object { $m[$_.id] -and -not $m[$_.id].isMfaRegistered }).userPrincipalName
    $inconnus = @($gens | Where-Object { -not $m[$_.id] }).userPrincipalName
    if ($sans) { return Etat imp "$(Pluriel $sans.Count 'compte' 'comptes') sur $($gens.Count) sans seconde méthode enregistrée." $sans }
    if ($inconnus) { return Etat man "$(Pluriel $inconnus.Count 'compte absent' 'comptes absents') du rapport de Microsoft, qui peut avoir un jour de retard." $inconnus }
    Etat ok "Les $($gens.Count) comptes avec une licence ont une seconde méthode."
}
Controle mfaadmin {
    $m = Methodes; $actifs = @(Utilisateurs | Where-Object accountEnabled).id
    $a = @(Administrateurs | Where-Object { $actifs -contains $_.id } | Sort-Object id -Unique)
    if (-not $a) { throw 'aucun administrateur trouvé.' }
    $sans = @($a | Where-Object { $m[$_.id] -and -not $m[$_.id].isMfaRegistered }).upn; $inconnus = @($a | Where-Object { -not $m[$_.id] }).upn
    if ($sans) { return Etat imp "$(Pluriel $sans.Count 'compte administrateur' 'comptes administrateurs') sur $($a.Count) sans seconde méthode." $sans }
    if ($inconnus) { return Etat man "$(Pluriel $inconnus.Count 'administrateur absent' 'administrateurs absents') du rapport de Microsoft, qui peut avoir un jour de retard." $inconnus }
    Etat ok "$(Pluriel $a.Count 'compte avec un rôle, avec' 'comptes avec un rôle, tous avec') une seconde méthode."
}
Controle acces {
    if (ParDefaut) { return Etat ok 'Les paramètres de sécurité par défaut sont actifs.' }
    $s = @(Strategies); $on = @($s | Where-Object state -eq 'enabled')
    $mfa = @($on | Where-Object { (PourTous $_) -and ($_.grantControls.builtInControls -contains 'mfa' -or $_.grantControls.authenticationStrength) -and -not ($_.grantControls.operator -eq 'OR' -and (@($_.grantControls.builtInControls).Count + [int][bool]$_.grantControls.authenticationStrength) -gt 1) })
    if ($mfa) { $x = Exceptions $mfa[0]; return Etat ok "La stratégie « $($mfa[0].displayName) » demande la double authentification à tous$(if ($x) { ", avec $(Pluriel $x 'exception' 'exceptions') à vérifier" })." }
    if ($on) { return Etat cor "$(Pluriel $on.Count 'stratégie active' 'stratégies actives'), mais aucune ne demande la double authentification à tous, pour toutes les applications." @($on.displayName) }
    Etat imp "Aucune protection active.$(if ($s) { " $(Pluriel $s.Count 'stratégie existe' 'stratégies existent'), en test ou désactivées." })" @($s.displayName)
}
Controle ancien {
    if (ParDefaut) { return Etat ok 'Bloquées par les paramètres de sécurité par défaut.' }
    $b = @(Strategies | Where-Object { (PourTous $_) -and $_.grantControls.builtInControls -contains 'block' -and $_.conditions.clientAppTypes -contains 'other' -and $_.conditions.clientAppTypes -contains 'exchangeActiveSync' })
    $on = @($b | Where-Object state -eq 'enabled')
    if ($on) { return Etat ok "Bloquées par la stratégie « $($on[0].displayName) »." }
    if ($b) { return Etat cor 'Une stratégie existe, mais elle est en test ou désactivée.' @($b.displayName) }
    Etat cor 'Aucune stratégie ne les bloque pour tous les comptes.'
}
Controle generaux {
    $g = @(Generaux); $n = $g.Count
    if ($n -gt 4) { return Etat cor "$n comptes, pour un maximum conseillé de 4." $g.upn }
    if ($n -lt 2) { return Etat cor "$(Pluriel $n 'compte' 'comptes'). Il en faut deux pour ne pas être bloqué si l'un devient inutilisable." $g.upn }
    Etat ok "$n comptes, pour un maximum conseillé de 4." $g.upn
}
Controle dedies {
    # Exchange Online plan 1, plan 2, Kiosk et Essentials
    $Boites = '9aaf7827-d63c-4b61-89c3-182f06f82e5c', 'efb87545-963c-4e0d-99df-69c6916d9eb0', '4a82b400-a79f-41a4-b4e2-e94f5787b113', '1126bef5-da20-4f07-b45e-ad25d2581aa8'
    $u = @{}; Utilisateurs | ForEach-Object { $u[$_.id] = $_ }
    $avec = @(Generaux | Where-Object { @($u[$_.id].assignedPlans | Where-Object { $_.servicePlanId -in $Boites -and $_.capabilityStatus -eq 'Enabled' }).Count }).upn
    if ($avec) { return Etat cor "$(Pluriel $avec.Count 'administrateur général a' 'administrateurs généraux ont') une licence de messagerie sur ce compte." $avec }
    Etat ok 'Aucun administrateur général n''a de licence de messagerie.'
}
Controle inactifs {
    $l = @(Inactifs @(Utilisateurs | Where-Object { $_.accountEnabled -and $_.userType -ne 'Guest' }))
    if ($l) { return Etat cor "$(Pluriel $l.Count 'compte actif ne sert' 'comptes actifs ne servent') plus depuis 90 jours." $l }
    Etat ok 'Aucun compte actif inutilisé depuis 90 jours.'
}
Controle invites {
    $g = @(Utilisateurs | Where-Object { $_.accountEnabled -and $_.userType -eq 'Guest' })
    if (-not $g) { return Etat ok 'Aucun invité dans l''organisation.' }
    $l = @(Inactifs $g)
    if ($l) { return Etat cor "$(Pluriel $l.Count 'invité' 'invités') sur $($g.Count) sans connexion depuis 90 jours." $l }
    Etat ok "$(Pluriel $g.Count 'invité, sans' 'invités, sans') compte inutilisé depuis 90 jours."
}
Controle accord {
    $p = @((Lire 'v1.0/policies/authorizationPolicy' -Un).defaultUserRolePermissions.permissionGrantPoliciesAssigned | Where-Object { $_ -like 'ManagePermissionGrantsForSelf.*' })
    if (-not $p) { return Etat ok 'Un administrateur doit valider chaque application.' }
    if ($p -match 'legacy') { return Etat cor 'Les utilisateurs peuvent autoriser une application sans validation.' }
    if ($p -match 'microsoft-user-default-low') { return Etat ok 'Limité aux éditeurs vérifiés et aux autorisations à faible risque.' }
    if ($p -match 'microsoft-user-default-recommended') { return Etat ok 'Réglage géré par Microsoft, qui limite les autorisations les plus sensibles.' }
    Etat man 'Une règle personnalisée s''applique.' $p
}
Controle applis {
    $sensibles = 'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite', 'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All', 'Sites.ReadWrite.All', 'Sites.FullControl.All', 'Directory.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'UserAuthenticationMethod.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementManagedDevices.ReadWrite.All', 'full_access_as_app', 'Exchange.ManageAsApp', 'Chat.Read.All', 'Chat.ReadWrite.All'
    $deMs = @{}; Lire 'v1.0/servicePrincipals?$select=id,appOwnerOrganizationId&$top=999' | ForEach-Object { $deMs[$_.id] = $_.appOwnerOrganizationId -in 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47' }
    $h = [ordered]@{}
    foreach ($api in '00000003-0000-0000-c000-000000000000', '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000') {
        $sp = @(Lire "v1.0/servicePrincipals?`$filter=appId eq '$api'&`$select=id,appRoles"); if (-not $sp) { continue }
        $noms = @{}; $sp[0].appRoles | ForEach-Object { $noms[$_.id] = $_.value }
        foreach ($a in Lire "v1.0/servicePrincipals/$($sp[0].id)/appRoleAssignedTo?`$top=999") {
            if ($deMs[$a.principalId] -or $noms[$a.appRoleId] -notin $sensibles) { continue }
            $h[$a.principalDisplayName] = @($h[$a.principalDisplayName] | Where-Object { $_ }) + $noms[$a.appRoleId]
        }
    }
    if (-not $h.Count) { return Etat ok 'Aucune application externe à Microsoft n''a de droits étendus sur toute l''organisation.' }
    Etat man "$(Pluriel $h.Count 'application a' 'applications ont') des droits étendus. Vérifiez que vous les connaissez toutes." @($h.Keys | ForEach-Object { "$_ : $(($h[$_] | Select-Object -Unique) -join ', ')" })
}

Write-Host "`nNoms de domaine" -ForegroundColor White
Controle spf {
    if (-not $Domaines) { return Etat na 'Aucun domaine personnalisé dans cette organisation.' }
    $grave = @(); $pb = @()
    foreach ($d in $Domaines) {
        $s = @(Dns $d | Where-Object { $_ -match '^v=spf1(\s|$)' })
        if (-not $s) { $pb += "$d, aucun enregistrement" } elseif ($s.Count -gt 1) { $pb += "$d, $($s.Count) enregistrements au lieu d'un seul" }
        elseif ($s[0] -match '(\s\+?all)(\s|$)') { $grave += "$d, +all autorise tout le monde" } elseif ($s[0] -notmatch '[~-]all(\s|$)|redirect=') { $pb += "$d, pas de règle finale -all ou ~all" }
    }
    if ($grave) { return Etat imp "$(Pluriel $grave.Count 'domaine autorise' 'domaines autorisent') n'importe quel serveur à envoyer en votre nom." ($grave + $pb) }
    if ($pb) { return Etat cor "$(Pluriel $pb.Count 'domaine' 'domaines') sur $($Domaines.Count) à corriger." $pb }
    Etat ok "Enregistrement valide pour $(Pluriel $Domaines.Count 'domaine' 'domaines')." $Domaines
}
Controle dmarc {
    if (-not $Domaines) { return Etat na 'Aucun domaine personnalisé dans cette organisation.' }
    $abs = @(); $faible = @()
    foreach ($d in $Domaines) {
        $x = $d; $r = $null
        while (-not $r -and $x -match '\.') { $r = @(Dns "_dmarc.$x" | Where-Object { $_ -match '^v=DMARC1' })[0]; $sous = $x -ne $d; $x = $x -replace '^[^.]+\.', '' }
        if (-not $r) { $abs += "$d, aucun enregistrement"; continue }
        $p = if ($sous -and $r -match ';\s*sp=(\w+)') { $Matches[1] } elseif ($r -match ';\s*p=(\w+)') { $Matches[1] } else { 'absent' }
        if ($p -notin 'quarantine', 'reject') { $faible += "$d, p=$p" }
    }
    if ($abs) { return Etat imp "$(Pluriel $abs.Count 'domaine' 'domaines') sur $($Domaines.Count) sans enregistrement." ($abs + $faible) }
    if ($faible) { return Etat cor "$(Pluriel $faible.Count 'domaine surveille' 'domaines surveillent') sans bloquer les faux messages." $faible }
    Etat ok 'Les faux messages sont mis en quarantaine ou refusés.' $Domaines
}

Write-Host "`nPartage de fichiers" -ForegroundColor White
$Public = $null
Controle partage {
    $s = (Lire 'v1.0/admin/sharepoint/settings' -Un).sharingCapability
    $script:Public = $s -eq 'externalUserAndGuestSharing'
    switch ($s) {
        'externalUserAndGuestSharing' { Etat cor 'Le partage avec « Tout le monde » est autorisé.' }
        'externalUserSharingOnly' { Etat ok 'Limité aux invités, qui doivent s''identifier.' }
        'existingExternalUserSharingOnly' { Etat ok 'Limité aux invités déjà présents.' }
        'disabled' { Etat ok 'Le partage externe est désactivé.' }
        default { throw "valeur inconnue ($s)." }
    }
}

Write-Host "`nPostes de travail" -ForegroundColor White
function Postes { Garder postes { try { Lire 'beta/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,isEncrypted,skuFamily&$top=500' } catch { Lire 'v1.0/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,isEncrypted&$top=500' } } }
function Windows { @(Postes | Where-Object operatingSystem -eq 'Windows') }
$AucunPoste = 'Aucun ordinateur Windows dans Intune.'
Controle conformite {
    $p = @(Postes); if (-not $p) { return Etat na 'Aucun appareil dans Intune.' }
    $non = @($p | Where-Object complianceState -eq 'noncompliant').deviceName; $flou = @($p | Where-Object complianceState -notin 'compliant', 'noncompliant' | ForEach-Object { "$($_.deviceName), $($_.complianceState)" })
    if ($non) { return Etat cor "$(Pluriel $non.Count 'appareil ne respecte' 'appareils ne respectent') pas les règles, sur $($p.Count)." $non }
    if ($flou) { return Etat man "$(Pluriel $flou.Count 'appareil' 'appareils') sur $($p.Count) dans un état incertain." $flou }
    Etat ok "$(Pluriel $p.Count 'appareil conforme' 'appareils conformes'). Vérifiez qu'une stratégie de conformité est bien attribuée."
}
Controle bitlocker {
    $p = @(Windows); if (-not $p) { return Etat na $AucunPoste }
    $non = @($p | Where-Object { -not $_.isEncrypted }).deviceName
    if ($non) { return Etat cor "$(Pluriel $non.Count 'ordinateur' 'ordinateurs') sur $($p.Count) sans chiffrement signalé." $non }
    Etat ok "$(Pluriel $p.Count 'ordinateur chiffré' 'ordinateurs chiffrés')."
}
Controle antivirus {
    $p = @(Windows); if (-not $p) { return Etat na $AucunPoste }
    $pb = @(); $muets = @()
    foreach ($x in $p) {
        $s = try { Lire "v1.0/deviceManagement/managedDevices/$($x.id)/windowsProtectionState" -Un } catch { if ("$_" -match 'HTTP 404') { $null } else { throw } }
        if (-not $s.lastReportedDateTime -or ([datetime]$s.lastReportedDateTime).Year -lt 2000) { $muets += $x.deviceName; continue }
        $m = @(); if (-not $s.malwareProtectionEnabled -or -not $s.realTimeProtectionEnabled) { $m += 'protection désactivée' }; if ($s.signatureUpdateOverdue) { $m += 'signatures anciennes' }
        if ($m) { $pb += "$($x.deviceName), $($m -join ' et ')" }
    }
    if ($pb) { return Etat cor "$(Pluriel $pb.Count 'ordinateur' 'ordinateurs') sur $($p.Count) $(if ($pb.Count -gt 1) { 'sont mal protégés' } else { 'est mal protégé' }) selon Microsoft Defender." $pb }
    if ($muets) { return Etat man "$(Pluriel $muets.Count 'ordinateur n''a' 'ordinateurs n''ont') pas envoyé l'état de son antivirus." $muets }
    Etat ok "$(Pluriel $p.Count 'ordinateur protégé' 'ordinateurs protégés'), signatures à jour."
}
Controle windows {
    $p = @(Windows); if (-not $p) { return Etat na $AucunPoste }
    # Fin des mises à jour : Famille et Professionnel, puis Entreprise et Éducation. Source : Microsoft, 30/12/2026
    $fin = @{ 19045 = '2025-10-14', '2025-10-14'; 22621 = '2024-10-08', '2025-10-14'; 22631 = '2025-11-11', '2026-11-10'; 26100 = '2026-10-13', '2027-10-12'; 26200 = '2027-10-12', '2028-10-10'; 28000 = '2028-03-14', '2029-03-13'; 26300 = '2028-10-10', '2029-10-09' }
    $vieux = @(); $flou = @(); $auj = Get-Date
    foreach ($x in $p) {
        $b = 0; $null = [int]::TryParse(("$($x.osVersion)" -split '\.')[2], [ref]$b); $f = $fin[$b]
        if (-not $f) { $flou += "$($x.deviceName), version $($x.osVersion)"; continue }
        $pro = [datetime]$f[0]; $ent = [datetime]$f[1]; $sku = "$($x.skuFamily)"
        $limite = if ($sku -match 'Enterprise|Education' -and $sku -notmatch 'ProEducation') { $ent } elseif ($sku) { $pro } else { $null }
        if ($limite) { if ($limite -lt $auj) { $vieux += "$($x.deviceName), fin des mises à jour le $($limite.ToString('dd/MM/yyyy'))" } }
        elseif ($ent -lt $auj) { $vieux += "$($x.deviceName), version $($x.osVersion)" } elseif ($pro -lt $auj) { $flou += "$($x.deviceName), selon l'édition de Windows" }
    }
    if ($vieux) { return Etat cor "$(Pluriel $vieux.Count 'ordinateur' 'ordinateurs') sur $($p.Count) sans mises à jour, sauf support étendu payé ou version LTSC." $vieux }
    if ($flou) { return Etat man "$(Pluriel $flou.Count 'version de Windows' 'versions de Windows') à vérifier." $flou }
    Etat ok "$(Pluriel $p.Count 'ordinateur' 'ordinateurs') sur une version encore mise à jour."
}

# ---------- Modules Microsoft ----------
$Exe = (Get-Process -Id $PID).Path
foreach ($s in $Services.Keys) {
    Write-Host "`n$s" -ForegroundColor White
    $def = $Services[$s]
    if ($s -eq 'SharePoint' -and $Public -eq $false) { Controle expiration { Etat ok 'Les liens « Tout le monde » sont interdits.' }; continue }
    $motif = if ($Sans -contains $s) { "$s n'a pas été interrogé." } elseif (-not (Get-Module -ListAvailable $def.module)) { "Installez le module avec Install-Module $($def.module) -Scope CurrentUser, puis relancez le script." }
    if (-not $motif) {
        $f = Join-Path ([IO.Path]::GetTempPath()) "audit-m365-$([guid]::NewGuid()).json"
        try {
            @{ compte = $Moi.userPrincipalName; tenant = $Org.id; domaines = $Domaines; initial = $Initial; defender = $Defender; controles = $def.controles } | ConvertTo-Json | Set-Content -LiteralPath $f -Encoding UTF8
            Write-Host "Une nouvelle page de connexion peut s'ouvrir pour $s." -ForegroundColor Yellow
            $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Service', $s, '-Echange', $f); if ($SansRegles) { $a += '-SansRegles' }
            & $Exe @a | Out-Host
            $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($id in $def.controles) { if ($j.$id.e) { $Resultats[$id] = $j.$id } }
        } catch { Write-Host "  $($_.Exception.Message)" } finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
        $motif = "La connexion à $s n'a pas abouti."
    }
    foreach ($id in $def.controles) { if (-not $Resultats.Contains($id)) { Controle $id { Etat man $motif } } }
}
foreach ($id in 'secours', 'sauvegarde', 'alertes') { $Resultats[$id] = Etat man '' }

# ---------- Rapport ----------
$nbComptes = try { @(Utilisateurs | Where-Object { $_.accountEnabled -and $_.userType -ne 'Guest' }).Count } catch { $null }
$nbPostes = try { @(Postes).Count } catch { $null }
$donnees = [ordered]@{ version = $Version; organisation = $Org.displayName; domaine = $Principal; date = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); comptes = $nbComptes; postes = $nbPostes; resultats = $Resultats }
$json = (ConvertTo-Json -InputObject $donnees -Depth 8 -Compress).Replace('<', '\u003c').Replace('>', '\u003e').Replace('&', '\u0026')
$html = [IO.File]::ReadAllText($Modele, [Text.Encoding]::UTF8).Replace('"@@DONNEES@@"', $json)
$fichier = Join-Path $Dossier "Audit-M365-$Initial-$(Get-Date -Format 'yyyy-MM-dd-HHmm').html"
[IO.File]::WriteAllText($fichier, $html, [Text.UTF8Encoding]::new($false))
$compte = { param($e) @($Resultats.Values | Where-Object e -eq $e).Count }
Write-Host "`n$(& $compte imp) importants, $(& $compte cor) à corriger, $(& $compte ok) conformes, $(& $compte man) à vérifier, $(& $compte na) sans objet"
Write-Host "Rapport : $fichier" -ForegroundColor Green
Write-Host 'Ce fichier contient des informations sensibles. Ne le publiez pas.'
if (-not $SansOuvrir) { Start-Process $fichier }
