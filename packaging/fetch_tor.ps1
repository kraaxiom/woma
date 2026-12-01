# packaging/fetch_tor.ps1 — Récupère le Tor officiel pour le build Windows et VÉRIFIE sa signature.
#
# tor.exe n'est pas versionné dans le dépôt (binaire tiers) : ce script le télécharge depuis
# dist.torproject.org, vérifie la signature GPG avec la clé « Tor Browser Developers »,
# puis place tor.exe et ses licences dans vendor/tor/.
#
# Usage (racine du projet) :
#   powershell -ExecutionPolicy Bypass -File packaging\fetch_tor.ps1 [-Version 16.0.3]
# Prérequis : GnuPG (gpg) dans le PATH (fourni par Git for Windows : C:\Program Files\Git\usr\bin).

param([string]$Version = '16.0.3')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fingerprint = 'EF6E286DDA85EA2A4BA7DE684E2C6E8793298290'   # Tor Browser Developers (signing key)
$name = "tor-expert-bundle-windows-x86_64-$Version.tar.gz"
$base = "https://dist.torproject.org/torbrowser/$Version"

$gpg = (Get-Command gpg -ErrorAction SilentlyContinue).Source
if (-not $gpg) {
    $candidate = 'C:\Program Files\Git\usr\bin\gpg.exe'
    if (Test-Path $candidate) { $gpg = $candidate } else { throw "gpg introuvable (installez Git for Windows ou GnuPG)." }
}

# Dossier de travail isolé (archive et trousseau GPG temporaires)
$work = Join-Path ([IO.Path]::GetTempPath()) ("woma-tor-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work, "$work\gnupg", "$work\x" | Out-Null
try {
    Write-Host "Téléchargement de $name…"
    Invoke-WebRequest "$base/$name" -OutFile "$work\$name" -UseBasicParsing
    Invoke-WebRequest "$base/$name.asc" -OutFile "$work\$name.asc" -UseBasicParsing

    # Le gpg de Git for Windows (MSYS) attend des chemins POSIX : C:\a\b → /c/a/b
    $posix = { param($p) if ($gpg -match '\\usr\\bin\\gpg') { '/' + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') } else { $p } }
    $home_ = & $posix "$work\gnupg"
    # gpg écrit ses messages sur stderr : ne pas les traiter comme des erreurs PowerShell
    $ErrorActionPreference = 'Continue'
    & $gpg --batch --homedir $home_ --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org 2>&1 | Out-Null
    $status = & $gpg --batch --homedir $home_ --status-fd 1 --verify (& $posix "$work\$name.asc") (& $posix "$work\$name") 2>$null
    $ErrorActionPreference = 'Stop'
    # VALIDSIG <empreinte sous-clé> … <empreinte clé principale> : on exige la clé principale attendue
    $valid = $status | Where-Object { $_ -match '^\[GNUPG:\] VALIDSIG ' -and $_ -match "$fingerprint\s*$" }
    if (-not $valid) { throw "Signature GPG invalide ou clé inattendue : fichier rejeté." }
    Write-Host "Signature valide (clé principale $fingerprint)."

    tar -xzf "$work\$name" -C "$work\x"
    $dest = Join-Path $root 'vendor\tor'
    New-Item -ItemType Directory -Force -Path "$dest\licenses" | Out-Null
    Copy-Item "$work\x\tor\tor.exe" $dest -Force
    foreach ($lic in 'tor', 'openssl', 'libevent', 'zlib') {
        Copy-Item "$work\x\docs\$lic.txt" "$dest\licenses\" -Force
    }
    $sha = (Get-FileHash "$dest\tor.exe" -Algorithm SHA256).Hash.ToLower()
    Write-Host "tor.exe installé dans vendor\tor (SHA-256 $sha)."
    Write-Host "Mettez à jour vendor\tor\SOURCE.txt si la version a changé."
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
