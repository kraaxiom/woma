# packaging/build_windows.ps1 — Build de la version Desktop Windows de WOMA (Nuitka)
#
# Usage (depuis la racine du projet) :
#   powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
#
# Prérequis : .venv avec les dépendances + Nuitka, Visual Studio Build Tools (MSVC),
#             Inno Setup 6.
# Résultat  : dist\desktop.dist\WOMA.exe (+ ses fichiers), puis l'installateur
#             dist\installer\WOMA-Setup-<version>.exe (packaging\woma.iss).
#
# Ce qui est embarqué : le code, templates\, config\payloads\, data\, et le Tor
# intégré (vendor\tor\). Ce qui ne l'est JAMAIS : config\identity.yaml,
# config\network.yaml, config\signing_key\, config\schedules.json, output\,
# .env, kra.txt, github.txt — ces données sont créées chez le client au
# premier lancement (dossier %APPDATA%\WOMA).

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Environnement .venv introuvable." }
if (-not (Test-Path (Join-Path $root 'vendor\tor\tor.exe'))) { throw "vendor\tor\tor.exe manquant : lancez packaging\fetch_tor.ps1 (téléchargement + vérification GPG)." }

$version = '1.1.0.0'

$nuitkaArgs = @(
    '-m', 'nuitka',
    '--mode=standalone',
    '--msvc=latest',
    '--output-dir=dist',
    '--output-filename=WOMA.exe',
    '--windows-console-mode=force',
    # Icône (générée depuis le logo par packaging\make_icon.py)
    '--windows-icon-from-ico=packaging/assets/woma.ico',

    # Modules OWASP chargés dynamiquement (importlib) : à inclure explicitement
    '--include-package=modules',
    # websockets charge ses sous-modules à la demande (websockets.connect →
    # websockets.asyncio.client) : Nuitka ne peut pas les détecter seul.
    '--include-package=websockets',

    # Ressources en lecture seule (voir config/paths.py)
    '--include-data-dir=templates=templates',
    '--include-data-dir=config/payloads=config/payloads',
    '--include-data-dir=data=data',

    # Données de bibliothèques non détectées automatiquement par Nuitka
    # (fake_useragent : base de User-Agents data/browsers.jsonl, utilisée par l'anonymiseur ;
    #  sslyze : magasins de certificats et profil TLS Mozilla de l'analyse TLS ;
    #  reportlab : polices des rapports PDF)
    '--include-package-data=fake_useragent',
    '--include-package-data=sslyze',
    '--include-package-data=reportlab',

    # Tor intégré + licences (GPL v3 : textes et source à fournir)
    '--include-data-files=vendor/tor/tor.exe=vendor/tor/tor.exe',
    '--include-data-files=vendor/tor/SOURCE.txt=vendor/tor/SOURCE.txt',
    '--include-data-dir=vendor/tor/licenses=vendor/tor/licenses',

    # Outils de développement : jamais dans le produit livré
    # (pas de motif générique « *.tests » : jinja2.tests est un vrai module requis)
    '--nofollow-import-to=pytest,_pytest,core.test_integration',
    # Pygments (~15 % du code C généré) n'est importé que par des parties
    # facultatives : la ligne de commande de httpx (import protégé par
    # try/except dans httpx/__init__.py) et le surligneur de code de reportlab,
    # jamais utilisé par WOMA.
    '--nofollow-import-to=pygments,httpx._main',
    # mypy (vérificateur de types, outil de développement) n'entre que par
    # pydantic.mypy, un plugin jamais chargé à l'exécution.
    '--nofollow-import-to=pydantic.mypy,mypy',

    # Informations de version visibles dans les propriétés du fichier
    '--company-name=KRA Axiom',
    '--product-name=WOMA',
    '--file-description=WOMA - Web OWASP Massive Auditor',
    "--file-version=$version",
    "--product-version=$version",

    '--report=dist/woma-build-report.xml',
    '--assume-yes-for-downloads',
    'desktop.py'
)

& $python @nuitkaArgs
if ($LASTEXITCODE -ne 0) { throw "Échec du build Nuitka (code $LASTEXITCODE)." }

# Contrôle : aucun fichier de données privées ne doit se retrouver dans le build
$dist = Join-Path $root 'dist\desktop.dist'
$forbidden = @('identity.yaml', 'network.yaml', 'schedules.json', '.env', 'kra.txt', 'github.txt', 'signing_key', 'woma.lock')
$found = Get-ChildItem -Path $dist -Recurse -Force | Where-Object { $forbidden -contains $_.Name }
if ($found) {
    $found | ForEach-Object { Write-Host "INTERDIT dans le build : $($_.FullName)" }
    throw "Le build contient des données privées : il ne doit pas être distribué."
}

Write-Host "Build terminé : $dist\WOMA.exe"

# Installateur (Inno Setup 6) : dist\installer\WOMA-Setup-<version>.exe
$iscc = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 introuvable : impossible de créer l'installateur." }

$appVersion = ($version -split '\.')[0..2] -join '.'

# Licence affichée par l'installateur : en-tête français (avis GPL, rappel légal)
# + texte officiel de la GNU GPL v3 (COPYING.txt). UTF-8 avec BOM, fins de ligne Windows.
$assets = Join-Path $PSScriptRoot 'assets'
$licence = ([IO.File]::ReadAllText((Join-Path $assets 'LICENCE-entete.txt')) +
            [IO.File]::ReadAllText((Join-Path $assets 'COPYING.txt'))) -replace "`r?`n", "`r`n"
[IO.File]::WriteAllText((Join-Path $assets 'LICENCE.txt'), $licence, [Text.UTF8Encoding]::new($true))

& $iscc "/DAppVersion=$appVersion" (Join-Path $PSScriptRoot 'woma.iss')
if ($LASTEXITCODE -ne 0) { throw "Échec de la création de l'installateur (code $LASTEXITCODE)." }
Write-Host "Installateur créé : dist\installer\WOMA-Setup-$appVersion.exe"
