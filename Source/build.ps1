# Builds SSL.Certificate.exe into ..\release\unsigned, or ..\release\signed\<version> with -Sign.
# -Sign signs it with the code-signing certificate (thumbprint below), which must be available
# (for the cloud certificate: logged in to SimplySign Desktop).
param([switch]$Sign)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$version = '1.6'      # the release's version; bump it for every release
$tools = Join-Path $env:USERPROFILE 'wcu-tools'   # portable Go
if (Test-Path "$tools\go\bin") { $env:PATH = "$tools\go\bin;$env:PATH" }
$thumb = '37D93907D31141625DE81027CDAAC9AECBCBDF33'

function Invoke-Native([string]$What, [scriptblock]$Cmd) {
    & $Cmd
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

$fv = "$version.0.0"
Invoke-Native 'gofmt' { $bad = gofmt -l .; if ($bad) { throw "gofmt: $bad" } }
Invoke-Native 'go vet' { go vet ./... }
Invoke-Native 'resources' { go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --out rsrc --icon icon.png --manifest gui --product-name 'SSL Certificate' --file-description 'SSL Certificate' --original-filename 'SSL.Certificate.exe' --product-version $fv --file-version $fv --copyright 'misal1337, MIT licence' }
$rel = Join-Path (Split-Path $PSScriptRoot -Parent) $(if ($Sign) { "release\signed\$version" } else { 'release\unsigned' })
New-Item -ItemType Directory -Force $rel | Out-Null
$out = Join-Path $rel 'SSL.Certificate.exe'
$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $out }
if ($running) { # the user may have it open: move the running exe aside rather than closing it
    Move-Item $out "$out.old-$(Get-Date -Format yyyyMMddHHmmss)"
}
try {
    # No -s -w: a stripped Go exe looks packed to some antivirus heuristics (Huorong flagged v1.5 as
    # HEUR:VirTool/Obfuscator.a); with its symbol table it reads as the ordinary Go program it is.
    Invoke-Native 'build' { go build -trimpath -ldflags "-H=windowsgui -X main.version=$version" -o $out . }
} finally {
    Remove-Item rsrc_windows_amd64.syso -ErrorAction SilentlyContinue
}
if ($Sign) {
    $cert = Get-Item "Cert:\CurrentUser\My\$thumb"
    $sig = Set-AuthenticodeSignature -FilePath $out -Certificate $cert -HashAlgorithm SHA256 -TimestampServer 'http://time.certum.pl' -IncludeChain All
    if ($sig.Status -ne 'Valid') { throw "signing failed: $($sig.StatusMessage)" }
}
Get-Item $out | ForEach-Object { '{0}  {1:N1} MB  v{2}  SHA-256 {3}' -f $_.FullName, ($_.Length / 1MB), $_.VersionInfo.FileVersion, (Get-FileHash $_.FullName).Hash.ToLower() }
