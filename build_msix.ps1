# build_msix.ps1
# Automated script to package DetectorAnomalias as MSIX
# ASCII COMPLIANT VERSION

$ErrorActionPreference = "Stop"

Write-Host ">>> STARTING MSIX BUILD <<<" -ForegroundColor Cyan

# 1. Search for Windows SDK Tools
$sdkPaths = @(
    "C:\Program Files (x86)\Windows Kits\10\bin\*\x64",
    "C:\Program Files (x86)\Windows Kits\10\bin\*\x86"
)

$makeAppxPath = $null
$signToolPath = $null

foreach ($path in $sdkPaths) {
    if (Test-Path $path) {
        $potentialMakeAppx = Get-ChildItem -Path $path -Filter "MakeAppx.exe" -Recurse | Select-Object -First 1
        if ($potentialMakeAppx) { $makeAppxPath = $potentialMakeAppx.FullName }
        
        $potentialSignTool = Get-ChildItem -Path $path -Filter "SignTool.exe" -Recurse | Select-Object -First 1
        if ($potentialSignTool) { $signToolPath = $potentialSignTool.FullName }
    }
    if ($makeAppxPath -and $signToolPath) { break }
}

if (-not $makeAppxPath) {
    Write-Host "CRITICAL ERROR: 'MakeAppx.exe' not found." -ForegroundColor Red
    Write-Host "YOU NEED TO INSTALL WINDOWS SDK." -ForegroundColor Yellow
    Write-Host "Download: https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/"
    exit 1
}

Write-Host "Tools found:" -ForegroundColor Green
Write-Host "MakeAppx: $makeAppxPath"
Write-Host "SignTool: $signToolPath"

# 2. Package
$sourceDir = "MSIX_Source"
$outputPackage = "DetectorAnomalias_2.1.0.0_x64.msix"

if (Test-Path $outputPackage) { Remove-Item $outputPackage }

Write-Host "`n>>> PACKAGING..." -ForegroundColor Cyan
& $makeAppxPath pack /d $sourceDir /p $outputPackage
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Package created: $outputPackage" -ForegroundColor Green

# 3. Create Certificate (if not exists)
$certName = "CN=CyberIA Solutions"
$pfxFile = "CyberIA_Solutions_Cert.pfx"

if (-not (Test-Path $pfxFile)) {
    Write-Host "`n>>> GENERATING SELF-SIGNED CERTIFICATE..." -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate -Type Custom -Subject $certName -KeyUsage DigitalSignature -FriendlyName "CyberIA Solutions Root Cert" -CertStoreLocation "Cert:\CurrentUser\My" -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
    
    $password = ConvertTo-SecureString -String "1234" -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath $pfxFile -Password $password
    Write-Host "Certificate saved: $pfxFile (Pass: 1234)" -ForegroundColor Green
}

# 4. Sign
Write-Host "`n>>> SIGNING PACKAGE..." -ForegroundColor Cyan
if (-not $signToolPath) {
    Write-Host "WARNING: SignTool not found. The package is unsigned and cannot be installed." -ForegroundColor Yellow
}
else {
    & $signToolPath sign /fd SHA256 /a /f $pfxFile /p "1234" $outputPackage
    if ($LASTEXITCODE -eq 0) {
        Write-Host "SUCCESS! Package signed and ready." -ForegroundColor Green
        Write-Host "NOTE: To install, double click $outputPackage and ensure you trust the certificate." -ForegroundColor Yellow
    }
}
