<#
  Generates the asymmetric Elliptic Curve key pair used to sign / verify the JWTs.

  tools\keys\jws-signer.p12  : EC P-256 PRIVATE key + self-signed certificate (alias jws-signer).
                               Belongs to the token ISSUER only (used by JwtIssuer.java). Never deploy it.
  tools\keys\jws-trust.p12   : only the signer CERTIFICATE (public key). Copy it to
                               %JBOSS_HOME%\standalone\configuration\ (read by the Elytron custom-realm jws-ec-jwt-realm).
  tools\keys\jws-signer.crt  : the certificate (PEM)
  tools\keys\jws-signer-public.pem : the raw public key (PEM), informational (e.g. jwt.io)

  Usage:  powershell -ExecutionPolicy Bypass -File tools\generate-keys.ps1
#>
param(
    [string]$Password = "changeit",
    [string]$Alias = "jws-signer"
)
$ErrorActionPreference = "Stop"

$keysDir = Join-Path $PSScriptRoot "keys"
New-Item -ItemType Directory -Force -Path $keysDir | Out-Null
$signer = Join-Path $keysDir "jws-signer.p12"
$trust  = Join-Path $keysDir "jws-trust.p12"
$crt    = Join-Path $keysDir "jws-signer.crt"
$pem    = Join-Path $keysDir "jws-signer-public.pem"
Remove-Item -ErrorAction SilentlyContinue $signer, $trust, $crt, $pem

# 1) EC key pair on curve secp256r1 (NIST P-256) => JWS algorithm ES256
keytool -genkeypair -alias $Alias -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA `
    -dname "CN=elytron-jws-demo-issuer" -validity 3650 `
    -storetype PKCS12 -keystore $signer -storepass $Password -keypass $Password
if ($LASTEXITCODE -ne 0) { throw "keytool -genkeypair failed" }

# 2) Export the certificate (public part only)
keytool -exportcert -rfc -alias $Alias -keystore $signer -storepass $Password -file $crt
if ($LASTEXITCODE -ne 0) { throw "keytool -exportcert failed" }

# 3) Trust store for WildFly: certificate only, same alias (referenced by token-realm certificate=jws-signer)
keytool -importcert -noprompt -alias $Alias -file $crt -storetype PKCS12 -keystore $trust -storepass $Password
if ($LASTEXITCODE -ne 0) { throw "keytool -importcert failed" }

# 4) Raw public key in PEM (SubjectPublicKeyInfo)
java (Join-Path $PSScriptRoot "JwtIssuer.java") --print-public-key "--keystore=$signer" "--password=$Password" "--alias=$Alias" |
    Set-Content -Encoding ascii $pem
if ($LASTEXITCODE -ne 0) { throw "public key export failed" }

Write-Host ""
Write-Host "Generated in $keysDir"
Write-Host "Next: Copy-Item '$trust' `"`$env:JBOSS_HOME\standalone\configuration\`""
