param([ValidateSet('binaries','installer')][string]$Stage='binaries')
$ErrorActionPreference='Stop'
if (-not $env:ATLAS_AUTHENTICODE_PFX_BASE64) {
  Write-Output 'Signature Authenticode non configuree : aucun certificat public disponible.'
  exit 0
}
$atlasProject=Split-Path -Parent $PSScriptRoot
$atlasSdkRoot=Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$atlasSignTool=Get-ChildItem -Path "$atlasSdkRoot\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
if(-not $atlasSignTool){throw 'SignTool du SDK Windows requis.'}
$atlasPfx=Join-Path $env:RUNNER_TEMP ('atlas-sign-'+[guid]::NewGuid().ToString('N')+'.pfx')
$atlasCertificate=$null
try {
  [IO.File]::WriteAllBytes($atlasPfx,[Convert]::FromBase64String($env:ATLAS_AUTHENTICODE_PFX_BASE64))
  $atlasPassword=ConvertTo-SecureString $env:ATLAS_AUTHENTICODE_PFX_PASSWORD -AsPlainText -Force
  $atlasCertificate=Import-PfxCertificate -FilePath $atlasPfx -CertStoreLocation Cert:\CurrentUser\My -Password $atlasPassword
  if($atlasCertificate.Subject -eq $atlasCertificate.Issuer){throw 'Certificat auto-signe refuse pour la signature publique.'}
  if($Stage -eq 'installer') {$atlasTargets=Get-ChildItem -Path (Join-Path $atlasProject 'dist\Atlas-Setup-*-x64.exe')} else {$atlasTargets=@((Get-Item -LiteralPath (Join-Path $atlasProject 'dist\Atlas\Atlas.exe')),(Get-Item -LiteralPath (Join-Path $atlasProject 'dist\Atlas\_internal\AtlasUpdater.exe')))}
  foreach($atlasTarget in $atlasTargets){
    & $atlasSignTool.FullName sign /sha1 $atlasCertificate.Thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $atlasTarget.FullName
    if($LASTEXITCODE -ne 0){throw 'Signature Authenticode echouee.'}
    & $atlasSignTool.FullName verify /pa $atlasTarget.FullName
    if($LASTEXITCODE -ne 0){throw 'Verification Authenticode echouee.'}
  }
} finally {
  if(Test-Path -LiteralPath $atlasPfx){Remove-Item -LiteralPath $atlasPfx -Force}
  if($atlasCertificate){Remove-Item -LiteralPath ('Cert:\CurrentUser\My\'+$atlasCertificate.Thumbprint) -Force}
}
