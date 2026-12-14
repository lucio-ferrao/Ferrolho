# Regista o programa nativo do Keyarchy (o keyarchy.exe desta pasta) para a extensão no Chrome, no Edge, no
# Chromium e no Firefox, só para este utilizador: os manifestos org.ferrao.passarchy ficam ao lado do keyarchy.exe e
# cada browser encontra o seu pela chave HKCU\Software\<browser>\NativeMessagingHosts\org.ferrao.passarchy. Só a
# extensão do Keyarchy o pode chamar: nos Chromium pela origem (nahfggffbjamplchlhdfndcncpfcnoch, fixa pela chave
# pública do manifest.json), no Firefox pelo id (keyarchy@ferrao.org). A extensão carrega-se à parte, a partir da
# pasta extensao.
# Correr com: powershell -ExecutionPolicy Bypass -File <pasta>\instalar-extensao.ps1
$ErrorActionPreference = 'Stop'
$pasta = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifesto = Join-Path $pasta 'org.ferrao.passarchy.json'
$json = [ordered]@{
    name            = 'org.ferrao.passarchy'
    description     = 'Keyarchy: palavras-passe aprovadas no telemóvel'
    path            = (Join-Path $pasta 'keyarchy.exe')
    type            = 'stdio'
    allowed_origins = @('chrome-extension://nahfggffbjamplchlhdfndcncpfcnoch/')
} | ConvertTo-Json
# UTF-8 sem BOM, como o Chrome o lê
[IO.File]::WriteAllText($manifesto, $json, (New-Object Text.UTF8Encoding $false))
foreach ($browser in 'Google\Chrome', 'Microsoft\Edge', 'Chromium') {
    $chave = "HKCU:\Software\$browser\NativeMessagingHosts\org.ferrao.passarchy"
    New-Item -Path $chave -Force | Out-Null
    Set-Item -Path $chave -Value $manifesto
    Write-Output "programa nativo registado para $($browser.Split('\')[-1])"
}
# O Firefox: um manifesto à parte, que identifica a extensão pelo id (browser_specific_settings do manifest.json).
$firefox = Join-Path $pasta 'org.ferrao.passarchy.firefox.json'
$json = [ordered]@{
    name               = 'org.ferrao.passarchy'
    description        = 'Keyarchy: palavras-passe aprovadas no telemóvel'
    path               = (Join-Path $pasta 'keyarchy.exe')
    type               = 'stdio'
    allowed_extensions = @('keyarchy@ferrao.org')
} | ConvertTo-Json
[IO.File]::WriteAllText($firefox, $json, (New-Object Text.UTF8Encoding $false))
$chave = 'HKCU:\Software\Mozilla\NativeMessagingHosts\org.ferrao.passarchy'
New-Item -Path $chave -Force | Out-Null
Set-Item -Path $chave -Value $firefox
Write-Output 'programa nativo registado para o Firefox'
