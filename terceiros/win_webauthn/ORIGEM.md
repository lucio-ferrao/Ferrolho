# win_webauthn

Copiado de [bitwarden/clients](https://github.com/bitwarden/clients), pasta
`apps/desktop/desktop_native/win_webauthn`, no commit `dcf454a9821f` (9/12/2026). Licença GPL-3.0,
como o resto do código nativo do Bitwarden (`desktop_native/Cargo.toml`).

Envolve a API WebAuthn do Windows e a dos gestores de passkeys de terceiros (o «plugin
authenticator» do Windows 11, desde novembro de 2025): o servidor COM `IPluginAuthenticator`, o
registo do gestor e as credenciais do seletor. O Passarchy usa-o no Windows para receber os
pedidos dos browsers.

Mudou só o `Cargo.toml`, para não herdar do workspace do Bitwarden.
