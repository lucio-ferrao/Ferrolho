# Keyarchy

Passkeys e palavras-passe guardadas num serviço próprio, num Raspberry Pi Zero 2 W, e usadas só
com a aprovação de um telemóvel Android, com a impressão digital. O mesmo serviço autoriza o
`sudo`, o início de sessão no Linux e as ligações SSH, mostrando no telemóvel o comando a aprovar.

Antes chamava-se Passarchy: o código, os pacotes e os identificadores internos continuam com
`passarchy`.

## Como funciona

- **Nada fica aberto.** Cada passkey e cada palavra-passe está cifrada com uma chave própria, que
  tem uma cópia para cada telemóvel registado e outra para a chave mestra. Cada aprovação abre só a
  chave de que precisa, durante a operação, e esquece-a logo a seguir.
- **Aprovar é assinar.** O telemóvel assina (ECDSA P-256, chave no Keystore que só a impressão
  digital liberta) uma mensagem montada com o que mostra no ecrã, e responde a um desafio disfarçado
  sobre a sua cópia da chave (acordo ECDH). O serviço monta a mesma mensagem a partir do pedido que
  guardou: uma aprovação não serve para outro pedido, site ou comando.
- **Só entram os aparelhos registados.** Os aparelhos falam com o serviço por TLS mútuo. Fora dos
  registados, só passam um aparelho convidado (durante 10 minutos) e a identidade de recuperação,
  derivada do código impresso em papel, que só serve para registar um telemóvel.
- **Aparelhos.** Registar ou revogar um aparelho abre a chave mestra; revogar troca todas as chaves.
- **Avisos.** O Firebase leva só o tipo e o id de cada pedido; os pormenores vêm do serviço.
- **Histórico.** Cada pedido fechado fica no histórico, selado para cada telemóvel. Um PC pode
  pedir para o ver: um telemóvel aprova e sela-o para uma chave temporária desse pedido.

## Pastas

| Pasta | O quê |
|---|---|
| `passarchy-servico` | O serviço (Rust): cofre, cópias das chaves, pedidos, API por TLS mútuo, histórico, avisos |
| `passarchy-zero` | A imagem Buildroot do Pi Zero 2 W, só com o serviço e uma partição de dados à parte |
| `passarchy-android` | A app: registo, aprovação com a impressão digital, fornecedor de passkeys do Android, palavras-passe, histórico, avisos |
| `passarchy-pc` | `keyarchy`, a ferramenta do PC: identidade, ligar, convidar, registar, revogar, cópias, histórico, importar palavras-passe; a chave de segurança virtual (Linux); o programa nativo da extensão |
| `passarchy-ctap` | Os comandos CTAP2 (registo e entrada), comuns à chave virtual e ao Windows |
| `passarchy-pam` | `pam_passarchy.so`: o `sudo` autorizado no telemóvel, e o início de sessão e o desbloqueio do ecrã |
| `passarchy-ssh` | Middleware FIDO do OpenSSH (`SecurityKeyProvider`): chaves `ecdsa-sk` assinadas pelo serviço, com o comando à vista no telemóvel |
| `passarchy-extensao` | Extensão para o Chromium e o Firefox: preencher e guardar palavras-passe |
| `passarchy-windows` | Gestor de passkeys do Windows 11 (plugin authenticator), em pacote MSIX |
| `terceiros/win_webauthn` | Da Bitwarden (GPL-3.0): a API WebAuthn do Windows e o servidor COM do gestor |

## Estado

- Em uso: o serviço no Zero, a app, a chave virtual, o `sudo` e o início de sessão, o SSH, e as
  palavras-passe com a extensão do Chromium.
- Em teste: o Windows (o registo do gestor) e a extensão no Firefox, que só fica instalada depois
  de assinada pela Mozilla.

## Pôr a funcionar

### O serviço

```sh
cargo build --release
S=target/release/passarchy-servico; K=target/release/keyarchy
$K identidade --nome <nome do PC>               # certificado TLS deste PC, em ~/.config/keyarchy/pc
$S iniciar --dados <pasta> --pc ~/.config/keyarchy/pc/certificado.pem --endereco <anfitrião>:<porta>
                                                # mostra o código de recuperação uma vez (--pdf para o papel)
$S servir --dados <pasta> --endereco 0.0.0.0:<porta> [--firebase <conta de serviço>.json]
$K configurar <anfitrião>:<porta> <impressão do serviço>
$K ligacao [--endereco <anfitrião visto do telemóvel>:<porta>]   # QR para a app
$K convidar --nome <telemóvel> --tipo telemovel --impressao <a que a app mostra> --codigo
```

Na app: «Registar este telemóvel». Os aparelhos seguintes convidam-se sem `--codigo` (aprova um
telemóvel já registado); num PC novo, `keyarchy identidade`, `configurar` e `registar`.
`keyarchy copia --pasta <pasta> --sempre` guarda uma cópia de segurança a cada alteração, e
`passarchy-servico restaurar` põe-na num serviço novo. `keyarchy qr-recuperacao` refaz o papel.

### O Zero

`passarchy-zero/construir.sh [pasta de dados]` compila o serviço para aarch64 e a imagem do cartão
(`saida/images/sdcard.img`). A pasta de dados (estado, Wi-Fi, conta de serviço do Firebase) vai
para a partição de dados. A chave pública em `PASSARCHY_CHAVE_SSH` é a única que entra por SSH,
para as atualizações do serviço.

### A chave de segurança virtual (Linux)

Um aparelho HID FIDO criado pelo `/dev/uhid`, que os browsers veem como uma chave USB. Corre como
um utilizador de sistema próprio, o único com acesso ao `/dev/uhid`: `passarchy-pc/sistema` tem o
utilizador (sysusers), a regra do udev e o serviço do systemd. A identidade fica em
`/var/lib/passarchy`, registada como um PC.

### `sudo` e início de sessão

`pam_passarchy.so` vai para `/usr/lib/security`, e `passarchy-pam-teste fixar <pasta>` fixa as
chaves de aprovação dos telemóveis, que o módulo confere em cada resposta. Exemplos em
`passarchy-pam/sistema`: o `sudo` (antes da palavra-passe; recusar no telemóvel passa à
palavra-passe), o ecrã de entrada e o bloqueio do ecrã (palavra-passe vazia = telemóvel), e o
`sudoers` com `timestamp_timeout=0` e `secure_path`.

### SSH

Uma chave `ecdsa-sk` criada com `ssh-keygen -t ecdsa-sk` pela chave virtual e, para cada
anfitrião, `SecurityKeyProvider <caminho>/libpassarchy_ssh.so` no `~/.ssh/config`. O telemóvel
mostra o comando de quem chamou o ssh (por exemplo, `git push`) e o do próprio ssh.

### Palavras-passe

`passarchy-extensao/instalar.sh [pastas de dados do browser]` regista o programa nativo, e a
extensão carrega-se a partir de `passarchy-extensao/extensao`. Alt+Shift+P, ou o botão «Preencher
esta página», pede a palavra-passe do site, que é o browser que diz; o telemóvel escolhe a conta e
aprova, e a extensão preenche sem submeter. Ao submeter uma palavra-passe nova, a janela da
extensão pergunta se se guarda, e depois o telemóvel aprova. `keyarchy importar <ficheiro.csv>`
importa exportações do Bitwarden, do Chrome e do Firefox.

### Windows

`passarchy-windows/construir.sh` compila para `aarch64-pc-windows-gnullvm` (com o zig como
compilador) e monta a pasta do pacote. No Windows, com o modo de programador ligado,
`Add-AppxPackage -Register <pasta>\AppxManifest.xml`; abrir o Keyarchy pelo menu Iniciar regista o
gestor, que se liga em Definições > Contas > Chaves de acesso > Opções avançadas.

### A app

A versão final compila-se e assina-se no GitHub Actions (`.github/workflows/android.yml`), com a
chave de assinatura e o `google-services.json` só nos segredos do repositório. Localmente,
`./gradlew assembleDebug` em `passarchy-android`, com o `google-services.json` em
`passarchy-android/app/` (fora do git); sem ele a app funciona, mas só vê os pedidos ao abrir.

## Notas

- Estado do serviço: um só ficheiro, `passarchy.json` (`ficheiro.rs`), que é também a cópia de
  segurança; a identidade TLS fica à parte, fora das cópias.
- Cópias, desafios e selagem: `cripto.rs`. API: tabela em `api.rs`. Mensagem que o telemóvel
  assina: `servico::mensagem_aprovacao` (e `Pedidos.mensagem` na app).
- No telemóvel, as chaves de aprovação e de desbloqueio só funcionam com impressão digital (o PIN
  não chega) e deixam de funcionar se se juntar uma impressão digital nova: é preciso registar o
  telemóvel outra vez.

## Compilar noutro PC

Os scripts do Zero e do Windows leem os caminhos do ambiente ou de um `local.env` na raiz (fora do
git): `BUILDROOT`, `BC_BIN`, `CARGO`, `RUSTUP_HOME`, `CARGO_HOME`, `ZIG`, `PASSARCHY_CHAVE_SSH`,
`ENDERECO` e `IMPRESSORA`.

## Licença

GPL-3.0-or-later (`COPYING`). O `passarchy-windows` é GPL-3.0, porque usa o `win_webauthn` da
Bitwarden, que é GPL-3.0.

## Testes

`cargo test` corre o serviço por TLS mútuo com um PC e telemóveis simulados: registo e entrada
conferidos com a chave pública, recusas e expiração, cópia restaurada noutra pasta, segundo
telemóvel e revogação com troca de chaves, comandos autorizados, contexto das entradas por SSH,
histórico selado, palavras-passe (guardar, preencher, subdomínios, apagar) e avisos. Cada crate tem
ainda os seus (CBOR, CSV, mensagens nativas, comando mostrado no telemóvel).
