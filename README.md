# Ferrolho

Passkeys e palavras-passe guardadas num serviço próprio, num Raspberry Pi Zero 2 W, e usadas só
com a aprovação de um telemóvel Android, com a impressão digital. O mesmo serviço autoriza o
`sudo`, o início de sessão no Linux e as ligações SSH, mostrando no telemóvel o comando a aprovar.

Antes chamava-se Passarchy. Ficaram com o nome antigo só as coisas já instaladas, que mudar obrigava a
reinstalar ou a reconfigurar: o binário do serviço no Zero (`passarchy-servico`), o módulo PAM
(`pam_passarchy.so`), o middleware do SSH (`libpassarchy_ssh.so`), o utilizador de sistema e as
pastas do sistema (`/var/lib/passarchy`, `/etc/passarchy-pam`), o pacote Android e o programa
nativo (`org.ferrao.passarchy`), o esquema `passarchy://`, o estado (`passarchy.json`) e os rótulos
da criptografia.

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
| `ferrolho-servico` | O serviço (Rust): cofre, cópias das chaves, pedidos, API por TLS mútuo, histórico, avisos |
| `ferrolho-zero` | A imagem Buildroot do Pi Zero 2 W, só com o serviço e uma partição de dados à parte |
| `ferrolho-android` | A app: registo, aprovação com a impressão digital, fornecedor de passkeys do Android, palavras-passe, histórico, avisos |
| `ferrolho-pc` | `ferrolho`, a ferramenta do PC: identidade, ligar, convidar, registar, revogar, cópias, histórico, importar palavras-passe; a chave de segurança virtual (Linux); o programa nativo da extensão |
| `ferrolho-ctap` | Os comandos CTAP2 (registo e entrada), comuns à chave virtual e ao Windows |
| `ferrolho-pam` | `pam_passarchy.so`: o `sudo` autorizado no telemóvel, e o início de sessão e o desbloqueio do ecrã |
| `ferrolho-ssh` | Middleware FIDO do OpenSSH (`SecurityKeyProvider`): chaves `ecdsa-sk` assinadas pelo serviço, com o comando à vista no telemóvel |
| `ferrolho-extensao` | Extensão para o Chromium e o Firefox: preencher e guardar palavras-passe |
| `ferrolho-windows` | Gestor de passkeys do Windows 11 (plugin authenticator), em pacote MSIX |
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
S=target/release/passarchy-servico; K=target/release/ferrolho
$K identidade --nome <nome do PC>               # certificado TLS deste PC, em ~/.config/ferrolho/pc
$S iniciar --dados <pasta> --pc ~/.config/ferrolho/pc/certificado.pem --endereco <anfitrião>:<porta>
                                                # mostra o código de recuperação uma vez (--pdf para o papel)
$S servir --dados <pasta> --endereco 0.0.0.0:<porta> [--firebase <conta de serviço>.json]
$K configurar <anfitrião>:<porta> <impressão do serviço>
$K ligacao [--endereco <anfitrião visto do telemóvel>:<porta>]   # QR para a app
$K convidar --nome <telemóvel> --tipo telemovel --impressao <a que a app mostra> --codigo
```

Na app: «Registar este telemóvel». Os aparelhos seguintes convidam-se sem `--codigo` (aprova um
telemóvel já registado); num PC novo, `ferrolho identidade`, `configurar` e `registar`.
`ferrolho copia --pasta <pasta> --sempre` guarda uma cópia de segurança a cada alteração, e
`passarchy-servico restaurar` põe-na num serviço novo. `ferrolho qr-recuperacao` refaz o papel.

### O Zero

`ferrolho-zero/construir.sh [pasta de dados]` compila o serviço para aarch64 e a imagem do cartão
(`saida/images/sdcard.img`). A pasta de dados (estado, Wi-Fi, conta de serviço do Firebase) vai
para a partição de dados. A chave pública em `FERROLHO_CHAVE_SSH` é a única que entra por SSH,
para as atualizações do serviço.

### A chave de segurança virtual (Linux)

Um aparelho HID FIDO criado pelo `/dev/uhid`, que os browsers veem como uma chave USB. Corre como
um utilizador de sistema próprio, o único com acesso ao `/dev/uhid`: `ferrolho-pc/sistema` tem o
utilizador (sysusers), a regra do udev e o serviço do systemd. A identidade fica em
`/var/lib/passarchy`, registada como um PC.

### `sudo` e início de sessão

`pam_passarchy.so` vai para `/usr/lib/security`, e `ferrolho-pam-teste fixar <pasta>` fixa as
chaves de aprovação dos telemóveis, que o módulo confere em cada resposta. Exemplos em
`ferrolho-pam/sistema`: o `sudo` (antes da palavra-passe; recusar no telemóvel passa à
palavra-passe), o ecrã de entrada e o bloqueio do ecrã (palavra-passe vazia = telemóvel), e o
`sudoers` com `timestamp_timeout=0` e `secure_path`.

### SSH

Uma chave `ecdsa-sk` criada com `ssh-keygen -t ecdsa-sk` pela chave virtual e, para cada
anfitrião, `SecurityKeyProvider <caminho>/libpassarchy_ssh.so` no `~/.ssh/config` (sem ele, a
chave virtual assina, e o telemóvel não vê o comando). O telemóvel mostra o comando de quem chamou
o ssh e o do próprio ssh, este só se acrescentar alguma coisa. Do git mostra o que faz ao
repositório (`git push para lucio-ferrao/Ferrolho`, `git pull de …`), e do Claude Code só o comando
que ele mandou correr, sem o invólucro em que o corre. A app mostra os comandos (no ssh, no `sudo`
e no `ferrolho correr`) como se escreveram: as mudanças de linha, a indentação e as plicas dentro
de um `bash -c '…'`. No `ferrolho correr`, o pedido diz «Usar o token de <site>» e o comando.

### Palavras-passe

`ferrolho-extensao/instalar.sh [pastas de dados do browser]` regista o programa nativo, e a
extensão carrega-se a partir de `ferrolho-extensao/extensao`. Alt+Shift+P, ou o botão «Entrar»
da janela da extensão, pede a palavra-passe do site, que é o browser que diz; o telemóvel escolhe a conta e
aprova, e a extensão preenche. Se já se entrou à mão nesse site, repete o gesto dessa vez (o mesmo
botão, ou o Enter, guardado no serviço com a palavra-passe), para ela ficar o menos tempo possível
na página; se 5 s depois ela continuar no campo, apaga-a e esquece o gesto, e a entrada manual
seguinte ensina-o de novo. Os teclados virtuais numéricos dos bancos (dez botões com um algarismo
cada, baralhados) também contam: o PIN é a sequência dos algarismos em que se carregou, e
preenche-se carregando nos botões pelo algarismo. Ao submeter uma palavra-passe nova, o ícone da
extensão mostra um 1 e a janela dela o botão «Guardar palavra-passe», e depois o telemóvel aprova.
«Guardar conta» muda o nome de uma conta guardada do site para o que está escrito no campo da
conta: o telemóvel escolhe qual (se houver várias) e aprova, e a palavra-passe e o OTP ficam. `ferrolho importar <ficheiro.csv>`
importa exportações do Bitwarden, do Chrome e do Firefox.

Uma palavra-passe pode ter OTP (TOTP): na app, na ficha dela, «Adicionar OTP» lê o QR que o site
mostra ao ligar a autenticação em dois passos, ou cola o `otpauth://` (ou a chave em base32), por
exemplo copiado do Bitwarden; o dedo abre a chave da entrada para o serviço cifrar o segredo com
ela. «Ver código» mostra só o código, sem a palavra-passe: o serviço manda o deste período e o do
seguinte, selados para uma chave temporária da app. Daí em diante, cada
preenchimento aprovado traz também o código desse momento, calculado no serviço; o segredo não sai
de lá. A extensão põe o código no campo dele (`autocomplete="one-time-code"`, ou o único campo curto
com nome de código) nessa página ou na seguinte do site, até 30 s depois; numa página só com o
campo do código, Alt+Shift+P pede só o código, sem a palavra-passe (com várias contas com OTP no
site, a que se preencheu ou escreveu há pouco, ou então o telemóvel escolhe). Alt+Shift+C (botão
«Preencher conta») preenche só a conta, mesmo sem campo de palavra-passe, e Alt+Shift+O (botão «Preencher código») só
o código, no campo com o cursor ou no que se reconhece. Num programa do
terminal, `ferrolho otp --site <site> [--conta <conta>]` escreve só o código, depois de o telemóvel
aprovar, para ir direto ao comando: `npm publish --otp "$(ferrolho otp --site https://www.npmjs.com)"`;
se faltarem menos de 5 s ao código, espera pelo seguinte. Guardar outra palavra-passe na mesma
entrada, ou mudá-la de site, perde o OTP (o telemóvel avisa), porque a entrada nova tem outra chave.

Para tokens de outros programas, `ferrolho guardar --site <site> --conta <conta>` guarda um segredo
lido do stdin, e `ferrolho correr --site <site> --variavel <VAR> -- <comando>` corre o comando com
esse segredo só na variável de ambiente dele, depois de o telemóvel aprovar, com o comando à vista.
O `ferrolho-pc/gh`, posto antes do gh no PATH, faz isto a cada `gh`, com o token em `GH_TOKEN`.

Para a AWS, `ferrolho aws --papel <arn>` é o `credential_process` de um perfil: a chave de base (a
de um utilizador IAM que só pode assumir papéis, guardada para `https://sts.amazonaws.com`, com o
id da chave como conta) sai do serviço depois de o telemóvel aprovar o comando do `aws`, que
mostra, e troca-se por credenciais temporárias do papel (STS `AssumeRole`, assinado com SigV4). O
`aws` não as guarda, por isso cada comando pede o dedo.

### Windows

`ferrolho-windows/construir.sh` compila para `aarch64-pc-windows-gnullvm` (com o zig como
compilador) e monta a pasta do pacote. No Windows, com o modo de programador ligado,
`Add-AppxPackage -Register <pasta>\AppxManifest.xml`; abrir o Ferrolho pelo menu Iniciar regista o
gestor, que se liga em Definições > Contas > Chaves de acesso > Opções avançadas.
As palavras-passe no Chrome, no Edge e no Firefox do Windows: `instalar-extensao.ps1`, na mesma
pasta, regista o `ferrolho.exe` como programa nativo (no registo do utilizador), e a extensão
carrega-se a partir de `extensao` (no Firefox, sem assinatura, como extra temporário).

### A app

O início tem a procura (site ou conta), os pedidos pendentes, os códigos OTP (cada um com «Ver
código») e as contas por site, passkeys e palavras-passe juntas; cada conta abre a sua ficha, com
as ações em botões. Os aparelhos e o avançado têm ecrãs próprios. Tudo o que abre um segredo, ou
um código, pede o dedo de cada vez.

A versão final compila-se e assina-se no GitHub Actions (`.github/workflows/android.yml`), com a
chave de assinatura e o `google-services.json` só nos segredos do repositório;
`ferrolho-android/apk-da-ci.sh <commit>` (com o `GH_TOKEN`, pelo `ferrolho correr`) espera por ela e
descarrega o APK para `ferrolho-android/build/ci/`. Localmente,
`./gradlew assembleDebug` em `ferrolho-android`, com o `google-services.json` em
`ferrolho-android/app/` (fora do git); sem ele a app funciona, mas só vê os pedidos ao abrir.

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
git): `BUILDROOT`, `SAIDA`, `BC_BIN`, `CARGO`, `RUSTUP_HOME`, `CARGO_HOME`, `ZIG`,
`FERROLHO_CHAVE_SSH`, `ENDERECO` e `IMPRESSORA`.

## Licença

GPL-3.0-or-later (`COPYING`). O `ferrolho-windows` é GPL-3.0, porque usa o `win_webauthn` da
Bitwarden, que é GPL-3.0.

## Testes

`cargo test` corre o serviço por TLS mútuo com um PC e telemóveis simulados: registo e entrada
conferidos com a chave pública, recusas e expiração, cópia restaurada noutra pasta, segundo
telemóvel e revogação com troca de chaves, comandos autorizados, contexto das entradas por SSH,
histórico selado, palavras-passe (guardar, preencher, subdomínios, apagar) e avisos. Cada crate tem
ainda os seus (CBOR, CSV, mensagens nativas, comando mostrado no telemóvel).
