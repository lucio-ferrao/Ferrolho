//! Middleware de chaves FIDO do OpenSSH (`SecurityKeyProvider`): em vez de falar com uma chave
//! USB, o ssh pede ao serviço Keyarchy que crie a chave ou assine, e o serviço manda aprovar no
//! telemóvel. A assinatura leva o contexto, para o telemóvel mostrar o que se está a fazer: o
//! comando de quem chamou o ssh (`git push origin main`) e o do próprio ssh.
//!
//! No `~/.ssh/config`, por servidor: `SecurityKeyProvider <caminho>`, para `libpassarchy_ssh.so`
//! no Linux ou `passarchy_ssh.dll` no Windows. A identidade e o serviço são os do comando
//! `keyarchy` deste utilizador (`~/.config/keyarchy`, `%APPDATA%\keyarchy`). As chaves fazem-se
//! com `ssh-keygen -t ecdsa-sk -w <caminho>`, ou no Linux também pela chave virtual.
//!
//! O contexto vem dos processos do utilizador: informa, não garante. Um programa do mesmo
//! utilizador pode fazer-se passar por outro comando, como já pode pedir outra aplicação.

use std::{
    ffi::{CStr, c_char, c_int, c_void},
    fs,
    path::Path,
    time::Duration,
};

use keyarchy_servico::{Erro, autenticador, b64, de_b64, ficheiro::Identidade, servico::comando_de, tls};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// A versão da interface do OpenSSH 10.5 (`sk-api.h`).
const SSH_SK_VERSION_MAJOR: u32 = 0x000a_0000;
const SSH_SK_ECDSA: u32 = 0x00;
const SSH_SK_ERR_GENERAL: c_int = -1;
const SSH_SK_ERR_UNSUPPORTED: c_int = -2;

/// O tempo que o telemóvel tem para aprovar.
const PRAZO_MS: u64 = 60_000;

/// `struct sk_enroll_response` de `sk-api.h`.
#[repr(C)]
pub struct SkEnrollResponse {
    flags: u8,
    public_key: *mut u8,
    public_key_len: usize,
    key_handle: *mut u8,
    key_handle_len: usize,
    signature: *mut u8,
    signature_len: usize,
    attestation_cert: *mut u8,
    attestation_cert_len: usize,
    authdata: *mut u8,
    authdata_len: usize,
}

/// `struct sk_option` de `sk-api.h`: uma opção do `ssh-keygen` (`-O user=…`), numa lista que acaba
/// em NULL.
#[repr(C)]
pub struct SkOption {
    name: *mut c_char,
    value: *mut c_char,
    required: u8,
}

/// `struct sk_sign_response` de `sk-api.h`.
#[repr(C)]
pub struct SkSignResponse {
    flags: u8,
    counter: u32,
    sig_r: *mut u8,
    sig_r_len: usize,
    sig_s: *mut u8,
    sig_s_len: usize,
}

#[unsafe(no_mangle)]
pub extern "C" fn sk_api_version() -> u32 {
    SSH_SK_VERSION_MAJOR
}

/// Cria a chave: uma passkey da aplicação (`ssh:github.com`) no serviço, aprovada no telemóvel.
///
/// # Safety
/// Chamada pelo OpenSSH, com os ponteiros e tamanhos de `sk-api.h`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn sk_enroll(
    alg: u32,
    desafio: *const u8,
    desafio_len: usize,
    aplicacao: *const c_char,
    flags: u8,
    _pin: *const c_char,
    opcoes: *mut *mut SkOption,
    resposta: *mut *mut SkEnrollResponse,
) -> c_int {
    if alg != SSH_SK_ECDSA {
        return SSH_SK_ERR_UNSUPPORTED;
    }
    if desafio.is_null() || aplicacao.is_null() || resposta.is_null() {
        return SSH_SK_ERR_GENERAL;
    }
    // SAFETY: o OpenSSH passa o desafio deste tamanho, a aplicação terminada em NUL e as opções
    // numa lista que acaba em NULL.
    let (desafio, aplicacao, utilizador) = unsafe {
        (
            std::slice::from_raw_parts(desafio, desafio_len),
            CStr::from_ptr(aplicacao),
            opcao(opcoes, "user").unwrap_or_default(),
        )
    };
    let Ok(aplicacao) = aplicacao.to_str() else {
        return SSH_SK_ERR_GENERAL;
    };
    // Como o sk-usbhid: o id do utilizador tem 32 bytes, com o nome dado (-O user=) e zeros.
    let mut id = [0u8; 32];
    let n = utilizador.len().min(32);
    id[..n].copy_from_slice(&utilizador.as_bytes()[..n]);
    match std::panic::catch_unwind(|| criar(aplicacao, desafio, &id)) {
        // SAFETY: `resposta` é o ponteiro de saída do OpenSSH.
        Ok(Ok(c)) => unsafe { responder_criacao(&c, flags, resposta) },
        Ok(Err(e)) => {
            aviso(&e);
            SSH_SK_ERR_GENERAL
        }
        Err(_) => SSH_SK_ERR_GENERAL,
    }
}

/// O valor da opção `nome` numa lista do OpenSSH.
///
/// # Safety
/// `opcoes` é NULL ou uma lista de `SkOption` que acaba em NULL, com textos terminados em NUL.
unsafe fn opcao(opcoes: *mut *mut SkOption, nome: &str) -> Option<String> {
    if opcoes.is_null() {
        return None;
    }
    let mut i = 0;
    loop {
        // SAFETY: a lista acaba num ponteiro NULL, antes do qual todos apontam para opções.
        let o = unsafe { *opcoes.add(i) };
        if o.is_null() {
            return None;
        }
        // SAFETY: como acima; os textos acabam em NUL.
        let o = unsafe { &*o };
        if !o.name.is_null() && unsafe { CStr::from_ptr(o.name) }.to_bytes() == nome.as_bytes() {
            return (!o.value.is_null()).then(|| unsafe { CStr::from_ptr(o.value) }.to_string_lossy().into_owned());
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn sk_load_resident_keys(
    _pin: *const c_char,
    _opcoes: *mut *mut c_void,
    _chaves: *mut *mut *mut c_void,
    _n: *mut usize,
) -> c_int {
    SSH_SK_ERR_UNSUPPORTED
}

/// Assina `dados` com a passkey `chave` da aplicação (`ssh:github.com`), aprovada no telemóvel.
///
/// # Safety
/// Chamada pelo OpenSSH, com os ponteiros e tamanhos de `sk-api.h`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn sk_sign(
    alg: u32,
    dados: *const u8,
    dados_len: usize,
    aplicacao: *const c_char,
    chave: *const u8,
    chave_len: usize,
    _flags: u8,
    _pin: *const c_char,
    _opcoes: *mut *mut c_void,
    resposta: *mut *mut SkSignResponse,
) -> c_int {
    if alg != SSH_SK_ECDSA {
        return SSH_SK_ERR_UNSUPPORTED;
    }
    if dados.is_null() || aplicacao.is_null() || chave.is_null() || resposta.is_null() {
        return SSH_SK_ERR_GENERAL;
    }
    // SAFETY: o OpenSSH passa buffers destes tamanhos e a aplicação terminada em NUL.
    let (dados, chave, aplicacao) = unsafe {
        (
            std::slice::from_raw_parts(dados, dados_len),
            std::slice::from_raw_parts(chave, chave_len),
            CStr::from_ptr(aplicacao),
        )
    };
    let Ok(aplicacao) = aplicacao.to_str() else {
        return SSH_SK_ERR_GENERAL;
    };
    match std::panic::catch_unwind(|| assinar(aplicacao, dados, chave)) {
        // SAFETY: `resposta` é o ponteiro de saída do OpenSSH.
        Ok(Ok(a)) => unsafe { responder(&a, resposta) },
        Ok(Err(e)) => {
            aviso(&e);
            SSH_SK_ERR_GENERAL
        }
        Err(_) => SSH_SK_ERR_GENERAL,
    }
}

/// Um erro para quem corre o ssh: no stderr e, no Windows, também em
/// `%LOCALAPPDATA%\keyarchy\ssh.log`, porque lá o stderr do `ssh-sk-helper` não chega a lado nenhum.
fn aviso(e: &str) {
    eprintln!("Keyarchy: {e}");
    #[cfg(windows)]
    if let Some(dir) = dirs::data_local_dir().map(|d| d.join("keyarchy")) {
        use std::io::Write;
        let _ = fs::create_dir_all(&dir);
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(dir.join("ssh.log")) {
            let _ = writeln!(f, "{} {e}", keyarchy_servico::agora());
        }
    }
}

/// O que o OpenSSH precisa de uma chave nova: o ponto público, o id da credencial (que ele guarda
/// como «key handle» no ficheiro da chave) e os dados do autenticador.
#[derive(Debug, PartialEq)]
struct Criacao {
    ponto: Vec<u8>,
    id: Vec<u8>,
    dados: Vec<u8>,
}

fn criar(aplicacao: &str, desafio: &[u8], utilizador: &[u8; 32]) -> Result<Criacao, String> {
    let cliente = cliente_do_utilizador()?;
    // Como o sk-usbhid: o clientDataHash é o SHA-256 do desafio do ssh-keygen.
    let cdh = Sha256::digest(desafio);
    let corpo = json!({
        "rp_id": aplicacao,
        "utilizador": { "id": b64(utilizador), "nome": "openssh", "nome_visivel": "openssh" },
        "client_data_hash": b64(&cdh),
        "algoritmos": [-7],
        "prazo_ms": PRAZO_MS,
    });
    let r = executar(&cliente, "/pedidos/registar", corpo)?;
    ler_criacao(&r, aplicacao)
}

fn ler_criacao(r: &Value, aplicacao: &str) -> Result<Criacao, String> {
    let dados = r["dados_autenticador"]
        .as_str()
        .ok_or("resultado sem dados_autenticador")
        .and_then(|t| de_b64(t).map_err(|_| "dados_autenticador mal formados"))?;
    if dados.len() < 55 || dados[..32] != Sha256::digest(aplicacao.as_bytes())[..] {
        return Err("dados do autenticador de outra aplicação".into());
    }
    let id = autenticador::id_credencial_de(&dados).ok_or("dados do autenticador sem credencial")?;
    let ponto = autenticador::ponto_publico_de(&dados).ok_or("dados do autenticador sem chave P-256")?;
    Ok(Criacao { ponto, id, dados })
}

/// O que o OpenSSH precisa da asserção: as marcas e o contador dos dados do autenticador e a
/// assinatura ECDSA em r e s.
#[derive(Debug, PartialEq)]
struct Assinatura {
    flags: u8,
    contador: u32,
    r: Vec<u8>,
    s: Vec<u8>,
}

fn assinar(aplicacao: &str, dados: &[u8], chave: &[u8]) -> Result<Assinatura, String> {
    let contexto = contexto()?;
    let cliente = cliente_do_utilizador()?;
    // Como o sk-usbhid: o clientDataHash é o SHA-256 dos dados do ssh.
    let cdh = Sha256::digest(dados);
    let corpo = json!({
        "rp_id": aplicacao,
        "client_data_hash": b64(&cdh),
        "lista_permitida": [b64(chave)],
        "contexto": contexto,
        "prazo_ms": PRAZO_MS,
    });
    let r = executar(&cliente, "/pedidos/entrar", corpo)?;
    ler_resultado(&r, aplicacao, chave)
}

/// O cliente do serviço com a identidade deste utilizador: a do comando `keyarchy`.
fn cliente_do_utilizador() -> Result<tls::Cliente, String> {
    let config = keyarchy_servico::pasta_config(&dirs::config_dir().ok_or("sem pasta de configuração")?);
    cliente(&config).map_err(|e| format!("{}: {e}", config.display()))
}

/// Faz o pedido e espera que o telemóvel decida; devolve o resultado, se for aprovado.
fn executar(cliente: &tls::Cliente, caminho: &str, corpo: Value) -> Result<Value, String> {
    let tempo = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    tempo.block_on(async {
        let r = pedir(cliente, "POST", caminho, Some(corpo)).await?;
        let id = r["pedido"].as_str().ok_or("resposta sem pedido")?.to_string();
        loop {
            let r = pedir(cliente, "GET", &format!("/pedidos/{id}/resultado?espera_ms=30000"), None).await?;
            match r["situacao"].as_str() {
                Some("pendente") => continue,
                Some("aprovado") => return Ok(r["resultado"].clone()),
                Some(outra) => return Err(format!("pedido {outra}")),
                None => return Err("resposta sem situação".to_string()),
            }
        }
    })
}

fn ler_resultado(r: &Value, aplicacao: &str, chave: &[u8]) -> Result<Assinatura, String> {
    let campo = |nome: &str| {
        r[nome]
            .as_str()
            .ok_or(format!("resultado sem {nome}"))
            .and_then(|t| de_b64(t).map_err(|e| e.to_string()))
    };
    if campo("id_credencial")? != chave {
        return Err("o serviço assinou com outra credencial".into());
    }
    let da = campo("dados_autenticador")?;
    if da.len() != 37 || da[..32] != Sha256::digest(aplicacao.as_bytes())[..] {
        return Err("dados do autenticador de outra aplicação ou com extensões".into());
    }
    let (r, s) = der_ecdsa(&campo("assinatura")?).ok_or("assinatura mal formada")?;
    Ok(Assinatura {
        flags: da[32],
        contador: u32::from_be_bytes([da[33], da[34], da[35], da[36]]),
        r,
        s,
    })
}

/// `SEQUENCE { INTEGER r, INTEGER s }` em DER, com os comprimentos curtos da P-256; r e s saem
/// sem os zeros à esquerda, como do `BN_bn2bin`.
fn der_ecdsa(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let [0x30, n, corpo @ ..] = d else { return None };
    if *n >= 0x80 || usize::from(*n) != corpo.len() {
        return None;
    }
    let (r, resto) = inteiro(corpo)?;
    let (s, resto) = inteiro(resto)?;
    resto.is_empty().then_some((r, s))
}

fn inteiro(d: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let [0x02, n, resto @ ..] = d else { return None };
    let n = usize::from(*n);
    if n == 0 || n > 33 || resto.len() < n {
        return None;
    }
    let (v, resto) = resto.split_at(n);
    let zeros = v.iter().take_while(|b| **b == 0).count();
    Some((v[zeros..].to_vec(), resto))
}

/// O comando de quem chamou o ssh e o do ssh. Isto corre no `ssh-sk-helper`, filho do ssh; uma
/// shell interativa (só o nome, sem argumentos) não diz nada e fica de fora.
fn contexto() -> Result<Vec<String>, String> {
    let ssh = processos::pai_deste();
    let mut linhas = vec![];
    if let Some(avo) = processos::pai(ssh) {
        let a = processos::argumentos(avo);
        if a.len() > 1 {
            linhas.push(mostrar(&a)?);
        }
    }
    linhas.push(mostrar(&processos::argumentos(ssh))?);
    Ok(linhas)
}

fn mostrar(argumentos: &[String]) -> Result<String, String> {
    comando_de(argumentos).ok_or_else(|| "comando comprido demais para o mostrar no telemóvel".to_string())
}

/// Os processos no Linux: pelo `/proc`.
#[cfg(unix)]
mod processos {
    use std::fs;

    /// O pai deste processo: o ssh.
    pub fn pai_deste() -> u32 {
        // SAFETY: getppid não falha nem mexe em memória.
        unsafe { libc::getppid() as u32 }
    }

    pub fn pai(pid: u32) -> Option<u32> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Depois do nome entre parênteses (que pode ter espaços): o estado e o pai.
        stat[stat.rfind(')')? + 1..].split_whitespace().nth(1)?.parse().ok()
    }

    pub fn argumentos(pid: u32) -> Vec<String> {
        let bytes = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if bytes.is_empty() {
            return vec![];
        }
        // Os argumentos acabam todos em NUL; só o último NUL não separa nada.
        bytes
            .strip_suffix(&[0])
            .unwrap_or(&bytes)
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect()
    }
}

/// Os processos no Windows: o pai pela lista do Toolhelp e a linha de comandos de outro processo
/// pelo `NtQueryInformationProcess`, partida em argumentos como o Windows a parte.
#[cfg(windows)]
mod processos {
    use windows_sys::{
        Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation},
        Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE, LocalFree, UNICODE_STRING},
            System::{
                Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
                Threading::{GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
            },
            UI::Shell::CommandLineToArgvW,
        },
    };

    /// O pai deste processo: o ssh.
    pub fn pai_deste() -> u32 {
        // SAFETY: não mexe em memória.
        pai(unsafe { GetCurrentProcessId() }).unwrap_or(0)
    }

    pub fn pai(pid: u32) -> Option<u32> {
        // SAFETY: a fotografia dos processos fecha-se no fim; a entrada leva o seu tamanho.
        unsafe {
            let s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if s == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            let mut encontrado = None;
            let mut ok = Process32FirstW(s, &mut e);
            while ok != 0 {
                if e.th32ProcessID == pid {
                    encontrado = Some(e.th32ParentProcessID);
                    break;
                }
                ok = Process32NextW(s, &mut e);
            }
            CloseHandle(s);
            encontrado.filter(|p| *p != 0)
        }
    }

    pub fn argumentos(pid: u32) -> Vec<String> {
        // SAFETY: o processo abre-se só para consulta e fecha-se; o buffer (alinhado a 8, de u64)
        // recebe um UNICODE_STRING seguido do texto, que o Windows diz caber; a lista do
        // CommandLineToArgvW liberta-se com LocalFree.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return vec![];
            }
            let mut buf = vec![0u64; 1024];
            let mut n = 0u32;
            let mut r = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut n);
            if r < 0 && n as usize > buf.len() * 8 {
                buf = vec![0u64; (n as usize).div_ceil(8)];
                r = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut n);
            }
            CloseHandle(h);
            if r < 0 {
                return vec![];
            }
            let u = &*buf.as_ptr().cast::<UNICODE_STRING>();
            if u.Buffer.is_null() || u.Length == 0 {
                return vec![];
            }
            let mut texto = std::slice::from_raw_parts(u.Buffer, usize::from(u.Length / 2)).to_vec();
            texto.push(0);
            let mut quantos = 0;
            let lista = CommandLineToArgvW(texto.as_ptr(), &mut quantos);
            if lista.is_null() {
                return vec![String::from_utf16_lossy(&texto[..texto.len() - 1])];
            }
            let argumentos = (0..quantos.max(0) as usize)
                .map(|i| {
                    let p = *lista.add(i);
                    let mut l = 0;
                    while *p.add(l) != 0 {
                        l += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, l))
                })
                .collect();
            LocalFree(lista.cast());
            argumentos
        }
    }
}

fn cliente(config: &Path) -> Result<tls::Cliente, Erro> {
    let identidade = Identidade {
        certificado: fs::read_to_string(config.join("pc/certificado.pem"))?,
        chave: fs::read_to_string(config.join("pc/chave.pem"))?,
    };
    let s: Value = serde_json::from_str(&fs::read_to_string(config.join("servico.json"))?)
        .map_err(|e| Erro::Corrompido(e.to_string()))?;
    let texto = s["impressao"].as_str().unwrap_or_default();
    let invalida = || Erro::Invalido("impressão do serviço inválida".into());
    if texto.len() != 64 {
        return Err(invalida());
    }
    let mut impressao = [0u8; 32];
    for (i, b) in impressao.iter_mut().enumerate() {
        *b = u8::from_str_radix(texto.get(2 * i..2 * i + 2).ok_or_else(invalida)?, 16).map_err(|_| invalida())?;
    }
    tls::Cliente::novo(s["endereco"].as_str().unwrap_or_default(), &identidade, impressao)
}

/// Um pedido ao serviço com prazo: um serviço que não responde não prende o ssh.
async fn pedir(c: &tls::Cliente, metodo: &str, caminho: &str, corpo: Option<Value>) -> Result<Value, String> {
    match tokio::time::timeout(Duration::from_secs(45), c.pedir(metodo, caminho, corpo)).await {
        Err(_) => Err("o serviço não respondeu a tempo".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok((codigo, r))) if (200..300).contains(&codigo) => Ok(r),
        Ok(Ok((codigo, r))) => Err(format!("{codigo}: {}", r["mensagem"].as_str().unwrap_or_default())),
    }
}

/// Uma cópia que o OpenSSH liberta com `free()`: reservada com `calloc`.
///
/// # Safety
/// Só reserva e copia o que cabe; NULL se não houver memória.
unsafe fn copia(b: &[u8]) -> *mut u8 {
    // SAFETY: a cópia cabe no que se reservou.
    unsafe {
        let p = libc::calloc(1, b.len().max(1)).cast::<u8>();
        if !p.is_null() {
            std::ptr::copy_nonoverlapping(b.as_ptr(), p, b.len());
        }
        p
    }
}

/// Entrega a chave nova ao OpenSSH, que liberta tudo com `free()`. Sem atestação: a assinatura e o
/// certificado ficam vazios, como numa credencial com atestação "none".
///
/// # Safety
/// `resposta` tem de ser o ponteiro de saída do `sk_enroll`.
unsafe fn responder_criacao(c: &Criacao, flags: u8, resposta: *mut *mut SkEnrollResponse) -> c_int {
    // SAFETY: calloc e free com tamanhos e ponteiros próprios.
    unsafe {
        let (ponto, id, dados) = (copia(&c.ponto), copia(&c.id), copia(&c.dados));
        let saida = libc::calloc(1, size_of::<SkEnrollResponse>()).cast::<SkEnrollResponse>();
        if ponto.is_null() || id.is_null() || dados.is_null() || saida.is_null() {
            for p in [ponto, id, dados] {
                libc::free(p.cast());
            }
            libc::free(saida.cast());
            return SSH_SK_ERR_GENERAL;
        }
        saida.write(SkEnrollResponse {
            flags,
            public_key: ponto,
            public_key_len: c.ponto.len(),
            key_handle: id,
            key_handle_len: c.id.len(),
            signature: std::ptr::null_mut(),
            signature_len: 0,
            attestation_cert: std::ptr::null_mut(),
            attestation_cert_len: 0,
            authdata: dados,
            authdata_len: c.dados.len(),
        });
        *resposta = saida;
    }
    0
}

/// Entrega a assinatura ao OpenSSH, que liberta tudo com `free()`.
///
/// # Safety
/// `resposta` tem de ser o ponteiro de saída do `sk_sign`.
unsafe fn responder(a: &Assinatura, resposta: *mut *mut SkSignResponse) -> c_int {
    // SAFETY: calloc e free com tamanhos e ponteiros próprios.
    unsafe {
        let (r, s) = (copia(&a.r), copia(&a.s));
        let saida = libc::calloc(1, size_of::<SkSignResponse>()).cast::<SkSignResponse>();
        if r.is_null() || s.is_null() || saida.is_null() {
            libc::free(r.cast());
            libc::free(s.cast());
            libc::free(saida.cast());
            return SSH_SK_ERR_GENERAL;
        }
        saida.write(SkSignResponse {
            flags: a.flags,
            counter: a.contador,
            sig_r: r,
            sig_r_len: a.r.len(),
            sig_s: s,
            sig_s_len: a.s.len(),
        });
        *resposta = saida;
    }
    0
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn der_com_e_sem_zeros() {
        let mut d = vec![0x30, 0x45, 0x02, 0x21, 0x00];
        d.extend([0x80; 32]);
        d.extend([0x02, 0x20]);
        d.extend([0x01; 32]);
        assert_eq!(der_ecdsa(&d), Some((vec![0x80; 32], vec![0x01; 32])));
        // Bytes a mais no fim, ou um comprimento que não bate: recusado.
        let mut mais = d.clone();
        mais.push(0);
        assert_eq!(der_ecdsa(&mais), None);
        d[1] = 0x44;
        assert_eq!(der_ecdsa(&d), None);
    }

    #[test]
    fn resultado_confere_a_credencial_e_a_aplicacao() {
        let mut da = Sha256::digest(b"ssh:github.com").to_vec();
        da.push(0x05);
        da.extend(7u32.to_be_bytes());
        let mut assinatura = vec![0x30, 0x06, 0x02, 0x01, 0x09, 0x02, 0x01, 0x0a];
        let r = json!({
            "id_credencial": b64(b"chave"),
            "dados_autenticador": b64(&da),
            "assinatura": b64(&assinatura),
        });
        let a = ler_resultado(&r, "ssh:github.com", b"chave").unwrap();
        assert_eq!(a, Assinatura { flags: 0x05, contador: 7, r: vec![9], s: vec![10] });
        assert!(ler_resultado(&r, "ssh:outro", b"chave").is_err());
        assert!(ler_resultado(&r, "ssh:github.com", b"outra").is_err());
        assinatura[1] = 0x07;
        let mut errada = r.clone();
        errada["assinatura"] = json!(b64(&assinatura));
        assert!(ler_resultado(&errada, "ssh:github.com", b"chave").is_err());
    }

    #[test]
    fn criacao_le_o_ponto_e_o_id_da_aplicacao_certa() {
        let mut dados = Sha256::digest(b"ssh:olivais").to_vec();
        dados.extend([0x45, 0, 0, 0, 0]);
        dados.extend([0u8; 16]);
        dados.extend([0, 3, 1, 2, 3]);
        let cose = ciborium::Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), ciborium::Value::Bytes(vec![0x11; 32])),
            ((-3).into(), ciborium::Value::Bytes(vec![0x22; 32])),
        ]);
        ciborium::into_writer(&cose, &mut dados).unwrap();
        let r = json!({ "dados_autenticador": b64(&dados) });
        let c = ler_criacao(&r, "ssh:olivais").unwrap();
        let mut ponto = vec![0x04];
        ponto.extend([0x11; 32]);
        ponto.extend([0x22; 32]);
        assert_eq!(c, Criacao { ponto, id: vec![1, 2, 3], dados: dados.clone() });
        assert!(ler_criacao(&r, "ssh:outro").is_err());
    }

    #[test]
    fn opcoes_do_openssh() {
        let nome = c"user".as_ptr().cast_mut();
        let valor = c"lucio".as_ptr().cast_mut();
        let mut o = SkOption { name: nome, value: valor, required: 0 };
        let mut lista = [&mut o as *mut SkOption, std::ptr::null_mut()];
        // SAFETY: lista terminada em NULL, com textos terminados em NUL.
        unsafe {
            assert_eq!(opcao(lista.as_mut_ptr(), "user").as_deref(), Some("lucio"));
            assert_eq!(opcao(lista.as_mut_ptr(), "device"), None);
            assert_eq!(opcao(std::ptr::null_mut(), "user"), None);
        }
    }
}
