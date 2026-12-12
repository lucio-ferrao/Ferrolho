//! `pam_passarchy.so`: o `sudo` pede ao telemóvel que autorize o comando. O módulo lê o comando do
//! próprio processo (`/proc/self/cmdline`), cria no serviço um pedido «autorizar» com ele e espera
//! pela decisão. Em `/etc/pam.d/sudo`, como `sufficient` antes da palavra-passe: aprovado, o sudo
//! corre; recusado, expirado ou sem serviço, segue para a palavra-passe.
//!
//! Não chega a palavra do serviço: o resultado traz a assinatura do telemóvel, que o módulo confere
//! com as chaves de aprovação fixadas (`telemoveis.json`, de `passarchy-pam-teste fixar`). Quem se
//! fizesse passar pelo serviço não consegue assinar como o telemóvel.
//!
//! Com `modo=sessao` (o ecrã de entrada e o bloqueio do ecrã), o módulo pede a palavra-passe: se vier
//! vazia, vai ao telemóvel; se não, passa-a aos módulos seguintes e sai do caminho. Recomenda-se
//! `auth [success=done ignore=ignore default=die]`, para uma recusa no telemóvel não contar como
//! palavra-passe errada.
//!
//! Argumentos: `config=<pasta>` (a identidade do PC, o `servico.json` e o `telemoveis.json`; por
//! omissão /etc/passarchy-pam), `modo=sessao` e `prazo=<segundos>` (por omissão 60). A pasta tem de
//! ser só de quem corre o módulo: do root no sudo e no sddm, do utilizador no bloqueio do ecrã.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

use passarchy_servico::{
    Erro,
    ficheiro::Identidade,
    servico::{Operacao, comando_de, mensagem_aprovacao, verificar},
    tls,
};

/// As chaves de aprovação dos telemóveis, fixadas: só uma assinatura de uma delas autoriza.
pub const TELEMOVEIS: &str = "telemoveis.json";
use serde_json::{Value, json};

/// Como acabou um pedido de autorização.
#[derive(Debug, PartialEq)]
pub enum Decisao {
    Aprovado,
    /// Recusado, expirado ou cancelado: a razão.
    Negado(String),
    /// Sem serviço ou sem identidade: a razão.
    Indisponivel(String),
}

/// Pede ao serviço que um telemóvel autorize `comando`; espera até `prazo`. `aviso` recebe o que
/// mostrar ao utilizador enquanto espera.
pub fn autorizar(config: &Path, servico: &str, utilizador: &str, comando: &str, prazo: Duration, aviso: &dyn Fn(&str)) -> Decisao {
    let cliente = match cliente(config) {
        Ok(c) => c,
        Err(e) => return Decisao::Indisponivel(e.to_string()),
    };
    let tempo = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(t) => t,
        Err(e) => return Decisao::Indisponivel(e.to_string()),
    };
    tempo.block_on(async {
        let corpo = json!({
            "servico": servico,
            "utilizador": utilizador,
            "comando": comando,
            "prazo_ms": prazo.as_millis() as u64,
        });
        let chaves = match fixadas(config) {
            Ok(c) => c,
            Err(e) => return Decisao::Indisponivel(e),
        };
        let id = match pedir(&cliente, "POST", "/pedidos/autorizar", Some(corpo), Duration::from_secs(5)).await {
            Ok(r) => match r["pedido"].as_str() {
                Some(id) => id.to_string(),
                None => return Decisao::Indisponivel(format!("resposta sem pedido: {r}")),
            },
            Err(e) => return Decisao::Indisponivel(e),
        };
        aviso("Keyarchy: aprova no telemóvel (recusar lá passa à palavra-passe)…");
        let limite = Instant::now() + prazo + Duration::from_secs(5);
        while Instant::now() < limite {
            let caminho = format!("/pedidos/{id}/resultado?espera_ms=20000");
            let r = match pedir(&cliente, "GET", &caminho, None, Duration::from_secs(25)).await {
                Ok(r) => r,
                Err(e) => return Decisao::Indisponivel(e),
            };
            match r["situacao"].as_str() {
                Some("pendente") => continue,
                Some("aprovado") => {
                    let operacao = Operacao::Autorizar {
                        servico: servico.to_string(),
                        utilizador: utilizador.to_string(),
                        comando: comando.to_string(),
                    };
                    let mensagem = mensagem_aprovacao(&id, &operacao, None);
                    let assinatura = r["resultado"]["assinatura"].as_str().unwrap_or_default();
                    return if chaves.iter().any(|c| verificar(c, &mensagem, assinatura).is_ok()) {
                        Decisao::Aprovado
                    } else {
                        Decisao::Negado("a aprovação não vem de um telemóvel fixado".into())
                    };
                }
                Some(outra) => return Decisao::Negado(outra.to_string()),
                None => return Decisao::Indisponivel(format!("resposta sem situação: {r}")),
            }
        }
        Decisao::Negado("expirado".into())
    })
}

fn fixadas(config: &Path) -> Result<Vec<String>, String> {
    let texto = fs::read_to_string(config.join(TELEMOVEIS)).map_err(|e| format!("sem {TELEMOVEIS}: {e}"))?;
    let chaves: Vec<String> = serde_json::from_str(&texto).map_err(|e| format!("{TELEMOVEIS}: {e}"))?;
    if chaves.is_empty() {
        return Err(format!("{TELEMOVEIS} sem chaves"));
    }
    Ok(chaves)
}

/// Fixa as chaves de aprovação dos telemóveis registados, tal como o serviço (já fixado) as dá.
/// Corre-se ao instalar e quando os telemóveis mudam. Devolve os nomes dos telemóveis.
pub fn fixar(config: &Path) -> Result<Vec<String>, String> {
    let cliente = cliente(config).map_err(|e| e.to_string())?;
    let tempo = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let lista = tempo.block_on(pedir(&cliente, "GET", "/aparelhos", None, Duration::from_secs(10)))?;
    let telemoveis: Vec<&Value> = lista
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["tipo"] == "telemovel" && a["chave_aprovacao"].is_string())
        .collect();
    if telemoveis.is_empty() {
        return Err("o serviço não tem telemóveis com chave de aprovação".into());
    }
    let chaves: Vec<&str> = telemoveis.iter().filter_map(|a| a["chave_aprovacao"].as_str()).collect();
    fs::write(config.join(TELEMOVEIS), serde_json::to_vec_pretty(&chaves).expect("JSON")).map_err(|e| e.to_string())?;
    Ok(telemoveis.iter().map(|a| a["nome"].as_str().unwrap_or("?").to_string()).collect())
}

/// A configuração tem de ser só de quem corre o módulo (o root no sudo e no sddm, o utilizador no
/// bloqueio do ecrã): quem a pudesse mudar apontava-o a outro serviço ou fixava outras chaves.
fn so_do_dono(config: &Path) -> Result<(), String> {
    // O utilizador efetivo: no sudo é o root (o real é quem o chamou), no bloqueio do ecrã é o
    // próprio utilizador. SAFETY: geteuid não falha nem mexe em memória.
    let dono = unsafe { geteuid() };
    for nome in ["", "pc", "pc/certificado.pem", "pc/chave.pem", "servico.json", TELEMOVEIS] {
        let caminho = config.join(nome);
        let m = fs::symlink_metadata(&caminho).map_err(|e| format!("{}: {e}", caminho.display()))?;
        if m.uid() != dono || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err(format!("{} não é só de quem corre o módulo", caminho.display()));
        }
    }
    let chave = fs::metadata(config.join("pc/chave.pem")).map_err(|e| e.to_string())?;
    if chave.mode() & 0o077 != 0 {
        return Err("a chave do PC é legível por outros".into());
    }
    Ok(())
}

fn cliente(config: &Path) -> Result<tls::Cliente, Erro> {
    let identidade = Identidade {
        certificado: fs::read_to_string(config.join("pc/certificado.pem"))?,
        chave: fs::read_to_string(config.join("pc/chave.pem"))?,
    };
    let s: Value = serde_json::from_str(&fs::read_to_string(config.join("servico.json"))?)
        .map_err(|e| Erro::Corrompido(e.to_string()))?;
    let texto = s["impressao"].as_str().unwrap_or_default();
    let mut impressao = [0u8; 32];
    if texto.len() != 64 {
        return Err(Erro::Invalido("impressão do serviço inválida".into()));
    }
    for (i, b) in impressao.iter_mut().enumerate() {
        *b = u8::from_str_radix(&texto[2 * i..2 * i + 2], 16).map_err(|_| Erro::Invalido("impressão do serviço inválida".into()))?;
    }
    tls::Cliente::novo(s["endereco"].as_str().unwrap_or_default(), &identidade, impressao)
}

/// Um pedido ao serviço com prazo: sem ele, um serviço desligado prendia o sudo minutos.
async fn pedir(c: &tls::Cliente, metodo: &str, caminho: &str, corpo: Option<Value>, prazo: Duration) -> Result<Value, String> {
    match tokio::time::timeout(prazo, c.pedir(metodo, caminho, corpo)).await {
        Err(_) => Err("o serviço não respondeu a tempo".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok((codigo, r))) if (200..300).contains(&codigo) => Ok(r),
        Ok(Ok((codigo, r))) => Err(format!("{codigo}: {}", r["mensagem"].as_str().unwrap_or_default())),
    }
}

// ----- O módulo PAM -----

#[repr(C)]
pub struct PamHandle {
    _privado: [u8; 0],
}

const PAM_SUCCESS: c_int = 0;
const PAM_SERVICE: c_int = 1;
const PAM_USER: c_int = 2;
const PAM_TTY: c_int = 3;
const PAM_AUTH_ERR: c_int = 7;
const PAM_IGNORE: c_int = 25;
const PAM_TEXT_INFO: c_int = 4;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_AUTHTOK: c_int = 6;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    // O pam_info do pam_ext.h é uma macro sobre esta.
    fn pam_prompt(pamh: *mut PamHandle, style: c_int, response: *mut *mut c_char, fmt: *const c_char, ...) -> c_int;
    fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
}

unsafe extern "C" {
    fn geteuid() -> u32;
    fn free(p: *mut c_void);
}

/// Pede a palavra-passe pela conversa do PAM. Devolve-a (vazia se o utilizador não escreveu nada),
/// ou None se a conversa falhar.
fn pedir_palavra_passe(pamh: *mut PamHandle) -> Option<Vec<u8>> {
    let mut resposta: *mut c_char = std::ptr::null_mut();
    // SAFETY: formato fixo "%s"; a resposta é uma cadeia do PAM, que se apaga e liberta aqui.
    unsafe {
        let pergunta = c"Palavra-passe (vazia: aprovar no telemóvel): ";
        if pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &mut resposta, c"%s".as_ptr(), pergunta.as_ptr()) != PAM_SUCCESS {
            return None;
        }
        if resposta.is_null() {
            return Some(Vec::new());
        }
        let bytes = CStr::from_ptr(resposta).to_bytes().to_vec();
        std::ptr::write_bytes(resposta, 0, bytes.len());
        free(resposta as *mut c_void);
        Some(bytes)
    }
}

fn item(pamh: *mut PamHandle, tipo: c_int) -> Option<String> {
    let mut v: *const c_void = std::ptr::null();
    // SAFETY: o PAM dá um ponteiro para uma cadeia sua (ou nulo), válida durante a chamada.
    unsafe {
        if pam_get_item(pamh, tipo, &mut v) != PAM_SUCCESS || v.is_null() {
            return None;
        }
        Some(CStr::from_ptr(v as *const c_char).to_string_lossy().into_owned())
    }
}

fn informar(pamh: *mut PamHandle, texto: &str) {
    if let Ok(t) = CString::new(texto) {
        // SAFETY: formato fixo "%s" com uma cadeia terminada em zero; sem resposta a pedir.
        unsafe {
            pam_prompt(pamh, PAM_TEXT_INFO, std::ptr::null_mut(), c"%s".as_ptr(), t.as_ptr());
        }
    }
}

fn autenticar(pamh: *mut PamHandle, argc: c_int, argv: *const *const c_char) -> c_int {
    let mut config = "/etc/passarchy-pam".to_string();
    let mut prazo = 60;
    let mut sessao = false;
    for i in 0..argc.max(0) as usize {
        // SAFETY: o PAM dá `argc` cadeias terminadas em zero.
        let a = unsafe { CStr::from_ptr(*argv.add(i)) }.to_string_lossy().into_owned();
        if let Some(v) = a.strip_prefix("config=") {
            config = v.to_string();
        } else if let Some(v) = a.strip_prefix("prazo=") {
            prazo = v.parse().unwrap_or(prazo);
        } else if a == "modo=sessao" {
            sessao = true;
        }
    }
    let (Some(servico), Some(utilizador)) = (item(pamh, PAM_SERVICE), item(pamh, PAM_USER)) else {
        return PAM_IGNORE;
    };
    let comando = if sessao {
        // Com a palavra-passe escrita, o telemóvel nem é chamado: passa-a e sai do caminho.
        let Some(mut palavra) = pedir_palavra_passe(pamh) else {
            return PAM_IGNORE;
        };
        if !palavra.is_empty() {
            palavra.push(0);
            // SAFETY: cadeia terminada em zero; o PAM copia-a.
            unsafe { pam_set_item(pamh, PAM_AUTHTOK, palavra.as_ptr() as *const c_void) };
            palavra.iter_mut().for_each(|b| *b = 0);
            return PAM_IGNORE;
        }
        match servico.as_str() {
            "sddm" => "iniciar sessão no ecrã de entrada".to_string(),
            "hyprlock" | "kde" => "desbloquear o ecrã".to_string(),
            _ => "iniciar sessão".to_string(),
        }
    } else {
        // Os argumentos acabam todos em NUL; só o último NUL não separa nada.
        let bytes = fs::read("/proc/self/cmdline").unwrap_or_default();
        let argumentos: Vec<String> = bytes
            .strip_suffix(&[0])
            .unwrap_or(&bytes)
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        match comando_de(&argumentos) {
            Some(c) => c,
            None => {
                informar(pamh, "Keyarchy: comando comprido demais para o mostrar inteiro; usa a palavra-passe.");
                return PAM_IGNORE;
            }
        }
    };
    // No sudo, o terminal de onde veio o pedido: «sudo (pts/9)».
    let servico = match (sessao, item(pamh, PAM_TTY)) {
        (false, Some(tty)) if !tty.is_empty() => format!("{servico} ({})", tty.trim_start_matches("/dev/")),
        _ => servico,
    };
    if let Err(e) = so_do_dono(Path::new(&config)) {
        informar(pamh, &format!("Keyarchy indisponível: {e}"));
        return if sessao { PAM_AUTH_ERR } else { PAM_IGNORE };
    }
    // Numa sessão, recusar no telemóvel faz falhar esta tentativa; volta-se a tentar com a palavra-passe.
    let aviso = |t: &str| informar(pamh, if sessao { "Keyarchy: aprova no telemóvel…" } else { t });
    match autorizar(Path::new(&config), &servico, &utilizador, &comando, Duration::from_secs(prazo), &aviso) {
        Decisao::Aprovado => PAM_SUCCESS,
        Decisao::Negado(razao) => {
            informar(pamh, &format!("Keyarchy: {razao}."));
            PAM_AUTH_ERR
        }
        Decisao::Indisponivel(razao) => {
            informar(pamh, &format!("Keyarchy indisponível: {razao}"));
            // Numa sessão, a palavra-passe vazia não serve a mais ninguém: falha já.
            if sessao { PAM_AUTH_ERR } else { PAM_IGNORE }
        }
    }
}

/// # Safety
/// Chamada pelo PAM com os argumentos da linha do módulo.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(pamh: *mut PamHandle, _flags: c_int, argc: c_int, argv: *const *const c_char) -> c_int {
    // Um pânico não pode derrubar o sudo: passa à palavra-passe.
    std::panic::catch_unwind(|| autenticar(pamh, argc, argv)).unwrap_or(PAM_IGNORE)
}

/// # Safety
/// Chamada pelo PAM; o módulo não guarda credenciais.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(_pamh: *mut PamHandle, _flags: c_int, _argc: c_int, _argv: *const *const c_char) -> c_int {
    PAM_SUCCESS
}
