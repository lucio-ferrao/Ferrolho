//! O coração do serviço: os pedidos pendentes, as aprovações e as regras de quem pode fazer o quê.
//!
//! Não há estado trancado nem desbloqueado: a lista está sempre à vista e as chaves estão sempre
//! fechadas. Cada aprovação abre só a chave de que precisa, durante a operação:
//! - **entrada:** o telemóvel escolhe a conta, pede o desafio da sua cópia da chave dessa passkey
//!   ([`Servico::desafio`]) e, com um só dedo, assina a aprovação e faz o acordo de chaves. O
//!   serviço abre essa cópia, decifra a chave privada, assina e esquece as duas.
//! - **passkey nova:** basta a aprovação; as cópias fazem-se com metades públicas.
//! - **registar ou revogar um aparelho:** o desafio é o da cópia da chave mestra do telemóvel que
//!   aprova (ou o código de recuperação, em [`Servico::aprovar_com_codigo`]). Com a mestra aberta,
//!   o serviço faz as cópias para o telemóvel novo, ou troca as chaves todas na revogação.
//!
//! A aprovação é uma assinatura ECDSA P-256 (SHA-256, DER) da mensagem de [`mensagem_aprovacao`],
//! que o telemóvel monta a partir dos detalhes que mostra. O serviço monta a mesma mensagem a partir
//! do pedido que guardou, por isso uma aprovação não serve para outro pedido, site ou resumo.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use p256::{
    NonZeroScalar, PublicKey, SecretKey,
    ecdsa::{DerSignature, VerifyingKey, signature::Verifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};
use zeroize::Zeroizing;

use crate::{
    Erro, agora, autenticador, b64,
    cripto::{self, Chave},
    de_b64,
    ficheiro::{
        Aparelho, Copia, CopiaHistorico, Destino, EntradaHistorico, Ficheiro, Gesto, Historico,
        Identidade, MAXIMO_HISTORICO, PalavraPasseGuardada, PasskeyGuardada, TipoAparelho,
    },
    hex, id_novo,
    registos::Registos,
    tls::{self, Acessos, Permitidas},
};

/// Prazo por omissão e máximo de um pedido de entrada ou registo.
const PRAZO_OMISSAO: Duration = Duration::from_secs(60);
const PRAZO_MAXIMO: Duration = Duration::from_secs(300);
/// Prazo dos pedidos sobre aparelhos, dos convites e dos desafios.
const PRAZO_APARELHOS: Duration = Duration::from_secs(300);
const PRAZO_CONVITE: Duration = Duration::from_secs(600);
const PRAZO_DESAFIO: Duration = Duration::from_secs(120);
/// O máximo de palavras-passe num pedido de guardar (uma importação).
const MAXIMO_PALAVRAS_PASSE: usize = 5000;
/// Quanto tempo um pedido fechado fica para quem o fez ir buscar o resultado.
const GUARDAR_FECHADO: Duration = Duration::from_secs(300);

/// Quem leva os avisos aos telemóveis: o Firebase ([`crate::firebase`]) ou só os registos.
pub trait Avisador: Send + Sync {
    /// `tokens`: os tokens do Firebase dos telemóveis a avisar.
    fn avisar(&self, tokens: Vec<String>, aviso: Aviso);
}

#[derive(Debug, Clone)]
pub enum Aviso {
    /// Há um pedido novo com este identificador.
    Pedido(String),
    /// Uma entrada foi aprovada: os telemóveis mostram-na numa notificação silenciosa.
    Entrada(String),
}

pub struct AvisadorRegistos(pub Arc<Registos>);

impl Avisador for AvisadorRegistos {
    fn avisar(&self, tokens: Vec<String>, aviso: Aviso) {
        self.0
            .escrever(format!("aviso {aviso:?} para {} telemóveis (sem Firebase)", tokens.len()));
    }
}

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(tag = "situacao", rename_all = "lowercase")]
pub enum Situacao {
    Pendente,
    Aprovado { resultado: Value },
    Recusado,
    Expirado,
    Cancelado,
    Falhou { erro: String },
}

#[derive(Clone, Serialize, Debug)]
pub struct Conta {
    pub id_credencial: String,
    pub nome: Option<String>,
    pub nome_visivel: Option<String>,
}

/// Uma palavra-passe a guardar, como o telemóvel a vê: o site e a conta.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct EntradaPalavraPasse {
    pub site: String,
    pub utilizador: String,
    /// O gesto de entrar, se o browser o aprendeu ao submeter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gesto: Option<Gesto>,
    /// A entrada que esta substitui tem OTP, e perde-o: a palavra-passe nova vem com uma chave nova,
    /// e o segredo do OTP estava cifrado com a antiga. O telemóvel avisa antes de aprovar.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub perde_otp: bool,
}

/// Uma conta que um preenchimento pode usar.
#[derive(Clone, Serialize, Debug)]
pub struct ContaPalavraPasse {
    pub id: String,
    pub site: String,
    pub utilizador: String,
}

/// Uma palavra-passe em memória: apaga-se ao sair, e nunca aparece num `{:?}`.
#[derive(Clone)]
pub struct Segredo(pub Zeroizing<String>);

impl std::fmt::Debug for Segredo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Segredo(…)")
    }
}

/// O que um telemóvel vê das palavras-passe guardadas (sem elas).
#[derive(Serialize)]
pub struct PalavraPassePublica {
    pub id: String,
    pub site: String,
    pub utilizador: String,
    pub criada: u64,
    pub alterada: u64,
    /// Se a entrada tem OTP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub otp: bool,
}

#[derive(Clone, Serialize, Debug)]
pub struct UtilizadorPedido {
    pub id: String,
    pub nome: String,
    pub nome_visivel: String,
}

#[derive(Clone, Serialize, Debug)]
#[serde(tag = "tipo", rename_all = "kebab-case")]
pub enum Operacao {
    Entrar {
        rp_id: String,
        client_data_hash: String,
        contas: Vec<Conta>,
        /// O que levou à entrada, como o PC o diz: no ssh, o comando de quem o chamou e o do
        /// próprio ssh. Informativo, não verificado: vem dos processos do utilizador.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        contexto: Vec<String>,
    },
    Registar {
        rp_id: String,
        rp_nome: Option<String>,
        utilizador: UtilizadorPedido,
        client_data_hash: String,
    },
    RegistarAparelho {
        nome: String,
        aparelho_tipo: TipoAparelho,
        impressao: String,
        #[serde(skip)]
        chave_aprovacao: Option<String>,
        #[serde(skip)]
        chave_desbloqueio: Option<String>,
    },
    RevogarAparelho {
        aparelho: String,
        nome: String,
    },
    /// Guarda palavras-passe novas ou trocadas: uma, ou as de uma importação. As palavras-passe não
    /// se mostram, não se assinam e não vão para o histórico.
    GuardarPalavrasPasse {
        entradas: Vec<EntradaPalavraPasse>,
        #[serde(skip)]
        segredos: Vec<Segredo>,
    },
    /// Preenche uma palavra-passe do `site`, dito pelo browser: o telemóvel escolhe a conta e o
    /// serviço entrega-a selada para `chave` (SEC1, base64url), a chave temporária de quem pediu.
    /// (Os campos não se chamam `id` nem `origem`: são os do pedido.)
    Preencher {
        site: String,
        contas: Vec<ContaPalavraPasse>,
        chave: String,
        /// O que levou ao pedido, como o PC o diz: no `ferrolho correr`, o comando que vai receber a
        /// palavra-passe (`gh pr list`). Informativo, como o de uma entrada.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        contexto: Vec<String>,
    },
    /// Junta à palavra-passe `palavra_passe` o segredo de um OTP (TOTP), lido de um `otpauth://`
    /// ou da chave em base32: o telemóvel abre a chave da entrada, que cifra o segredo.
    GuardarOtp {
        palavra_passe: String,
        site: String,
        utilizador: String,
        #[serde(skip)]
        otp: Option<Segredo>,
    },
    /// O código do OTP da palavra-passe `palavra_passe`, sem ela: o deste período e o do seguinte,
    /// selados para `chave`, a chave temporária de quem pede.
    VerOtp {
        palavra_passe: String,
        site: String,
        utilizador: String,
        chave: String,
    },
    /// Muda o nome da conta de uma palavra-passe do `site`: o telemóvel escolhe a conta e abre a
    /// cópia dela, e o serviço cifra de novo a palavra-passe e o OTP, que têm a conta nos rótulos.
    MudarConta {
        site: String,
        contas: Vec<ContaPalavraPasse>,
        novo: String,
    },
    ApagarPalavraPasse {
        /// O id da palavra-passe (o pedido já tem um `id`).
        palavra_passe: String,
        site: String,
        utilizador: String,
    },
    /// Autoriza um comando num aparelho (o `sudo` do PC, pelo módulo PAM): o telemóvel vê e assina
    /// o comando. Não abre chaves.
    Autorizar {
        servico: String,
        utilizador: String,
        comando: String,
    },
    /// Um aparelho quer ver o histórico: o telemóvel abre-o e sela-o para a `chave` temporária de
    /// quem pediu. `filtro`: `passkey:<id>`, `aparelho:<id>` ou nada (tudo); `alvo` descreve-o.
    VerHistorico {
        chave: String,
        filtro: Option<String>,
        alvo: String,
    },
    /// Tira uma passkey do serviço. Não abre a chave dela: basta a assinatura de um telemóvel.
    ApagarPasskey {
        rp_id: String,
        id_credencial: String,
        nome: Option<String>,
        nome_visivel: Option<String>,
    },
}

impl Operacao {
    /// Registar e revogar aparelhos abrem a chave mestra.
    fn de_gestao(&self) -> bool {
        matches!(
            self,
            Operacao::RegistarAparelho { .. } | Operacao::RevogarAparelho { .. }
        )
    }
}

/// A mensagem que o telemóvel assina para aprovar. Linhas separadas por `\n`, sem `\n` no fim:
///
/// ```text
/// passarchy aprovacao v1
/// <id do pedido>
/// entrar | registar | registar-aparelho | revogar-aparelho
/// …campos da operação…
/// ```
///
/// - `entrar`: `rp_id`, `client_data_hash`, `id_credencial` da conta escolhida.
/// - `guardar-palavras-passe`: o resumo dos sites e das contas ([`resumo_entradas`]).
/// - `preencher`: o site, a chave temporária de quem pede, o id da conta escolhida.
/// - `apagar-palavra-passe`: o id da palavra-passe.
/// - `mudar-conta`: o site, a conta nova, o id da conta escolhida.
/// - `registar`: `rp_id`, id do utilizador, `client_data_hash`.
/// - `registar-aparelho`: impressão, tipo (`pc` ou `telemovel`), nome.
/// - `revogar-aparelho`: id do aparelho.
/// - `apagar-passkey`: `rp_id`, `id_credencial`.
/// - `autorizar`: serviço, utilizador, comando.
/// - `ver-historico`: chave temporária, filtro (ou vazio), resumo do que o telemóvel entrega.
///
/// `complemento` é a conta escolhida numa entrada, ou o resumo da entrega no ver-histórico. O
/// contexto de uma entrada ou de um preenchimento, se o houver, vai no fim, uma linha cada.
///
/// Os valores binários vão em base64url sem `=`, como na API.
/// Cada linha do contexto é uma linha da mensagem assinada e o telemóvel mostra-a: poucas, curtas
/// e sem caracteres invisíveis.
fn validar_contexto(contexto: &[String]) -> Result<(), Erro> {
    if contexto.len() > 4 || contexto.iter().any(|l| l.is_empty() || l.len() > 4096 || !l.chars().all(visivel)) {
        return Err(Erro::Invalido("contexto com linhas a mais, vazias, longas demais ou com caracteres invisíveis".into()));
    }
    Ok(())
}

pub fn mensagem_aprovacao(id: &str, operacao: &Operacao, complemento: Option<&str>) -> Vec<u8> {
    let id_credencial = complemento;
    let mut linhas = vec!["passarchy aprovacao v1".to_string(), id.to_string()];
    match operacao {
        Operacao::Entrar {
            rp_id,
            client_data_hash,
            contexto,
            ..
        } => {
            linhas.extend([
                "entrar".into(),
                rp_id.clone(),
                client_data_hash.clone(),
                id_credencial.unwrap_or_default().to_string(),
            ]);
            linhas.extend(contexto.iter().cloned());
        }
        Operacao::Registar {
            rp_id,
            utilizador,
            client_data_hash,
            ..
        } => linhas.extend([
            "registar".into(),
            rp_id.clone(),
            utilizador.id.clone(),
            client_data_hash.clone(),
        ]),
        Operacao::RegistarAparelho {
            nome,
            aparelho_tipo,
            impressao,
            ..
        } => linhas.extend([
            "registar-aparelho".into(),
            impressao.clone(),
            match aparelho_tipo {
                TipoAparelho::Pc => "pc".into(),
                TipoAparelho::Telemovel => "telemovel".into(),
            },
            nome.clone(),
        ]),
        Operacao::RevogarAparelho { aparelho, .. } => {
            linhas.extend(["revogar-aparelho".into(), aparelho.clone()])
        }
        Operacao::ApagarPasskey {
            rp_id, id_credencial, ..
        } => linhas.extend(["apagar-passkey".into(), rp_id.clone(), id_credencial.clone()]),
        Operacao::Autorizar {
            servico,
            utilizador,
            comando,
        } => linhas.extend(["autorizar".into(), servico.clone(), utilizador.clone(), comando.clone()]),
        Operacao::GuardarPalavrasPasse { entradas, .. } => {
            linhas.extend(["guardar-palavras-passe".into(), resumo_entradas(entradas)])
        }
        Operacao::Preencher {
            site, chave, contexto, ..
        } => {
            linhas.extend([
                "preencher".into(),
                site.clone(),
                chave.clone(),
                complemento.unwrap_or_default().to_string(),
            ]);
            linhas.extend(contexto.iter().cloned());
        }
        Operacao::ApagarPalavraPasse { palavra_passe, .. } => {
            linhas.extend(["apagar-palavra-passe".into(), palavra_passe.clone()])
        }
        Operacao::MudarConta { site, novo, .. } => linhas.extend([
            "mudar-conta".into(),
            site.clone(),
            novo.clone(),
            complemento.unwrap_or_default().to_string(),
        ]),
        Operacao::GuardarOtp { palavra_passe, .. } => linhas.extend(["guardar-otp".into(), palavra_passe.clone()]),
        Operacao::VerOtp { palavra_passe, chave, .. } => {
            linhas.extend(["ver-otp".into(), palavra_passe.clone(), chave.clone()])
        }
        Operacao::VerHistorico { chave, filtro, .. } => linhas.extend([
            "ver-historico".into(),
            chave.clone(),
            filtro.clone().unwrap_or_default(),
            complemento.unwrap_or_default().to_string(),
        ]),
    }
    linhas.join("\n").into_bytes()
}

/// A mensagem com que um telemóvel novo prova, ao pedir o registo, que tem a chave de aprovação.
pub fn mensagem_registo(impressao: &str, chave_desbloqueio: &str) -> Vec<u8> {
    format!("passarchy registo v1\n{impressao}\n{chave_desbloqueio}").into_bytes()
}

// ----- Rótulos: o que prende cada cifra ao seu lugar na lista -----

fn destino_txt(d: &Destino) -> String {
    match d {
        Destino::Telemovel { aparelho } => format!("telemovel:{aparelho}"),
        Destino::Mestra => "mestra".into(),
        Destino::Recuperacao => "recuperacao".into(),
    }
}

fn rotulo_passkey(p: &PasskeyGuardada) -> String {
    format!(
        "passarchy passkey v1\n{}\n{}\n{}",
        p.id_credencial,
        p.rp_id,
        p.utilizador.as_deref().unwrap_or_default()
    )
}

fn rotulo_copia_passkey(p: &PasskeyGuardada, d: &Destino) -> String {
    format!("{}\n{}", rotulo_passkey(p), destino_txt(d))
}

fn rotulo_palavra_passe(p: &PalavraPasseGuardada) -> String {
    format!("passarchy palavra-passe v1\n{}\n{}\n{}", p.id, p.site, p.utilizador)
}

fn rotulo_copia_palavra_passe(p: &PalavraPasseGuardada, d: &Destino) -> String {
    format!("{}\n{}", rotulo_palavra_passe(p), destino_txt(d))
}

/// O rótulo da palavra-passe entregue a quem pediu o preenchimento, preso à chave temporária dele.
pub fn rotulo_preenchimento(chave: &str) -> String {
    format!("passarchy preencher v1\n{chave}")
}

/// O rótulo da selagem do código do OTP para `chave`, ao lado da palavra-passe.
pub fn rotulo_codigo_otp(chave: &str) -> String {
    format!("passarchy codigo otp v1\n{chave}")
}

fn rotulo_otp(p: &PalavraPasseGuardada) -> String {
    format!("passarchy otp v1\n{}\n{}\n{}", p.id, p.site, p.utilizador)
}

/// Um OTP por tempo (TOTP, RFC 6238): o segredo e os parâmetros do `otpauth://`.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Otp {
    pub segredo: Vec<u8>,
    pub algoritmo: String,
    pub digitos: u32,
    pub periodo: u64,
}

/// O segredo de um OTP, de um `otpauth://totp/…?secret=…` ou da chave em base32 (com espaços ou em
/// minúsculas, como os sites a mostram), com os parâmetros habituais por omissão (SHA1, 6, 30 s).
pub fn ler_otp(texto: &str) -> Result<Otp, Erro> {
    let invalido = |m: &str| Erro::Invalido(format!("OTP: {m}"));
    let t = texto.trim();
    let (mut chave, mut algoritmo, mut digitos, mut periodo) = (t.to_string(), "SHA1".to_string(), 6, 30);
    if let Some(resto) = t.strip_prefix("otpauth://") {
        let (tipo, resto) = resto.split_once('/').ok_or_else(|| invalido("endereço otpauth mal formado"))?;
        if !tipo.eq_ignore_ascii_case("totp") {
            return Err(invalido("só os códigos por tempo (TOTP)"));
        }
        chave = String::new();
        for par in resto.split_once('?').map_or("", |(_, q)| q).split('&') {
            let (nome, valor) = par.split_once('=').unwrap_or((par, ""));
            match nome.to_ascii_lowercase().as_str() {
                "secret" => chave = valor.to_string(),
                "algorithm" => algoritmo = valor.to_ascii_uppercase(),
                "digits" => digitos = valor.parse().map_err(|_| invalido("digits"))?,
                "period" => periodo = valor.parse().map_err(|_| invalido("period"))?,
                _ => {}
            }
        }
    }
    let segredo = base32(&chave).ok_or_else(|| invalido("a chave não é base32"))?;
    if !matches!(algoritmo.as_str(), "SHA1" | "SHA256" | "SHA512")
        || !(6..=8).contains(&digitos)
        || !(15..=300).contains(&periodo)
        || !(10..=128).contains(&segredo.len())
    {
        return Err(invalido("algoritmo, algarismos, período ou tamanho da chave fora do habitual"));
    }
    Ok(Otp { segredo, algoritmo, digitos, periodo })
}

/// Base32 (RFC 4648), sem o `=` do fim e sem espaços; `None` se tiver outros caracteres.
fn base32(texto: &str) -> Option<Vec<u8>> {
    let (mut bits, mut n, mut saida) = (0u64, 0, Vec::new());
    for c in texto.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = match c.to_ascii_uppercase() {
            l @ 'A'..='Z' => l as u64 - 'A' as u64,
            a @ '2'..='7' => a as u64 - '2' as u64 + 26,
            _ => return None,
        };
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            saida.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (!saida.is_empty()).then_some(saida)
}

/// O código do OTP no instante `segundos` (desde 1970).
pub fn codigo_otp(o: &Otp, segundos: u64) -> String {
    use ring::hmac;
    let algoritmo = match o.algoritmo.as_str() {
        "SHA256" => hmac::HMAC_SHA256,
        "SHA512" => hmac::HMAC_SHA512,
        _ => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    };
    let h = hmac::sign(&hmac::Key::new(algoritmo, &o.segredo), &(segundos / o.periodo).to_be_bytes());
    let h = h.as_ref();
    let i = usize::from(h[h.len() - 1] & 0x0f);
    let n = u32::from_be_bytes([h[i] & 0x7f, h[i + 1], h[i + 2], h[i + 3]]) % 10u32.pow(o.digitos);
    format!("{n:0largura$}", largura = o.digitos as usize)
}

/// O resumo que o telemóvel assina para guardar palavras-passe: SHA-256 (base64url) de uma linha
/// `site\tutilizador` por entrada, cada uma acabada em `\n`. Nenhum dos dois tem `\t` nem `\n`.
pub fn resumo_entradas(entradas: &[EntradaPalavraPasse]) -> String {
    let mut h = Sha256::new();
    for e in entradas {
        h.update(format!("{}\t{}\n", e.site, e.utilizador).as_bytes());
    }
    b64(&h.finalize())
}

/// O site de um endereço, como o browser o dá: `https://anfitriao[:porta]`, em minúsculas e sem a
/// porta por omissão. Só http(s), e o http só para o próprio PC.
pub fn origem_de(endereco: &str) -> Result<String, Erro> {
    let invalido = || Erro::Invalido(format!("endereço sem site: {endereco}"));
    let (esquema, resto) = endereco.trim().split_once("://").ok_or_else(invalido)?;
    let esquema = esquema.to_ascii_lowercase();
    let autoridade = resto.split(['/', '?', '#']).next().unwrap_or_default();
    // Sem utilizador nem palavra-passe no endereço (`https://eu:x@site`).
    let autoridade = autoridade.rsplit('@').next().unwrap_or_default().to_ascii_lowercase();
    let (anfitriao, porta) = match autoridade.rsplit_once(':') {
        Some((a, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (a.to_string(), Some(p.to_string())),
        _ => (autoridade.clone(), None),
    };
    let nome_valido = !anfitriao.is_empty()
        && !anfitriao.starts_with(['.', '-'])
        && !anfitriao.ends_with(['.', '-'])
        && anfitriao.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let ipv6 = anfitriao.starts_with('[') && anfitriao.ends_with(']');
    if !(nome_valido || ipv6) {
        return Err(invalido());
    }
    let local = matches!(anfitriao.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    let omissao = match esquema.as_str() {
        "https" => "443",
        "http" if local => "80",
        _ => return Err(invalido()),
    };
    Ok(match porta.filter(|p| p != omissao) {
        Some(p) => format!("{esquema}://{anfitriao}:{p}"),
        None => format!("{esquema}://{anfitriao}"),
    })
}

/// Se a palavra-passe guardada para `guardada` serve no site `pedida`: o mesmo esquema e porta, e
/// o mesmo anfitrião (sem `www.`) ou um subdomínio dele (`accounts.google.com` para `google.com`).
pub fn mesmo_site(pedida: &str, guardada: &str) -> bool {
    let partes = |o: &str| -> Option<(String, String, String)> {
        let (esquema, autoridade) = o.split_once("://")?;
        let (anfitriao, porta) = match autoridade.rsplit_once(':') {
            Some((a, p)) if p.chars().all(|c| c.is_ascii_digit()) => (a, p),
            _ => (autoridade, ""),
        };
        let anfitriao = anfitriao.strip_prefix("www.").unwrap_or(anfitriao);
        Some((esquema.to_string(), anfitriao.to_string(), porta.to_string()))
    };
    match (partes(pedida), partes(guardada)) {
        (Some((e1, a1, p1)), Some((e2, a2, p2))) => {
            e1 == e2 && p1 == p2 && (a1 == a2 || a1.ends_with(&format!(".{a2}")))
        }
        _ => false,
    }
}

fn rotulo_copia_mestra(mestra: &str, d: &Destino) -> String {
    format!("passarchy mestra v1\n{mestra}\n{}", destino_txt(d))
}

fn trancar(segredo: &[u8; 32], publica: &str, destino: Destino, rotulo: &str) -> Result<Copia, Erro> {
    let t = cripto::trancar(segredo, &cripto::ler_ponto(&de_b64(publica)?)?, rotulo);
    Ok(Copia {
        destino,
        efemera: b64(&t.efemera),
        embrulho: b64(&t.embrulho),
    })
}

fn abrir(copia: &Copia, rotulo: &str, x: &[u8; 32]) -> Result<Chave, Erro> {
    cripto::abrir(rotulo, &de_b64(&copia.efemera)?, &de_b64(&copia.embrulho)?, x)
}

fn publica_b64(s: &SecretKey) -> String {
    b64(&cripto::ponto_sec1(&s.public_key()))
}

fn telemoveis(aparelhos: &[Aparelho]) -> impl Iterator<Item = &Aparelho> {
    aparelhos.iter().filter(|a| a.tipo == TipoAparelho::Telemovel)
}

/// Um carácter que se vê pelo que é: ASCII visível (o espaço incluído) ou uma letra ou algarismo.
pub fn visivel(c: char) -> bool {
    (' '..='~').contains(&c) || c.is_alphanumeric()
}

/// O comando como se escreveu, para o telemóvel o mostrar tal como é: os argumentos separados por
/// espaços, com aspas nos que precisam (os vazios incluídos). O que não se vê pelo que é sai como
/// `\u{…}`, e uma série de 4 ou mais espaços como `[N espaços]`, para não empurrar o resto para
/// fora da vista. Comprido demais para se mostrar inteiro, não há comando (`None`): o sudo passa à
/// palavra-passe, em vez de se aprovar um texto cortado.
pub fn comando_de(argumentos: &[String]) -> Option<String> {
    let c = argumentos.iter().map(|a| argumento(a)).collect::<Vec<_>>().join(" ");
    (c.len() <= 4000).then_some(c)
}

/// Um comando de shell (o texto de um `sh -c`) como o telemóvel o mostra: tal como é, sem aspas à
/// volta, com os cuidados de `comando_de` (controlos e espaços seguidos à vista).
pub fn comando_de_shell(fonte: &str) -> Option<String> {
    let c = visiveis(fonte);
    (c.len() <= 4000).then_some(c)
}

fn argumento(a: &str) -> String {
    let saida = visiveis(a);
    if !saida.is_empty() && saida.chars().all(|c| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c)) {
        saida
    } else if saida.contains('\'') && !saida.contains(['"', '$', '`', '\\', '!']) {
        // Com plicas lê-se melhor entre aspas: "git-receive-pack 'x.git'".
        format!("\"{saida}\"")
    } else {
        format!("'{}'", saida.replace('\'', r"'\''"))
    }
}

/// O texto com os controlos como `\u{a}` e quatro ou mais espaços seguidos como `[4 espaços]`.
fn visiveis(a: &str) -> String {
    let mut saida = String::new();
    let mut espacos = 0;
    let largar = |saida: &mut String, espacos: &mut usize| {
        if *espacos >= 4 {
            saida.push_str(&format!("[{espacos} espaços]"));
        } else {
            saida.push_str(&" ".repeat(*espacos));
        }
        *espacos = 0;
    };
    for c in a.chars() {
        if c == ' ' {
            espacos += 1;
            continue;
        }
        largar(&mut saida, &mut espacos);
        if visivel(c) {
            saida.push(c);
        } else {
            saida.push_str(&format!("\\u{{{:x}}}", c as u32));
        }
    }
    largar(&mut saida, &mut espacos);
    saida
}

/// O rótulo de uma entrada do histórico selada para um telemóvel.
pub fn rotulo_historico(entrada: &str, aparelho: &str) -> String {
    format!("passarchy historico v1\n{entrada}\n{aparelho}")
}

/// O rótulo do histórico que um telemóvel sela para quem o pediu.
pub fn rotulo_entrega(pedido: &str) -> String {
    format!("passarchy entrega v1\n{pedido}")
}

/// O que o telemóvel assina ao registar a sua chave de histórico.
pub fn mensagem_chave_historico(impressao: &str, chave: &str) -> Vec<u8> {
    format!("passarchy historico v1\n{impressao}\n{chave}").into_bytes()
}

/// O último telemóvel não se revoga: sem nenhum, só o papel aprovaria. Para trocar o único
/// telemóvel, regista-se primeiro o novo (com o papel, se for preciso) e só depois se revoga o antigo.
fn ultimo_telemovel(aparelhos: &[Aparelho], aparelho: &str) -> Result<(), Erro> {
    let e_telemovel = telemoveis(aparelhos).any(|a| a.id == aparelho);
    if e_telemovel && telemoveis(aparelhos).count() == 1 {
        return Err(Erro::Proibido("é o último telemóvel: regista outro antes de o revogar".into()));
    }
    Ok(())
}

fn desbloqueio_de(a: &Aparelho) -> Result<&str, Erro> {
    a.chave_desbloqueio
        .as_deref()
        .ok_or_else(|| Erro::Corrompido(format!("telemóvel {} sem chave", a.id)))
}

/// As cópias de uma chave `k`: uma por telemóvel e uma para a chave mestra; `rotulo` dá o rótulo
/// de cada destino.
fn copias_de(
    k: &[u8; 32],
    aparelhos: &[Aparelho],
    mestra: &str,
    rotulo: impl Fn(&Destino) -> String,
) -> Result<Vec<Copia>, Erro> {
    let mut copias = Vec::new();
    for a in telemoveis(aparelhos) {
        let d = Destino::Telemovel { aparelho: a.id.clone() };
        let r = rotulo(&d);
        copias.push(trancar(k, desbloqueio_de(a)?, d, &r)?);
    }
    copias.push(trancar(k, mestra, Destino::Mestra, &rotulo(&Destino::Mestra))?);
    Ok(copias)
}

/// As cópias da chave `k` de uma passkey: uma por telemóvel e uma para a chave mestra.
fn copias_passkey(
    p: &PasskeyGuardada,
    k: &[u8; 32],
    aparelhos: &[Aparelho],
    mestra: &str,
) -> Result<Vec<Copia>, Erro> {
    copias_de(k, aparelhos, mestra, |d| rotulo_copia_passkey(p, d))
}

/// Cifra `segredo` numa entrada nova (de chave nova) e faz-lhe as cópias.
fn trancar_palavra_passe(
    p: &mut PalavraPasseGuardada,
    segredo: &[u8],
    aparelhos: &[Aparelho],
    mestra: &str,
) -> Result<Chave, Erro> {
    let k = cripto::chave_nova();
    p.segredo = b64(&cripto::cifrar(&k, segredo, rotulo_palavra_passe(p).as_bytes()));
    let copias = copias_de(&k, aparelhos, mestra, |d| rotulo_copia_palavra_passe(p, d))?;
    p.copias = copias;
    Ok(k)
}

fn decifrar_palavra_passe(p: &PalavraPasseGuardada, k: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Erro> {
    cripto::decifrar(k, &de_b64(&p.segredo)?, rotulo_palavra_passe(p).as_bytes())
}

/// A chave de uma palavra-passe, aberta pela sua cópia da chave mestra.
fn chave_palavra_passe_pela_mestra(p: &PalavraPasseGuardada, m: &SecretKey) -> Result<Chave, Erro> {
    let copia = p
        .copias
        .iter()
        .find(|c| c.destino == Destino::Mestra)
        .ok_or_else(|| Erro::Corrompido(format!("palavra-passe {} sem cópia da mestra", p.id)))?;
    let x = cripto::acordo(&m.to_nonzero_scalar(), &de_b64(&copia.efemera)?)?;
    abrir(copia, &rotulo_copia_palavra_passe(p, &Destino::Mestra), &x)
}

/// As cópias da chave mestra: uma por telemóvel e uma para o código de recuperação.
fn copias_mestra(m: &SecretKey, aparelhos: &[Aparelho], recuperacao: &str) -> Result<Vec<Copia>, Erro> {
    let segredo: Chave = Zeroizing::new(m.to_bytes().into());
    let mestra = publica_b64(m);
    let mut copias = Vec::new();
    for a in telemoveis(aparelhos) {
        let d = Destino::Telemovel { aparelho: a.id.clone() };
        let rotulo = rotulo_copia_mestra(&mestra, &d);
        copias.push(trancar(&segredo, desbloqueio_de(a)?, d, &rotulo)?);
    }
    copias.push(trancar(
        &segredo,
        recuperacao,
        Destino::Recuperacao,
        &rotulo_copia_mestra(&mestra, &Destino::Recuperacao),
    )?);
    Ok(copias)
}

/// Abre a chave mestra pela cópia de `destino`, com o `x` do acordo já feito.
fn abrir_mestra(f: &Ficheiro, destino: &Destino, x: &[u8; 32]) -> Result<SecretKey, Erro> {
    let copia = f
        .copias_mestra
        .iter()
        .find(|c| c.destino == *destino)
        .ok_or_else(|| Erro::Proibido("sem cópia da chave mestra para este destino".into()))?;
    let k = abrir(copia, &rotulo_copia_mestra(&f.mestra, destino), x)
        .map_err(|_| Erro::Proibido("a resposta não abre a chave mestra".into()))?;
    let m = SecretKey::from_slice(k.as_ref())
        .map_err(|_| Erro::Corrompido("chave mestra inválida".into()))?;
    if publica_b64(&m) != f.mestra {
        return Err(Erro::Corrompido("a chave mestra não é a da lista".into()));
    }
    Ok(m)
}

/// A chave de uma passkey, aberta pela sua cópia da chave mestra.
fn chave_pela_mestra(p: &PasskeyGuardada, m: &SecretKey) -> Result<Chave, Erro> {
    let copia = p
        .copias
        .iter()
        .find(|c| c.destino == Destino::Mestra)
        .ok_or_else(|| Erro::Corrompido(format!("passkey {} sem cópia da mestra", p.id_credencial)))?;
    let x = cripto::acordo(&m.to_nonzero_scalar(), &de_b64(&copia.efemera)?)?;
    abrir(copia, &rotulo_copia_passkey(p, &Destino::Mestra), &x)
}

fn decifrar_cose(p: &PasskeyGuardada, k: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Erro> {
    cripto::decifrar(k, &de_b64(&p.chave)?, rotulo_passkey(p).as_bytes())
}

fn cifrar_cose(p: &PasskeyGuardada, k: &[u8; 32], cose: &[u8]) -> String {
    b64(&cripto::cifrar(k, cose, rotulo_passkey(p).as_bytes()))
}

// ----- Estado em memória -----

struct Pedido {
    origem: String,
    operacao: Operacao,
    criado: u64,
    prazo: Instant,
    situacao: watch::Sender<Situacao>,
    fechado: Option<Instant>,
    /// Quem aprovou ou recusou, e a conta escolhida numa entrada: vão para o histórico.
    decisor: Option<String>,
    escolha: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct PedidoPublico {
    pub id: String,
    pub origem: String,
    pub origem_nome: Option<String>,
    pub criado: u64,
    /// Segundos que faltam para expirar.
    pub expira_em: u64,
    #[serde(flatten)]
    pub operacao: Operacao,
    #[serde(flatten)]
    pub situacao: Situacao,
}

/// O que um desafio abre: a cópia de uma passkey ou a da chave mestra.
#[derive(PartialEq)]
enum Alvo {
    Passkey(String),
    PalavraPasse(String),
    Mestra,
}

struct Desafio {
    pedido: String,
    aparelho: String,
    alvo: Alvo,
    r: NonZeroScalar,
    criado: Instant,
}

struct Convite {
    nome: String,
    tipo: TipoAparelho,
    impressao: String,
    /// O aparelho que convidou; é quem espera pelo resultado do registo.
    convidante: String,
    criado: Instant,
    /// O pedido de registo, depois de o aparelho novo o fazer.
    pedido: Option<String>,
}

struct Interior {
    ficheiro: Ficheiro,
    desafios: HashMap<String, Desafio>,
    pedidos: HashMap<String, Pedido>,
    convites: HashMap<String, Convite>,
    historico: Historico,
    dir: PathBuf,
}

#[derive(Serialize, Debug)]
pub struct Estado {
    /// Hora do arranque (segundos desde 1970, UTC).
    pub arranque: u64,
    pub versao: u64,
    pub aparelhos: usize,
    pub passkeys: usize,
}

#[derive(Serialize, Debug)]
pub struct AparelhoPublico {
    pub id: String,
    pub nome: String,
    pub tipo: TipoAparelho,
    pub impressao: String,
    pub registado: u64,
    /// A chave pública de aprovação de um telemóvel: o PAM fixa-a para conferir as autorizações.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chave_aprovacao: Option<String>,
}

impl From<&Aparelho> for AparelhoPublico {
    fn from(a: &Aparelho) -> Self {
        AparelhoPublico {
            id: a.id.clone(),
            nome: a.nome.clone(),
            tipo: a.tipo,
            impressao: a.impressao.clone(),
            registado: a.registado,
            chave_aprovacao: a.chave_aprovacao.clone(),
        }
    }
}

#[derive(Serialize, Debug)]
pub struct PasskeyPublica {
    pub id_credencial: String,
    pub rp_id: String,
    /// O identificador do utilizador no site (base64url), que vai de qualquer modo em cada
    /// entrada: o seletor de passkeys do Windows não as mostra sem ele.
    pub utilizador: Option<String>,
    pub nome: Option<String>,
    pub nome_visivel: Option<String>,
    pub criada: u64,
}

pub struct Servico {
    dir: PathBuf,
    /// A identidade TLS: fora do estado, para não ir nas cópias.
    identidade: Identidade,
    arranque: u64,
    interior: Mutex<Interior>,
    permitidas: Permitidas,
    versao: watch::Sender<u64>,
    avisador: Box<dyn Avisador>,
    pub registos: Arc<Registos>,
}

fn parse_impressao(texto: &str) -> Result<[u8; 32], Erro> {
    if texto.len() != 64 {
        return Err(Erro::Invalido("a impressão tem 64 caracteres hexadecimais".into()));
    }
    let mut saida = [0u8; 32];
    for (i, par) in texto.as_bytes().chunks(2).enumerate() {
        let par = std::str::from_utf8(par).map_err(|_| Erro::Invalido("impressão".into()))?;
        saida[i] = u8::from_str_radix(par, 16).map_err(|_| Erro::Invalido("impressão".into()))?;
    }
    Ok(saida)
}

/// Cria o estado de um serviço novo em `dir`, com um PC já registado (o que vai aprovar o primeiro
/// telemóvel com o código de recuperação). Devolve o código de recuperação e a impressão do
/// certificado do serviço.
pub fn iniciar(dir: &Path, nome_pc: &str, certificado_pc: &str) -> Result<(String, String), Erro> {
    if crate::ficheiro::caminho(dir).exists() {
        return Err(Erro::Invalido(format!(
            "já existe {} em {}",
            crate::ficheiro::NOME,
            dir.display()
        )));
    }
    let identidade = tls::gerar_identidade(tls::NOME_SERVIDOR)?;
    let impressao_servidor = hex(&tls::impressao_pem(&identidade.certificado)?);
    let codigo = cripto::codigo_novo();
    let recuperacao = cripto::recuperacao_do_codigo(&codigo)?;
    let recuperacao_tls = b64(&cripto::ponto_sec1(&PublicKey::from_secret_scalar(
        &cripto::escalar_tls_do_codigo(&codigo)?,
    )));
    let m = SecretKey::from(cripto::escalar_aleatorio());
    let mut f = Ficheiro::novo(publica_b64(&m), recuperacao, recuperacao_tls);
    f.versao = 1;
    f.aparelhos.push(Aparelho {
        id: id_novo(),
        nome: nome_pc.to_string(),
        tipo: TipoAparelho::Pc,
        impressao: hex(&tls::impressao_pem(certificado_pc)?),
        chave_aprovacao: None,
        chave_desbloqueio: None,
        chave_historico: None,
        registado: agora(),
    });
    f.copias_mestra = copias_mestra(&m, &f.aparelhos, &f.recuperacao)?;
    std::fs::create_dir_all(dir)?;
    identidade.gravar(dir)?;
    f.gravar(dir)?;
    Ok((codigo, impressao_servidor))
}

impl Interior {
    fn aparelho(&self, quem: &str) -> Result<&Aparelho, Erro> {
        self.ficheiro
            .aparelhos
            .iter()
            .find(|a| a.impressao == quem)
            .ok_or_else(|| Erro::Proibido("aparelho não registado".into()))
    }

    fn telemovel(&self, quem: &str) -> Result<&Aparelho, Erro> {
        let a = self.aparelho(quem)?;
        if a.tipo == TipoAparelho::Telemovel && a.chave_aprovacao.is_some() {
            Ok(a)
        } else {
            Err(Erro::Proibido("só um telemóvel pode aprovar".into()))
        }
    }

    fn tokens_exceto(&self, aparelhos: &[&str]) -> Vec<String> {
        telemoveis(&self.ficheiro.aparelhos)
            .filter(|a| !aparelhos.contains(&a.id.as_str()))
            .filter_map(|a| self.ficheiro.avisos.get(&a.id).cloned())
            .collect()
    }

    /// Quem pode ligar: os aparelhos registados, os convidados e a identidade de recuperação.
    fn acessos(&self) -> Acessos {
        Acessos {
            impressoes: self
                .ficheiro
                .aparelhos
                .iter()
                .map(|a| a.impressao.as_str())
                .chain(self.convites.values().map(|c| c.impressao.as_str()))
                .filter_map(|i| parse_impressao(i).ok())
                .collect(),
            recuperacao: de_b64(&self.ficheiro.recuperacao_tls)
                .ok()
                .and_then(|p| cripto::ler_ponto(&p).ok())
                .map(|p| cripto::spki(&p)),
        }
    }

    fn publico(&self, id: &str, p: &Pedido) -> PedidoPublico {
        PedidoPublico {
            id: id.to_string(),
            origem: p.origem.clone(),
            origem_nome: self
                .ficheiro
                .aparelhos
                .iter()
                .find(|x| x.id == p.origem)
                .map(|x| x.nome.clone()),
            criado: p.criado,
            expira_em: p.prazo.saturating_duration_since(Instant::now()).as_secs(),
            operacao: p.operacao.clone(),
            situacao: p.situacao.borrow().clone(),
        }
    }

    fn fechar_pedido(&mut self, id: &str, situacao: Situacao) {
        if let Some(p) = self.pedidos.get_mut(id) {
            p.situacao.send_replace(situacao);
            p.fechado = Some(Instant::now());
            // As palavras-passe a guardar não ficam em memória depois de o pedido fechar.
            if let Operacao::GuardarPalavrasPasse { segredos, .. } = &mut p.operacao {
                segredos.clear();
            }
        }
        if let Err(e) = self.anotar(id) {
            eprintln!("histórico: {e}");
        }
    }

    /// Junta ao histórico o pedido `id`, já fechado, selado para cada telemóvel com chave de
    /// histórico. Em claro só fica um id novo.
    fn anotar(&mut self, id: &str) -> Result<(), Erro> {
        let Some(p) = self.pedidos.get(id) else {
            return Ok(());
        };
        let situacao = serde_json::to_value(p.situacao.borrow().clone()).expect("situação");
        let origem = self.ficheiro.aparelhos.iter().find(|a| a.id == p.origem);
        let entrada = json!({
            "pedido": id,
            "criado": p.criado,
            "fechado": agora(),
            "situacao": situacao["situacao"],
            "erro": situacao["erro"],
            "origem": p.origem,
            "origem_nome": origem.map(|a| a.nome.clone()),
            "decisor": p.decisor,
            "conta": p.escolha,
            "operacao": p.operacao,
        });
        let texto = serde_json::to_vec(&entrada).expect("JSON");
        let id_entrada = id_novo();
        let mut copias = Vec::new();
        for t in telemoveis(&self.ficheiro.aparelhos) {
            if let Some(chave) = &t.chave_historico {
                copias.push(CopiaHistorico {
                    aparelho: t.id.clone(),
                    selado: cripto::selar(&de_b64(chave)?, &rotulo_historico(&id_entrada, &t.id), &texto)?,
                });
            }
        }
        if copias.is_empty() {
            return Ok(());
        }
        self.historico.entradas.push(EntradaHistorico { id: id_entrada, copias });
        let a_mais = self.historico.entradas.len().saturating_sub(MAXIMO_HISTORICO);
        self.historico.entradas.drain(..a_mais);
        self.historico.gravar(&self.dir)
    }

    fn pendente(&self, id: &str) -> Result<&Pedido, Erro> {
        let p = self
            .pedidos
            .get(id)
            .ok_or_else(|| Erro::NaoEncontrado("pedido desconhecido".into()))?;
        if *p.situacao.borrow() != Situacao::Pendente {
            return Err(Erro::Fechado("o pedido já não está pendente".into()));
        }
        if Instant::now() >= p.prazo {
            return Err(Erro::Fechado("o pedido expirou".into()));
        }
        Ok(p)
    }

    fn palavra_passe(&self, id: &str) -> Result<&PalavraPasseGuardada, Erro> {
        self.ficheiro
            .palavras_passe
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| Erro::NaoEncontrado("a palavra-passe já não existe".into()))
    }

    fn passkey(&self, id_credencial: &str) -> Result<&PasskeyGuardada, Erro> {
        self.ficheiro
            .passkeys
            .iter()
            .find(|p| p.id_credencial == id_credencial)
            .ok_or_else(|| Erro::NaoEncontrado("a passkey já não existe".into()))
    }

    /// Usa o desafio `id` (gasta-o) e devolve o `x` do acordo, já sem disfarce.
    fn gastar_desafio(
        &mut self,
        id: &str,
        pedido: &str,
        aparelho: &str,
        alvo: &Alvo,
        x: &str,
    ) -> Result<[u8; 32], Erro> {
        let d = self
            .desafios
            .remove(id)
            .ok_or_else(|| Erro::NaoEncontrado("desafio desconhecido ou expirado".into()))?;
        if d.pedido != pedido || d.aparelho != aparelho || d.alvo != *alvo {
            return Err(Erro::Proibido("o desafio é de outro pedido, aparelho ou conta".into()));
        }
        // Uma resposta que nem é um ponto da curva é, para quem pergunta, uma resposta que não abre.
        cripto::tirar_disfarce(&d.r, &de_b64(x)?)
            .map_err(|_| Erro::Proibido("a resposta ao desafio não é válida".into()))
    }
}

impl Servico {
    pub fn abrir(dir: &Path, avisador: Option<Box<dyn Avisador>>) -> Result<Arc<Self>, Erro> {
        Self::abrir_com(dir, avisador, Arc::new(Registos::default()))
    }

    /// Como [`Servico::abrir`], com os registos já criados (o avisador também escreve neles).
    pub fn abrir_com(
        dir: &Path,
        avisador: Option<Box<dyn Avisador>>,
        registos: Arc<Registos>,
    ) -> Result<Arc<Self>, Erro> {
        let ficheiro = Ficheiro::ler(dir)?;
        let identidade = Identidade::ler(dir)?;
        let (versao, _) = watch::channel(ficheiro.versao);
        let interior = Interior {
            ficheiro,
            desafios: HashMap::new(),
            pedidos: HashMap::new(),
            convites: HashMap::new(),
            historico: Historico::ler(dir)?,
            dir: dir.to_path_buf(),
        };
        let permitidas: Permitidas = Arc::new(RwLock::new(interior.acessos()));
        Ok(Arc::new(Servico {
            dir: dir.to_path_buf(),
            identidade,
            arranque: agora(),
            interior: Mutex::new(interior),
            permitidas,
            versao,
            avisador: avisador.unwrap_or_else(|| Box::new(AvisadorRegistos(registos.clone()))),
            registos,
        }))
    }

    pub fn permitidas(&self) -> Permitidas {
        self.permitidas.clone()
    }

    pub fn identidade(&self) -> &Identidade {
        &self.identidade
    }

    fn atualizar_ligacoes(&self, i: &Interior) {
        *self.permitidas.write().unwrap() = i.acessos();
    }

    /// Grava uma versão nova do ficheiro e atualiza quem pode ligar.
    fn gravar(&self, i: &mut Interior, mut f: Ficheiro) -> Result<(), Erro> {
        f.versao += 1;
        f.gravar(&self.dir)?;
        i.ficheiro = f;
        self.versao.send_replace(i.ficheiro.versao);
        self.atualizar_ligacoes(i);
        Ok(())
    }

    pub async fn estado(&self) -> Estado {
        let i = self.interior.lock().await;
        Estado {
            arranque: self.arranque,
            versao: i.ficheiro.versao,
            aparelhos: i.ficheiro.aparelhos.len(),
            passkeys: i.ficheiro.passkeys.len(),
        }
    }

    // ----- Aparelhos -----

    /// Um telemóvel dá (ou renova) o seu token do Firebase.
    pub async fn guardar_aviso(&self, quem: &str, token: &str) -> Result<(), Erro> {
        if token.is_empty() || token.len() > 4096 || token.contains(char::is_whitespace) {
            return Err(Erro::Invalido("token inválido".into()));
        }
        let mut i = self.interior.lock().await;
        let aparelho = i.telemovel(quem)?.id.clone();
        if i.ficheiro.avisos.get(&aparelho).map(String::as_str) == Some(token) {
            return Ok(());
        }
        let mut f = i.ficheiro.clone();
        f.avisos.insert(aparelho.clone(), token.to_string());
        self.gravar(&mut i, f)?;
        self.registos
            .escrever(format!("token de avisos do telemóvel {aparelho}"));
        Ok(())
    }

    pub async fn aparelhos(&self, quem: &str) -> Result<Vec<AparelhoPublico>, Erro> {
        let i = self.interior.lock().await;
        i.aparelho(quem)?;
        Ok(i.ficheiro.aparelhos.iter().map(Into::into).collect())
    }

    pub async fn passkeys(&self, quem: &str) -> Result<Vec<PasskeyPublica>, Erro> {
        let i = self.interior.lock().await;
        i.aparelho(quem)?;
        Ok(i
            .ficheiro
            .passkeys
            .iter()
            .map(|p| PasskeyPublica {
                id_credencial: p.id_credencial.clone(),
                rp_id: p.rp_id.clone(),
                utilizador: p.utilizador.clone(),
                nome: p.nome.clone(),
                nome_visivel: p.nome_visivel.clone(),
                criada: p.criada,
            })
            .collect())
    }

    /// Convida um aparelho novo: durante 10 minutos pode ligar e pedir o registo, que depois um
    /// telemóvel (ou o código) aprova. Devolve o id do convite.
    pub async fn convidar(
        &self,
        quem: &str,
        nome: &str,
        tipo: TipoAparelho,
        impressao: &str,
    ) -> Result<String, Erro> {
        parse_impressao(impressao)?;
        let mut i = self.interior.lock().await;
        let convidante = i.aparelho(quem)?.id.clone();
        if i.ficheiro.aparelhos.iter().any(|a| a.impressao == impressao) {
            return Err(Erro::Invalido("esse aparelho já está registado".into()));
        }
        i.convites.retain(|_, c| c.impressao != impressao);
        let id = id_novo();
        i.convites.insert(
            id.clone(),
            Convite {
                nome: nome.to_string(),
                tipo,
                impressao: impressao.to_string(),
                convidante,
                criado: Instant::now(),
                pedido: None,
            },
        );
        self.atualizar_ligacoes(&i);
        self.registos
            .escrever(format!("convite para {nome} ({})", &impressao[..12]));
        Ok(id)
    }

    /// Para quem convidou: espera até `espera` que o aparelho novo peça o registo, e devolve o id
    /// do pedido, se já houver.
    pub async fn convite(&self, quem: &str, id: &str, espera: Duration) -> Result<Option<String>, Erro> {
        let fim = Instant::now() + espera;
        loop {
            {
                let i = self.interior.lock().await;
                let eu = i.aparelho(quem)?.id.clone();
                let c = i
                    .convites
                    .get(id)
                    .filter(|c| c.convidante == eu)
                    .ok_or_else(|| Erro::NaoEncontrado("convite desconhecido ou expirado".into()))?;
                if c.pedido.is_some() || Instant::now() >= fim {
                    return Ok(c.pedido.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// O aparelho convidado pede o registo. Um telemóvel dá as duas chaves públicas e prova que
    /// tem a de aprovação assinando [`mensagem_registo`]. Devolve o id do pedido.
    pub async fn pedir_registo_aparelho(
        &self,
        quem: &str,
        chave_aprovacao: Option<&str>,
        chave_desbloqueio: Option<&str>,
        prova: Option<&str>,
    ) -> Result<String, Erro> {
        let mut i = self.interior.lock().await;
        let (id_convite, convite) = i
            .convites
            .iter()
            .find(|(_, c)| c.impressao == quem)
            .ok_or_else(|| Erro::Proibido("sem convite".into()))?;
        let id_convite = id_convite.clone();
        if let Some(p) = &convite.pedido
            && i.pendente(p).is_ok()
        {
            return Ok(p.clone());
        }
        let (nome, tipo, convidante) = (convite.nome.clone(), convite.tipo, convite.convidante.clone());
        let (mut aprovacao, mut desbloqueio) = (None, None);
        if tipo == TipoAparelho::Telemovel {
            let (Some(a), Some(d), Some(prova)) = (chave_aprovacao, chave_desbloqueio, prova) else {
                return Err(Erro::Invalido(
                    "um telemóvel dá a chave de aprovação, a de desbloqueio e a prova".into(),
                ));
            };
            cripto::ler_ponto(&de_b64(d)?)?;
            verificar(a, &mensagem_registo(quem, d), prova)?;
            aprovacao = Some(a.to_string());
            desbloqueio = Some(d.to_string());
        }
        let id = self.novo_pedido(
            &mut i,
            convidante,
            Operacao::RegistarAparelho {
                nome,
                aparelho_tipo: tipo,
                impressao: quem.to_string(),
                chave_aprovacao: aprovacao,
                chave_desbloqueio: desbloqueio,
            },
            PRAZO_APARELHOS,
        );
        i.convites.get_mut(&id_convite).unwrap().pedido = Some(id.clone());
        Ok(id)
    }

    /// Para o aparelho novo saber em que pé está: `registado`, `convidado` (ainda sem pedido) ou a
    /// situação do pedido de registo.
    pub async fn estado_registo(&self, quem: &str) -> Result<Value, Erro> {
        let i = self.interior.lock().await;
        if i.aparelho(quem).is_ok() {
            return Ok(json!({ "situacao": "registado" }));
        }
        let c = i
            .convites
            .values()
            .find(|c| c.impressao == quem)
            .ok_or_else(|| Erro::Proibido("sem convite".into()))?;
        Ok(match c.pedido.as_ref().and_then(|p| i.pedidos.get(p)) {
            None => json!({ "situacao": "convidado" }),
            Some(p) => {
                let mut v = serde_json::to_value(p.situacao.borrow().clone()).expect("situação");
                v["pedido"] = json!(c.pedido);
                v
            }
        })
    }

    /// Recuperação só com o papel: um telemóvel ligado com a identidade de recuperação (derivada do
    /// código) regista-se de uma vez, sem convite nem outro aparelho. Dá as suas chaves e a sua
    /// impressão TLS, prova a chave de aprovação como num registo normal, e o código abre a chave
    /// mestra para as cópias das passkeys.
    #[allow(clippy::too_many_arguments)]
    pub async fn recuperar(
        &self,
        nome: &str,
        impressao: &str,
        chave_aprovacao: &str,
        chave_desbloqueio: &str,
        prova: &str,
        codigo: &str,
    ) -> Result<AparelhoPublico, Erro> {
        parse_impressao(impressao)?;
        cripto::ler_ponto(&de_b64(chave_desbloqueio)?)?;
        verificar(chave_aprovacao, &mensagem_registo(impressao, chave_desbloqueio), prova)?;
        let mut i = self.interior.lock().await;
        let copia = i
            .ficheiro
            .copias_mestra
            .iter()
            .find(|c| c.destino == Destino::Recuperacao)
            .ok_or_else(|| Erro::Corrompido("sem cópia da mestra para o código".into()))?;
        let x = cripto::acordo(&cripto::escalar_do_codigo(codigo)?, &de_b64(&copia.efemera)?)?;
        let m = abrir_mestra(&i.ficheiro, &Destino::Recuperacao, &x).inspect_err(|_| {
            self.registos.escrever("recuperação com o código errado")
        })?;
        self.executar_registo(
            &mut i,
            &m,
            nome,
            TipoAparelho::Telemovel,
            impressao,
            &Some(chave_aprovacao.to_string()),
            &Some(chave_desbloqueio.to_string()),
        )?;
        self.registos
            .escrever(format!("telemóvel {nome} registado pela recuperação"));
        let a = i
            .ficheiro
            .aparelhos
            .iter()
            .find(|a| a.impressao == impressao)
            .ok_or_else(|| Erro::Corrompido("registo perdido".into()))?;
        Ok(AparelhoPublico::from(a))
    }

    /// Pede a revogação de um aparelho; aprova-a um telemóvel ou o código.
    pub async fn revogar(&self, quem: &str, aparelho: &str) -> Result<String, Erro> {
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        if aparelho == origem {
            return Err(Erro::Proibido("um aparelho não se revoga a si próprio".into()));
        }
        ultimo_telemovel(&i.ficheiro.aparelhos, aparelho)?;
        let nome = i
            .ficheiro
            .aparelhos
            .iter()
            .find(|a| a.id == aparelho)
            .map(|a| a.nome.clone())
            .ok_or_else(|| Erro::NaoEncontrado("aparelho desconhecido".into()))?;
        Ok(self.novo_pedido(
            &mut i,
            origem,
            Operacao::RevogarAparelho {
                aparelho: aparelho.to_string(),
                nome,
            },
            PRAZO_APARELHOS,
        ))
    }

    // ----- Pedidos -----

    fn novo_pedido(&self, i: &mut Interior, origem: String, operacao: Operacao, prazo: Duration) -> String {
        let id = id_novo();
        // Nos registos só o tipo: o site, a conta e o comando ficam no histórico, selado.
        let tipo = match &operacao {
            Operacao::Entrar { .. } => "entrar",
            Operacao::Registar { .. } => "registar",
            Operacao::RegistarAparelho { .. } => "registar-aparelho",
            Operacao::RevogarAparelho { .. } => "revogar-aparelho",
            Operacao::Autorizar { .. } => "autorizar",
            Operacao::VerHistorico { .. } => "ver-historico",
            Operacao::ApagarPasskey { .. } => "apagar-passkey",
            Operacao::GuardarPalavrasPasse { .. } => "guardar-palavras-passe",
            Operacao::Preencher { .. } => "preencher",
            Operacao::ApagarPalavraPasse { .. } => "apagar-palavra-passe",
            Operacao::MudarConta { .. } => "mudar-conta",
            Operacao::GuardarOtp { .. } => "guardar-otp",
            Operacao::VerOtp { .. } => "ver-otp",
        };
        let (situacao, _) = watch::channel(Situacao::Pendente);
        i.pedidos.insert(
            id.clone(),
            Pedido {
                origem: origem.clone(),
                operacao,
                criado: agora(),
                prazo: Instant::now() + prazo,
                situacao,
                fechado: None,
                decisor: None,
                escolha: None,
            },
        );
        self.registos.escrever(format!("pedido {id}: {tipo}, de {origem}"));
        // Quem pediu já sabe do pedido: o aviso vai só aos outros telemóveis.
        self.avisador.avisar(i.tokens_exceto(&[&origem]), Aviso::Pedido(id.clone()));
        id
    }

    pub async fn pedir_entrada(
        &self,
        quem: &str,
        rp_id: &str,
        client_data_hash: &str,
        lista: Option<&[String]>,
        contexto: &[String],
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        if de_b64(client_data_hash)?.len() != 32 {
            return Err(Erro::Invalido("o clientDataHash tem 32 bytes".into()));
        }
        validar_contexto(contexto)?;
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let contas: Vec<Conta> = i
            .ficheiro
            .passkeys
            .iter()
            .filter(|p| p.rp_id == rp_id)
            .filter(|p| {
                lista
                    .filter(|l| !l.is_empty())
                    .is_none_or(|l| l.contains(&p.id_credencial))
            })
            .map(|p| Conta {
                id_credencial: p.id_credencial.clone(),
                nome: p.nome.clone(),
                nome_visivel: p.nome_visivel.clone(),
            })
            .collect();
        if contas.is_empty() {
            return Err(Erro::SemCredenciais);
        }
        Ok(self.novo_pedido(
            &mut i,
            origem,
            Operacao::Entrar {
                rp_id: rp_id.to_string(),
                client_data_hash: client_data_hash.to_string(),
                contas,
                contexto: contexto.to_vec(),
            },
            prazo(prazo_ms),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn pedir_registo(
        &self,
        quem: &str,
        rp_id: &str,
        rp_nome: Option<String>,
        utilizador: UtilizadorPedido,
        client_data_hash: &str,
        excluir: &[String],
        algoritmos: &[i64],
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        if de_b64(client_data_hash)?.len() != 32 {
            return Err(Erro::Invalido("o clientDataHash tem 32 bytes".into()));
        }
        if de_b64(&utilizador.id)?.is_empty() {
            return Err(Erro::Invalido("o id do utilizador não pode ser vazio".into()));
        }
        if !algoritmos.is_empty() && !algoritmos.contains(&autenticador::ES256) {
            return Err(Erro::Invalido("só há ES256 (-7)".into()));
        }
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        if i
            .ficheiro
            .passkeys
            .iter()
            .any(|p| p.rp_id == rp_id && excluir.contains(&p.id_credencial))
        {
            return Err(Erro::Excluida);
        }
        Ok(self.novo_pedido(
            &mut i,
            origem,
            Operacao::Registar {
                rp_id: rp_id.to_string(),
                rp_nome,
                utilizador,
                client_data_hash: client_data_hash.to_string(),
            },
            prazo(prazo_ms),
        ))
    }

    /// Pede para tirar uma passkey do serviço; aprova-o um telemóvel.
    pub async fn pedir_apagar(&self, quem: &str, id_credencial: &str, prazo_ms: Option<u64>) -> Result<String, Erro> {
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let p = i.passkey(id_credencial)?;
        let operacao = Operacao::ApagarPasskey {
            rp_id: p.rp_id.clone(),
            id_credencial: p.id_credencial.clone(),
            nome: p.nome.clone(),
            nome_visivel: p.nome_visivel.clone(),
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Pede para guardar palavras-passe (uma, ou as de uma importação): `(endereço, conta,
    /// palavra-passe, gesto de entrar)`. Os endereços passam a site ([`origem_de`]); repetidas,
    /// fica a última.
    pub async fn pedir_guardar_palavras_passe(
        &self,
        quem: &str,
        itens: Vec<(String, String, Segredo, Option<Gesto>)>,
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        if itens.is_empty() || itens.len() > MAXIMO_PALAVRAS_PASSE {
            return Err(Erro::Invalido(format!("entre 1 e {MAXIMO_PALAVRAS_PASSE} palavras-passe")));
        }
        let mut entradas: Vec<EntradaPalavraPasse> = Vec::new();
        let mut segredos: Vec<Segredo> = Vec::new();
        for (endereco, utilizador, segredo, gesto) in itens {
            let site = origem_de(&endereco)?;
            if utilizador.len() > 256 || !utilizador.chars().all(visivel) {
                return Err(Erro::Invalido(format!("conta longa demais ou com caracteres invisíveis em {site}")));
            }
            if segredo.0.is_empty() || segredo.0.len() > 4096 {
                return Err(Erro::Invalido(format!("palavra-passe vazia ou longa demais em {site}")));
            }
            if let Some(g) = gesto.as_ref().filter(|g| !g.valido()) {
                self.registos.escrever(format!("gesto de entrar inválido em {site}: {}", json!(g)));
                return Err(Erro::Invalido(format!("gesto de entrar inválido em {site}")));
            }
            let e = EntradaPalavraPasse { site, utilizador, gesto, perde_otp: false };
            match entradas.iter().position(|x| x.site == e.site && x.utilizador == e.utilizador) {
                Some(n) => {
                    entradas[n] = e;
                    segredos[n] = segredo;
                }
                None => {
                    entradas.push(e);
                    segredos.push(segredo);
                }
            }
        }
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        for e in &mut entradas {
            e.perde_otp = i
                .ficheiro
                .palavras_passe
                .iter()
                .any(|q| q.site == e.site && q.utilizador == e.utilizador && q.otp.is_some());
        }
        let operacao = Operacao::GuardarPalavrasPasse { entradas, segredos };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Pede a palavra-passe de um site (`endereco`, dito pelo browser), entregue selada para
    /// `chave`. Com `alvo`, só essa entrada (é o que o telemóvel usa para a mostrar). Sem nenhuma
    /// conta para o site, falha logo, sem incomodar os telemóveis.
    pub async fn pedir_preenchimento(
        &self,
        quem: &str,
        endereco: &str,
        chave: &str,
        alvo: Option<&str>,
        contexto: &[String],
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        let site = origem_de(endereco)?;
        validar_contexto(contexto)?;
        cripto::ler_ponto(&de_b64(chave)?)?;
        let mut i = self.interior.lock().await;
        let quem_pede = i.aparelho(quem)?.id.clone();
        let contas: Vec<ContaPalavraPasse> = i
            .ficheiro
            .palavras_passe
            .iter()
            .filter(|p| mesmo_site(&site, &p.site) && alvo.is_none_or(|a| a == p.id))
            .map(|p| ContaPalavraPasse {
                id: p.id.clone(),
                site: p.site.clone(),
                utilizador: p.utilizador.clone(),
            })
            .collect();
        if contas.is_empty() {
            return Err(Erro::SemCredenciais);
        }
        let operacao = Operacao::Preencher {
            site,
            contas,
            chave: chave.to_string(),
            contexto: contexto.to_vec(),
        };
        Ok(self.novo_pedido(&mut i, quem_pede, operacao, prazo(prazo_ms)))
    }

    /// Muda o gesto de entrar das palavras-passe que servem no site de `endereco` (como no
    /// preenchimento) e da conta `utilizador` (sem ela, de todas as contas); `None` esquece-o. Não
    /// é segredo, e por isso não pede aprovação; fica nos registos. Devolve quantas mudaram.
    pub async fn mudar_gesto(
        &self,
        quem: &str,
        endereco: &str,
        utilizador: Option<&str>,
        gesto: Option<Gesto>,
    ) -> Result<usize, Erro> {
        let site = origem_de(endereco)?;
        if let Some(g) = gesto.as_ref().filter(|g| !g.valido()) {
            self.registos.escrever(format!("gesto de entrar inválido em {site}: {}", json!(g)));
            return Err(Erro::Invalido("gesto de entrar inválido".into()));
        }
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let mut f = i.ficheiro.clone();
        let mut mudadas = 0;
        for p in f
            .palavras_passe
            .iter_mut()
            .filter(|p| mesmo_site(&site, &p.site) && utilizador.is_none_or(|u| u == p.utilizador))
        {
            if p.gesto != gesto {
                p.gesto = gesto.clone();
                mudadas += 1;
            }
        }
        if mudadas > 0 {
            self.gravar(&mut i, f)?;
            let feito = if gesto.is_some() { "aprendido" } else { "esquecido" };
            self.registos.escrever(format!("gesto de entrar em {site} {feito}, de {origem}"));
        }
        Ok(mudadas)
    }

    /// Pede para mudar o nome de uma conta do site de `endereco` (como no preenchimento, serve num
    /// subdomínio) para `novo`: o telemóvel escolhe qual, entre as que não se chamam já assim.
    pub async fn pedir_mudar_conta(&self, quem: &str, endereco: &str, novo: &str, prazo_ms: Option<u64>) -> Result<String, Erro> {
        let site = origem_de(endereco)?;
        if novo.is_empty() || novo.len() > 256 || !novo.chars().all(visivel) {
            return Err(Erro::Invalido("conta vazia, longa demais ou com caracteres invisíveis".into()));
        }
        let mut i = self.interior.lock().await;
        let quem_pede = i.aparelho(quem)?.id.clone();
        let do_site: Vec<&PalavraPasseGuardada> = i.ficheiro.palavras_passe.iter().filter(|p| mesmo_site(&site, &p.site)).collect();
        if do_site.is_empty() {
            return Err(Erro::SemCredenciais);
        }
        let contas: Vec<ContaPalavraPasse> = do_site
            .iter()
            .filter(|p| p.utilizador != novo)
            .map(|p| ContaPalavraPasse {
                id: p.id.clone(),
                site: p.site.clone(),
                utilizador: p.utilizador.clone(),
            })
            .collect();
        if contas.is_empty() {
            return Err(Erro::Invalido(format!("a conta de {site} já é {novo}")));
        }
        let operacao = Operacao::MudarConta {
            site,
            contas,
            novo: novo.to_string(),
        };
        Ok(self.novo_pedido(&mut i, quem_pede, operacao, prazo(prazo_ms)))
    }

    pub async fn pedir_apagar_palavra_passe(&self, quem: &str, id: &str, prazo_ms: Option<u64>) -> Result<String, Erro> {
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let p = i.palavra_passe(id)?;
        let operacao = Operacao::ApagarPalavraPasse {
            palavra_passe: p.id.clone(),
            site: p.site.clone(),
            utilizador: p.utilizador.clone(),
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Pede para juntar um OTP à palavra-passe `id`: `otp` é um `otpauth://totp/…` ou a chave em
    /// base32, que se valida já aqui e fica só em memória até à aprovação.
    pub async fn pedir_guardar_otp(&self, quem: &str, id: &str, otp: Segredo, prazo_ms: Option<u64>) -> Result<String, Erro> {
        ler_otp(&otp.0)?;
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let p = i.palavra_passe(id)?;
        let operacao = Operacao::GuardarOtp {
            palavra_passe: p.id.clone(),
            site: p.site.clone(),
            utilizador: p.utilizador.clone(),
            otp: Some(otp),
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Pede o código do OTP da palavra-passe `id`, sem ela, selado para `chave`.
    pub async fn pedir_ver_otp(&self, quem: &str, id: &str, chave: &str, prazo_ms: Option<u64>) -> Result<String, Erro> {
        cripto::ler_ponto(&de_b64(chave)?)?;
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let p = i.palavra_passe(id)?;
        if p.otp.is_none() {
            return Err(Erro::Invalido("esta palavra-passe não tem OTP".into()));
        }
        let operacao = Operacao::VerOtp {
            palavra_passe: p.id.clone(),
            site: p.site.clone(),
            utilizador: p.utilizador.clone(),
            chave: chave.to_string(),
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Pede o código do OTP da palavra-passe do site de `endereco` (como no preenchimento) que tem
    /// OTP e, com `conta`, a dessa conta. Sem nenhuma, `SemCredenciais`; com várias, `VariasContas`,
    /// sem dizer quais: a lista das contas não se mostra aos PCs.
    pub async fn pedir_ver_otp_do_site(
        &self,
        quem: &str,
        endereco: &str,
        conta: Option<&str>,
        chave: &str,
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        let site = origem_de(endereco)?;
        let id = {
            let i = self.interior.lock().await;
            i.aparelho(quem)?;
            let mut ids = i
                .ficheiro
                .palavras_passe
                .iter()
                .filter(|p| p.otp.is_some() && mesmo_site(&site, &p.site) && conta.is_none_or(|c| c == p.utilizador))
                .map(|p| p.id.clone());
            match (ids.next(), ids.next()) {
                (Some(id), None) => id,
                (None, _) => return Err(Erro::SemCredenciais),
                _ => return Err(Erro::VariasContas),
            }
        };
        self.pedir_ver_otp(quem, &id, chave, prazo_ms).await
    }

    /// As palavras-passe guardadas, sem elas; só os telemóveis as listam.
    pub async fn palavras_passe(&self, quem: &str) -> Result<Vec<PalavraPassePublica>, Erro> {
        let i = self.interior.lock().await;
        i.telemovel(quem)?;
        Ok(i.ficheiro
            .palavras_passe
            .iter()
            .map(|p| PalavraPassePublica {
                id: p.id.clone(),
                site: p.site.clone(),
                utilizador: p.utilizador.clone(),
                criada: p.criada,
                alterada: p.alterada,
                otp: p.otp.is_some(),
            })
            .collect())
    }

    /// Pede a um telemóvel que autorize um comando deste aparelho. O comando vai numa linha da
    /// mensagem assinada e é o que o telemóvel mostra: só ASCII visível e letras ou algarismos
    /// (as acentuadas incluídas); nada de controlos, de caracteres que mudam o sentido do texto ou
    /// de largura zero, que o mostrariam diferente do que é.
    pub async fn pedir_autorizacao(
        &self,
        quem: &str,
        servico: &str,
        utilizador: &str,
        comando: &str,
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        for (nome, texto, maximo) in [("serviço", servico, 64), ("utilizador", utilizador, 64), ("comando", comando, 4096)] {
            if texto.is_empty() || texto.len() > maximo || !texto.chars().all(visivel) {
                return Err(Erro::Invalido(format!("{nome} vazio, longo demais ou com caracteres invisíveis")));
            }
        }
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let operacao = Operacao::Autorizar {
            servico: servico.to_string(),
            utilizador: utilizador.to_string(),
            comando: comando.to_string(),
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Um aparelho pede para ver o histórico; aprova-o um telemóvel, que o sela para `chave`.
    pub async fn pedir_historico(
        &self,
        quem: &str,
        chave: &str,
        filtro: Option<&str>,
        prazo_ms: Option<u64>,
    ) -> Result<String, Erro> {
        cripto::ler_ponto(&de_b64(chave)?)?;
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        let alvo = match filtro.map(|f| f.split_once(':')) {
            None => "tudo".to_string(),
            Some(Some(("passkey", id))) => {
                let p = i.passkey(id)?;
                format!("a passkey de {} em {}", p.nome.as_deref().unwrap_or("conta sem nome"), p.rp_id)
            }
            Some(Some(("aparelho", id))) => {
                let a = i
                    .ficheiro
                    .aparelhos
                    .iter()
                    .find(|a| a.id == id)
                    .ok_or_else(|| Erro::NaoEncontrado("aparelho desconhecido".into()))?;
                format!("o aparelho {}", a.nome)
            }
            _ => return Err(Erro::Invalido("filtro: passkey:<id> ou aparelho:<id>".into())),
        };
        let operacao = Operacao::VerHistorico {
            chave: chave.to_string(),
            filtro: filtro.map(str::to_string),
            alvo,
        };
        Ok(self.novo_pedido(&mut i, origem, operacao, prazo(prazo_ms)))
    }

    /// Um telemóvel regista a chave para a qual o histórico passa a ser selado, com a assinatura
    /// da sua chave de aprovação.
    pub async fn registar_chave_historico(&self, quem: &str, chave: &str, assinatura: &str) -> Result<(), Erro> {
        cripto::ler_ponto(&de_b64(chave)?)?;
        let mut i = self.interior.lock().await;
        let t = i.telemovel(quem)?.clone();
        verificar(
            t.chave_aprovacao.as_deref().unwrap(),
            &mensagem_chave_historico(&t.impressao, chave),
            assinatura,
        )?;
        let mut f = i.ficheiro.clone();
        if let Some(a) = f.aparelhos.iter_mut().find(|a| a.id == t.id) {
            a.chave_historico = Some(chave.to_string());
        }
        self.gravar(&mut i, f)?;
        self.registos.escrever(format!("o telemóvel {} registou a chave de histórico", t.id));
        Ok(())
    }

    /// O histórico selado para este telemóvel, do mais antigo para o mais recente.
    pub async fn historico(&self, quem: &str) -> Result<Vec<Value>, Erro> {
        let i = self.interior.lock().await;
        let t = i.telemovel(quem)?.id.clone();
        Ok(i.historico
            .entradas
            .iter()
            .filter_map(|e| {
                e.copias
                    .iter()
                    .find(|c| c.aparelho == t)
                    .map(|c| json!({ "id": e.id, "efemera": c.selado.efemera, "cifra": c.selado.cifra }))
            })
            .collect())
    }

    /// Os pedidos pendentes, para os telemóveis.
    pub async fn pendentes(&self, quem: &str) -> Result<Vec<PedidoPublico>, Erro> {
        let i = self.interior.lock().await;
        i.telemovel(quem)?;
        let agora = Instant::now();
        let mut v: Vec<PedidoPublico> = i
            .pedidos
            .iter()
            .filter(|(_, p)| *p.situacao.borrow() == Situacao::Pendente && p.prazo > agora)
            .map(|(id, p)| i.publico(id, p))
            .collect();
        v.sort_by_key(|p| p.criado);
        Ok(v)
    }

    /// Um pedido: os telemóveis veem qualquer um, os outros aparelhos só os seus.
    pub async fn pedido(&self, quem: &str, id: &str) -> Result<PedidoPublico, Erro> {
        let i = self.interior.lock().await;
        let a = i.aparelho(quem)?;
        let p = i
            .pedidos
            .get(id)
            .ok_or_else(|| Erro::NaoEncontrado("pedido desconhecido".into()))?;
        if a.tipo != TipoAparelho::Telemovel && p.origem != a.id {
            return Err(Erro::NaoEncontrado("pedido desconhecido".into()));
        }
        Ok(i.publico(id, p))
    }

    /// O desafio que o telemóvel tem de responder para aprovar: o ponto disfarçado da sua cópia
    /// da chave da passkey escolhida (entrada) ou da chave mestra (gestão de aparelhos). Uma
    /// passkey nova não precisa de desafio.
    pub async fn desafio(&self, quem: &str, pedido: &str, id_credencial: Option<&str>) -> Result<Value, Erro> {
        let mut i = self.interior.lock().await;
        let telemovel = i.telemovel(quem)?.id.clone();
        let operacao = i.pendente(pedido)?.operacao.clone();
        let destino = Destino::Telemovel { aparelho: telemovel.clone() };
        let (alvo, copia) = match &operacao {
            Operacao::Entrar { contas, .. } => {
                let escolhida = id_credencial
                    .filter(|c| contas.iter().any(|x| x.id_credencial == *c))
                    .ok_or_else(|| Erro::Invalido("conta fora do pedido".into()))?;
                let p = i.passkey(escolhida)?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == destino)
                    .ok_or_else(|| Erro::Proibido("este telemóvel não tem cópia desta passkey".into()))?;
                (Alvo::Passkey(escolhida.to_string()), copia.clone())
            }
            Operacao::Preencher { contas, .. } | Operacao::MudarConta { contas, .. } => {
                let escolhida = id_credencial
                    .filter(|c| contas.iter().any(|x| x.id == *c))
                    .ok_or_else(|| Erro::Invalido("conta fora do pedido".into()))?;
                let p = i.palavra_passe(escolhida)?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == destino)
                    .ok_or_else(|| Erro::Proibido("este telemóvel não tem cópia desta palavra-passe".into()))?;
                (Alvo::PalavraPasse(escolhida.to_string()), copia.clone())
            }
            Operacao::GuardarOtp { palavra_passe, .. } | Operacao::VerOtp { palavra_passe, .. } => {
                let p = i.palavra_passe(palavra_passe)?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == destino)
                    .ok_or_else(|| Erro::Proibido("este telemóvel não tem cópia desta palavra-passe".into()))?;
                (Alvo::PalavraPasse(palavra_passe.clone()), copia.clone())
            }
            Operacao::Registar { .. }
            | Operacao::ApagarPasskey { .. }
            | Operacao::Autorizar { .. }
            | Operacao::VerHistorico { .. }
            | Operacao::GuardarPalavrasPasse { .. }
            | Operacao::ApagarPalavraPasse { .. } => {
                return Ok(json!({ "desafio": null }));
            }
            Operacao::RegistarAparelho { .. } | Operacao::RevogarAparelho { .. } => {
                let copia = i
                    .ficheiro
                    .copias_mestra
                    .iter()
                    .find(|c| c.destino == destino)
                    .ok_or_else(|| Erro::Proibido("este telemóvel não tem cópia da chave mestra".into()))?;
                (Alvo::Mestra, copia.clone())
            }
        };
        let (r, ponto) = cripto::disfarcar(&de_b64(&copia.efemera)?)?;
        let id = id_novo();
        i.desafios
            .retain(|_, d| !(d.pedido == pedido && d.aparelho == telemovel));
        i.desafios.insert(
            id.clone(),
            Desafio {
                pedido: pedido.to_string(),
                aparelho: telemovel,
                alvo,
                r,
                criado: Instant::now(),
            },
        );
        Ok(json!({ "desafio": id, "ponto": b64(&ponto) }))
    }

    /// Um telemóvel aprova: a assinatura da mensagem do pedido e, se o pedido pedir, a resposta ao
    /// desafio (`desafio`, `x`).
    #[allow(clippy::too_many_arguments)]
    pub async fn aprovar(
        &self,
        quem: &str,
        id: &str,
        id_credencial: Option<&str>,
        assinatura: &str,
        desafio: Option<&str>,
        x: Option<&str>,
        entrega: Option<cripto::Selado>,
    ) -> Result<(), Erro> {
        let mut i = self.interior.lock().await;
        let aprovador = i.telemovel(quem)?.clone();
        let operacao = i.pendente(id)?.operacao.clone();
        // No ver-histórico, o que se assina é o resumo do que o telemóvel entrega.
        let resumo = match (&operacao, &entrega) {
            (Operacao::VerHistorico { .. }, Some(e)) => Some(cripto::resumo_selado(e)),
            (Operacao::VerHistorico { .. }, None) => return Err(Erro::Invalido("falta o histórico selado".into())),
            _ => None,
        };
        let complemento = resumo.as_deref().or(id_credencial);
        verificar(
            aprovador.chave_aprovacao.as_deref().unwrap(),
            &mensagem_aprovacao(id, &operacao, complemento),
            assinatura,
        )?;
        if let Some(p) = i.pedidos.get_mut(id) {
            p.decisor = Some(aprovador.nome.clone());
            p.escolha = id_credencial.map(str::to_string);
        }
        let mut abrir_x = |alvo: Alvo| -> Result<[u8; 32], Erro> {
            let (Some(d), Some(x)) = (desafio, x) else {
                return Err(Erro::Invalido("falta a resposta ao desafio".into()));
            };
            i.gastar_desafio(d, id, &aprovador.id, &alvo, x)
        };
        let preparado = match &operacao {
            Operacao::Entrar { .. } => {
                let conta = id_credencial.ok_or_else(|| Erro::Invalido("falta a conta".into()))?;
                abrir_x(Alvo::Passkey(conta.to_string())).map(Abertura::Passkey)
            }
            Operacao::Preencher { .. } | Operacao::MudarConta { .. } => {
                let conta = id_credencial.ok_or_else(|| Erro::Invalido("falta a conta".into()))?;
                abrir_x(Alvo::PalavraPasse(conta.to_string())).map(Abertura::PalavraPasse)
            }
            Operacao::GuardarOtp { palavra_passe, .. } | Operacao::VerOtp { palavra_passe, .. } => {
                abrir_x(Alvo::PalavraPasse(palavra_passe.clone())).map(Abertura::PalavraPasse)
            }
            Operacao::Registar { .. }
            | Operacao::ApagarPasskey { .. }
            | Operacao::Autorizar { .. }
            | Operacao::VerHistorico { .. }
            | Operacao::GuardarPalavrasPasse { .. }
            | Operacao::ApagarPalavraPasse { .. } => Ok(Abertura::Nada),
            _ => abrir_x(Alvo::Mestra).map(Abertura::Mestra),
        };
        let destino = Destino::Telemovel { aparelho: aprovador.id.clone() };
        let resultado = match preparado {
            // Quem pede uma autorização confere ele próprio a assinatura do telemóvel (o PAM, com
            // as chaves de aprovação que fixou): não chega a palavra do serviço.
            Ok(_) if matches!(operacao, Operacao::Autorizar { .. }) => Ok(json!({ "assinatura": assinatura })),
            // O telemóvel selou o histórico para quem pediu; o serviço só o passa.
            Ok(_) if matches!(operacao, Operacao::VerHistorico { .. }) => {
                Ok(json!({ "assinatura": assinatura, "entrega": entrega }))
            }
            Ok(a) => self.executar(&mut i, &operacao, id_credencial, &destino, a).await,
            Err(e) => Err(e),
        };
        self.concluir(&mut i, id, resultado, &format!("o telemóvel {}", aprovador.id), Some(&aprovador.id))
    }

    /// Um aparelho registado aprova com o código de recuperação: só a gestão de aparelhos, que
    /// abre a chave mestra.
    pub async fn aprovar_com_codigo(&self, quem: &str, id: &str, codigo: &str) -> Result<(), Erro> {
        let mut i = self.interior.lock().await;
        i.aparelho(quem)?;
        let operacao = i.pendente(id)?.operacao.clone();
        if !operacao.de_gestao() {
            return Err(Erro::Proibido("o código só aprova registos e revogações de aparelhos".into()));
        }
        let copia = i
            .ficheiro
            .copias_mestra
            .iter()
            .find(|c| c.destino == Destino::Recuperacao)
            .ok_or_else(|| Erro::Corrompido("sem cópia da mestra para o código".into()))?;
        let x = cripto::acordo(&cripto::escalar_do_codigo(codigo)?, &de_b64(&copia.efemera)?)?;
        if abrir_mestra(&i.ficheiro, &Destino::Recuperacao, &x).is_err() {
            self.registos.escrever(format!("código de recuperação errado, de {}", &quem[..12]));
            return Err(Erro::Proibido("código de recuperação errado".into()));
        }
        if let Some(p) = i.pedidos.get_mut(id) {
            p.decisor = Some("código de recuperação".into());
        }
        let resultado = self
            .executar(&mut i, &operacao, None, &Destino::Recuperacao, Abertura::Mestra(x))
            .await;
        self.concluir(&mut i, id, resultado, "código de recuperação", None)
    }

    /// Fecha um pedido aprovado por `quem` (o telemóvel `aprovador`, ou o código de recuperação).
    fn concluir(
        &self,
        i: &mut Interior,
        id: &str,
        resultado: Result<Value, Erro>,
        quem: &str,
        aprovador: Option<&str>,
    ) -> Result<(), Erro> {
        match resultado {
            Ok(resultado) => {
                self.registos.escrever(format!("pedido {id} aprovado por {quem}"));
                let origem = i
                    .pedidos
                    .get(id)
                    .filter(|p| matches!(p.operacao, Operacao::Entrar { .. }))
                    .map(|p| p.origem.clone());
                i.fechar_pedido(id, Situacao::Aprovado { resultado });
                if let Some(origem) = origem {
                    // Aos outros telemóveis: o que aprovou, e o que pediu (uma entrada no próprio
                    // telemóvel), já sabem.
                    let fora = [Some(origem.as_str()), aprovador].into_iter().flatten().collect::<Vec<_>>();
                    let tokens = i.tokens_exceto(&fora);
                    if !tokens.is_empty() {
                        self.avisador.avisar(tokens, Aviso::Entrada(id.to_string()));
                    }
                }
                Ok(())
            }
            Err(e) => {
                self.registos.escrever(format!("pedido {id} falhou: {e}"));
                i.fechar_pedido(id, Situacao::Falhou { erro: e.to_string() });
                Err(e)
            }
        }
    }

    async fn executar(
        &self,
        i: &mut Interior,
        operacao: &Operacao,
        id_credencial: Option<&str>,
        destino: &Destino,
        abertura: Abertura,
    ) -> Result<Value, Erro> {
        match (operacao, abertura) {
            (Operacao::ApagarPasskey { id_credencial, .. }, Abertura::Nada) => {
                i.passkey(id_credencial)?;
                let mut f = i.ficheiro.clone();
                f.passkeys.retain(|p| p.id_credencial != *id_credencial);
                self.gravar(i, f)?;
                Ok(json!({}))
            }
            (Operacao::Entrar { client_data_hash, .. }, Abertura::Passkey(x)) => {
                let p = i.passkey(id_credencial.unwrap_or_default())?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == *destino)
                    .ok_or_else(|| Erro::Proibido("sem cópia desta passkey".into()))?;
                let k = abrir(copia, &rotulo_copia_passkey(p, destino), &x)
                    .map_err(|_| Erro::Proibido("a resposta não abre a cópia da passkey".into()))?;
                let cose = decifrar_cose(p, &k)?;
                let a = autenticador::assinar(autenticador::para_passkey(p, &cose)?, &de_b64(client_data_hash)?)
                    .await?;
                Ok(json!({
                    "id_credencial": b64(&a.id_credencial),
                    "dados_autenticador": b64(&a.dados_autenticador),
                    "assinatura": b64(&a.assinatura),
                    "utilizador": a.utilizador.as_deref().map(b64),
                }))
            }
            (
                Operacao::Registar {
                    rp_id,
                    rp_nome,
                    utilizador,
                    client_data_hash,
                },
                Abertura::Nada,
            ) => {
                let r = autenticador::registar(
                    rp_id,
                    rp_nome.clone(),
                    autenticador::Utilizador {
                        id: de_b64(&utilizador.id)?,
                        nome: utilizador.nome.clone(),
                        nome_visivel: utilizador.nome_visivel.clone(),
                    },
                    &de_b64(client_data_hash)?,
                )
                .await?;
                let mut p = PasskeyGuardada {
                    id_credencial: b64(&r.id_credencial),
                    rp_id: rp_id.clone(),
                    utilizador: r.passkey.user_handle.as_deref().map(|u| b64(u)),
                    nome: r.passkey.username.clone(),
                    nome_visivel: r.passkey.user_display_name.clone(),
                    criada: agora(),
                    chave: String::new(),
                    copias: Vec::new(),
                };
                let k = cripto::chave_nova();
                p.chave = cifrar_cose(&p, &k, &autenticador::cose(&r.passkey)?);
                p.copias = copias_passkey(&p, &k, &i.ficheiro.aparelhos, &i.ficheiro.mestra)?;
                let mut f = i.ficheiro.clone();
                // Uma passkey por conta e site: a nova substitui a anterior.
                f.passkeys
                    .retain(|q| !(q.rp_id == p.rp_id && q.utilizador == p.utilizador));
                f.passkeys.push(p);
                self.gravar(i, f)?;
                Ok(json!({
                    "id_credencial": b64(&r.id_credencial),
                    "dados_autenticador": b64(&r.dados_autenticador),
                    "objeto_atestacao": b64(&r.objeto_atestacao),
                    "chave_publica": b64(&r.chave_publica),
                    "algoritmo": autenticador::ES256,
                }))
            }
            (Operacao::Preencher { chave, .. }, Abertura::PalavraPasse(x)) => {
                let p = i.palavra_passe(id_credencial.unwrap_or_default())?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == *destino)
                    .ok_or_else(|| Erro::Proibido("sem cópia desta palavra-passe".into()))?;
                let k = abrir(copia, &rotulo_copia_palavra_passe(p, destino), &x)
                    .map_err(|_| Erro::Proibido("a resposta não abre a cópia da palavra-passe".into()))?;
                let segredo = decifrar_palavra_passe(p, &k)?;
                let entrega = cripto::selar(&de_b64(chave)?, &rotulo_preenchimento(chave), &segredo)?;
                // Com OTP, o código deste momento, selado como a palavra-passe; o segredo fica.
                let codigo = match &p.otp {
                    Some(cifrado) => {
                        let o = cripto::decifrar(&k, &de_b64(cifrado)?, rotulo_otp(p).as_bytes())?;
                        let o: Otp = serde_json::from_slice(&o).map_err(|e| Erro::Corrompido(e.to_string()))?;
                        let c = codigo_otp(&o, agora());
                        Some(cripto::selar(&de_b64(chave)?, &rotulo_codigo_otp(chave), c.as_bytes())?)
                    }
                    None => None,
                };
                Ok(json!({ "entrega": entrega, "codigo": codigo, "site": p.site, "utilizador": p.utilizador, "gesto": p.gesto }))
            }
            (Operacao::VerOtp { palavra_passe, chave, .. }, Abertura::PalavraPasse(x)) => {
                let p = i.palavra_passe(palavra_passe)?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == *destino)
                    .ok_or_else(|| Erro::Proibido("sem cópia desta palavra-passe".into()))?;
                let k = abrir(copia, &rotulo_copia_palavra_passe(p, destino), &x)
                    .map_err(|_| Erro::Proibido("a resposta não abre a cópia da palavra-passe".into()))?;
                let cifrado = p.otp.as_ref().ok_or_else(|| Erro::Invalido("esta palavra-passe já não tem OTP".into()))?;
                let o = cripto::decifrar(&k, &de_b64(cifrado)?, rotulo_otp(p).as_bytes())?;
                let o: Otp = serde_json::from_slice(&o).map_err(|e| Erro::Corrompido(e.to_string()))?;
                let inicio = agora() / o.periodo * o.periodo;
                let mut codigos = Vec::new();
                for t in [inicio, inicio + o.periodo] {
                    codigos.push(cripto::selar(&de_b64(chave)?, &rotulo_codigo_otp(chave), codigo_otp(&o, t).as_bytes())?);
                }
                Ok(json!({ "codigos": codigos, "inicio": inicio, "periodo": o.periodo }))
            }
            (Operacao::GuardarOtp { palavra_passe, otp, .. }, Abertura::PalavraPasse(x)) => {
                let otp = otp.as_ref().ok_or_else(|| Erro::Invalido("o OTP já saiu da memória".into()))?;
                let o = ler_otp(&otp.0)?;
                let mut f = i.ficheiro.clone();
                let p = f
                    .palavras_passe
                    .iter_mut()
                    .find(|p| p.id == *palavra_passe)
                    .ok_or_else(|| Erro::NaoEncontrado("a palavra-passe já não existe".into()))?;
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == *destino)
                    .ok_or_else(|| Erro::Proibido("sem cópia desta palavra-passe".into()))?;
                let k = abrir(copia, &rotulo_copia_palavra_passe(p, destino), &x)
                    .map_err(|_| Erro::Proibido("a resposta não abre a cópia da palavra-passe".into()))?;
                let texto = Zeroizing::new(serde_json::to_vec(&o).map_err(|e| Erro::Corrompido(e.to_string()))?);
                p.otp = Some(b64(&cripto::cifrar(&k, &texto, rotulo_otp(p).as_bytes())));
                p.alterada = agora();
                self.gravar(i, f)?;
                Ok(json!({}))
            }
            (Operacao::GuardarPalavrasPasse { entradas, segredos }, Abertura::Nada) => {
                if entradas.len() != segredos.len() {
                    return Err(Erro::Invalido("as palavras-passe já saíram da memória".into()));
                }
                let mut f = i.ficheiro.clone();
                for (e, s) in entradas.iter().zip(segredos) {
                    let antiga = f
                        .palavras_passe
                        .iter()
                        .position(|q| q.site == e.site && q.utilizador == e.utilizador);
                    // Uma palavra-passe por site e conta: a nova substitui a anterior (com chave nova),
                    // e fica com o gesto de entrar dela se não trouxer um.
                    let gesto = e.gesto.clone().or_else(|| antiga.and_then(|n| f.palavras_passe[n].gesto.clone()));
                    let mut p = PalavraPasseGuardada {
                        id: antiga.map(|n| f.palavras_passe[n].id.clone()).unwrap_or_else(id_novo),
                        site: e.site.clone(),
                        utilizador: e.utilizador.clone(),
                        criada: antiga.map(|n| f.palavras_passe[n].criada).unwrap_or_else(agora),
                        alterada: agora(),
                        segredo: String::new(),
                        copias: Vec::new(),
                        otp: None,
                        gesto,
                    };
                    trancar_palavra_passe(&mut p, s.0.as_bytes(), &f.aparelhos, &f.mestra)?;
                    match antiga {
                        Some(n) => f.palavras_passe[n] = p,
                        None => f.palavras_passe.push(p),
                    }
                }
                self.gravar(i, f)?;
                Ok(json!({ "guardadas": entradas.len() }))
            }
            (Operacao::MudarConta { contas, novo, .. }, Abertura::PalavraPasse(x)) => {
                let escolhida = id_credencial
                    .filter(|c| contas.iter().any(|x| x.id == *c))
                    .ok_or_else(|| Erro::Invalido("conta fora do pedido".into()))?;
                let mut f = i.ficheiro.clone();
                let n = f
                    .palavras_passe
                    .iter()
                    .position(|p| p.id == escolhida)
                    .ok_or_else(|| Erro::NaoEncontrado("a palavra-passe já não existe".into()))?;
                let site = f.palavras_passe[n].site.clone();
                if f.palavras_passe.iter().any(|q| q.id != escolhida && q.site == site && q.utilizador == *novo) {
                    return Err(Erro::Invalido(format!("já há uma conta {novo} em {site}")));
                }
                let p = &mut f.palavras_passe[n];
                let copia = p
                    .copias
                    .iter()
                    .find(|c| c.destino == *destino)
                    .ok_or_else(|| Erro::Proibido("sem cópia desta palavra-passe".into()))?;
                let k = abrir(copia, &rotulo_copia_palavra_passe(p, destino), &x)
                    .map_err(|_| Erro::Proibido("a resposta não abre a cópia da palavra-passe".into()))?;
                let segredo = decifrar_palavra_passe(p, &k)?;
                let otp = match &p.otp {
                    Some(cifrado) => Some(cripto::decifrar(&k, &de_b64(cifrado)?, rotulo_otp(p).as_bytes())?),
                    None => None,
                };
                // A conta está nos rótulos: chave nova, cópias novas e o OTP cifrado com ela.
                p.utilizador = novo.clone();
                let k = trancar_palavra_passe(p, &segredo, &i.ficheiro.aparelhos, &i.ficheiro.mestra)?;
                if let Some(o) = otp {
                    p.otp = Some(b64(&cripto::cifrar(&k, &o, rotulo_otp(p).as_bytes())));
                }
                p.alterada = agora();
                self.gravar(i, f)?;
                Ok(json!({}))
            }
            (Operacao::ApagarPalavraPasse { palavra_passe, .. }, Abertura::Nada) => {
                i.palavra_passe(palavra_passe)?;
                let mut f = i.ficheiro.clone();
                f.palavras_passe.retain(|p| p.id != *palavra_passe);
                self.gravar(i, f)?;
                Ok(json!({}))
            }
            (op, Abertura::Mestra(x)) if op.de_gestao() => {
                let m = abrir_mestra(&i.ficheiro, destino, &x)?;
                match op {
                    Operacao::RegistarAparelho {
                        nome,
                        aparelho_tipo,
                        impressao,
                        chave_aprovacao,
                        chave_desbloqueio,
                    } => self.executar_registo(i, &m, nome, *aparelho_tipo, impressao, chave_aprovacao, chave_desbloqueio)?,
                    Operacao::RevogarAparelho { aparelho, .. } => self.executar_revogacao(i, &m, aparelho)?,
                    _ => unreachable!(),
                }
                Ok(json!({}))
            }
            _ => Err(Erro::Invalido("aprovação incompleta para este pedido".into())),
        }
    }

    /// Junta o aparelho; se for um telemóvel, faz-lhe uma cópia de cada passkey, de cada
    /// palavra-passe e da chave mestra.
    #[allow(clippy::too_many_arguments)]
    fn executar_registo(
        &self,
        i: &mut Interior,
        m: &SecretKey,
        nome: &str,
        tipo: TipoAparelho,
        impressao: &str,
        chave_aprovacao: &Option<String>,
        chave_desbloqueio: &Option<String>,
    ) -> Result<(), Erro> {
        if i.ficheiro.aparelhos.iter().any(|a| a.impressao == impressao) {
            return Err(Erro::Invalido("esse aparelho já está registado".into()));
        }
        let novo = Aparelho {
            id: id_novo(),
            nome: nome.to_string(),
            tipo,
            impressao: impressao.to_string(),
            chave_aprovacao: chave_aprovacao.clone(),
            chave_desbloqueio: chave_desbloqueio.clone(),
            chave_historico: None,
            registado: agora(),
        };
        let mut f = i.ficheiro.clone();
        if tipo == TipoAparelho::Telemovel {
            let publica = desbloqueio_de(&novo)?.to_string();
            let d = Destino::Telemovel { aparelho: novo.id.clone() };
            for p in f.passkeys.iter_mut() {
                let k = chave_pela_mestra(p, m)?;
                let copia = trancar(&k, &publica, d.clone(), &rotulo_copia_passkey(p, &d))?;
                p.copias.push(copia);
            }
            for p in f.palavras_passe.iter_mut() {
                let k = chave_palavra_passe_pela_mestra(p, m)?;
                let copia = trancar(&k, &publica, d.clone(), &rotulo_copia_palavra_passe(p, &d))?;
                p.copias.push(copia);
            }
            let segredo: Chave = Zeroizing::new(m.to_bytes().into());
            let rotulo = rotulo_copia_mestra(&f.mestra, &d);
            f.copias_mestra.push(trancar(&segredo, &publica, d, &rotulo)?);
        }
        let publico = AparelhoPublico::from(&novo);
        f.aparelhos.push(novo);
        i.convites.retain(|_, c| c.impressao != impressao);
        self.gravar(i, f)?;
        self.registos
            .escrever(format!("aparelho registado: {} ({})", publico.nome, publico.id));
        Ok(())
    }

    /// Tira o aparelho e troca as chaves todas (a mestra, a de cada passkey e a de cada
    /// palavra-passe), trancando-as de novo
    /// para os que ficam: as cópias antigas ainda abrem as cifras antigas, as novas não.
    fn executar_revogacao(&self, i: &mut Interior, m: &SecretKey, aparelho: &str) -> Result<(), Erro> {
        // Outra vez ao executar: entretanto pode ter saído outro telemóvel.
        ultimo_telemovel(&i.ficheiro.aparelhos, aparelho)?;
        // O histórico deixa de ter cópias para ele.
        for e in &mut i.historico.entradas {
            e.copias.retain(|c| c.aparelho != aparelho);
        }
        i.historico.entradas.retain(|e| !e.copias.is_empty());
        i.historico.gravar(&i.dir)?;
        let mut f = i.ficheiro.clone();
        let antes = f.aparelhos.len();
        f.aparelhos.retain(|a| a.id != aparelho);
        if f.aparelhos.len() == antes {
            return Err(Erro::NaoEncontrado("aparelho desconhecido".into()));
        }
        f.avisos.remove(aparelho);
        let nova = SecretKey::from(cripto::escalar_aleatorio());
        f.mestra = publica_b64(&nova);
        let mut passkeys = Vec::new();
        for p in &f.passkeys {
            let cose = decifrar_cose(p, &*chave_pela_mestra(p, m)?)?;
            let mut q = p.clone();
            let k = cripto::chave_nova();
            q.chave = cifrar_cose(&q, &k, &cose);
            q.copias = copias_passkey(&q, &k, &f.aparelhos, &f.mestra)?;
            passkeys.push(q);
        }
        f.passkeys = passkeys;
        let mut palavras_passe = Vec::new();
        for p in &f.palavras_passe {
            let antiga = chave_palavra_passe_pela_mestra(p, m)?;
            let segredo = decifrar_palavra_passe(p, &antiga)?;
            // O OTP vai com a palavra-passe para a chave nova.
            let otp = match &p.otp {
                Some(cifrado) => Some(cripto::decifrar(&antiga, &de_b64(cifrado)?, rotulo_otp(p).as_bytes())?),
                None => None,
            };
            let mut q = p.clone();
            let k = trancar_palavra_passe(&mut q, &segredo, &f.aparelhos, &f.mestra)?;
            q.otp = otp.map(|o| b64(&cripto::cifrar(&k, &o, rotulo_otp(&q).as_bytes())));
            palavras_passe.push(q);
        }
        f.palavras_passe = palavras_passe;
        f.copias_mestra = copias_mestra(&nova, &f.aparelhos, &f.recuperacao)?;
        let pedidos_dele: Vec<String> = i
            .pedidos
            .iter()
            .filter(|(_, p)| p.origem == aparelho && *p.situacao.borrow() == Situacao::Pendente)
            .map(|(id, _)| id.clone())
            .collect();
        for id in pedidos_dele {
            i.fechar_pedido(&id, Situacao::Cancelado);
        }
        i.desafios.retain(|_, d| d.aparelho != aparelho);
        self.gravar(i, f)?;
        self.registos
            .escrever(format!("aparelho {aparelho} revogado; chaves trocadas"));
        Ok(())
    }

    pub async fn recusar(&self, quem: &str, id: &str) -> Result<(), Erro> {
        let mut i = self.interior.lock().await;
        let (aprovador, nome) = {
            let t = i.telemovel(quem)?;
            (t.id.clone(), t.nome.clone())
        };
        i.pendente(id)?;
        if let Some(p) = i.pedidos.get_mut(id) {
            p.decisor = Some(nome);
        }
        i.fechar_pedido(id, Situacao::Recusado);
        self.registos
            .escrever(format!("pedido {id} recusado por {aprovador}"));
        Ok(())
    }

    /// Quem fez o pedido desiste (o site cancelou, por exemplo).
    pub async fn cancelar(&self, quem: &str, id: &str) -> Result<(), Erro> {
        let mut i = self.interior.lock().await;
        let origem = i.aparelho(quem)?.id.clone();
        if i.pendente(id)?.origem != origem {
            return Err(Erro::NaoEncontrado("pedido desconhecido".into()));
        }
        i.fechar_pedido(id, Situacao::Cancelado);
        self.registos.escrever(format!("pedido {id} cancelado"));
        Ok(())
    }

    /// O resultado de um pedido, para quem o fez. Espera até `espera` se ainda estiver pendente.
    pub async fn resultado(&self, quem: &str, id: &str, espera: Duration) -> Result<Situacao, Erro> {
        let (mut rx, prazo) = {
            let i = self.interior.lock().await;
            let origem = i.aparelho(quem)?.id.clone();
            let p = i
                .pedidos
                .get(id)
                .filter(|p| p.origem == origem)
                .ok_or_else(|| Erro::NaoEncontrado("pedido desconhecido".into()))?;
            (p.situacao.subscribe(), p.prazo)
        };
        let limite = (Instant::now() + espera).min(prazo);
        let _ = tokio::time::timeout_at(limite.into(), rx.wait_for(|s| *s != Situacao::Pendente)).await;
        let s = rx.borrow().clone();
        if s == Situacao::Pendente && Instant::now() >= prazo {
            return Ok(Situacao::Expirado);
        }
        Ok(s)
    }

    // ----- Cópia de segurança e registos -----

    /// O ficheiro de estado, tal como está gravado. Com `depois_de`, espera até `espera` por uma
    /// versão mais nova.
    pub async fn copia(&self, quem: &str, depois_de: Option<u64>, espera: Duration) -> Result<Ficheiro, Erro> {
        self.interior.lock().await.aparelho(quem)?;
        if let Some(n) = depois_de {
            let mut rx = self.versao.subscribe();
            let _ = tokio::time::timeout(espera, rx.wait_for(|v| *v > n)).await;
        }
        Ok(self.interior.lock().await.ficheiro.clone())
    }

    pub async fn registos(&self, quem: &str) -> Result<Vec<String>, Erro> {
        self.interior.lock().await.aparelho(quem)?;
        Ok(self.registos.ultimos())
    }

    /// Expira pedidos, desafios e convites, e esquece os pedidos fechados há muito.
    pub async fn varrer(&self) {
        let mut i = self.interior.lock().await;
        let agora = Instant::now();
        let expirados: Vec<String> = i
            .pedidos
            .iter()
            .filter(|(_, p)| *p.situacao.borrow() == Situacao::Pendente && p.prazo <= agora)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expirados {
            i.fechar_pedido(&id, Situacao::Expirado);
            self.registos.escrever(format!("pedido {id} expirou"));
        }
        i.pedidos
            .retain(|_, p| p.fechado.is_none_or(|f| agora.duration_since(f) < GUARDAR_FECHADO));
        i.desafios
            .retain(|_, d| agora.duration_since(d.criado) < PRAZO_DESAFIO);
        let antes = i.convites.len();
        let pedidos = &i.pedidos;
        let vivos: Vec<String> = i
            .convites
            .iter()
            .filter(|(_, c)| {
                agora.duration_since(c.criado) < PRAZO_CONVITE
                    || c.pedido.as_ref().and_then(|p| pedidos.get(p)).is_some_and(|p| {
                        *p.situacao.borrow() == Situacao::Pendente
                    })
            })
            .map(|(id, _)| id.clone())
            .collect();
        i.convites.retain(|id, _| vivos.contains(id));
        if i.convites.len() != antes {
            self.atualizar_ligacoes(&i);
        }
    }
}

/// O que a aprovação já trouxe para abrir: o `x` do desafio de uma passkey ou da mestra.
enum Abertura {
    Nada,
    Passkey([u8; 32]),
    PalavraPasse([u8; 32]),
    Mestra([u8; 32]),
}

fn prazo(prazo_ms: Option<u64>) -> Duration {
    prazo_ms
        .map(Duration::from_millis)
        .unwrap_or(PRAZO_OMISSAO)
        .min(PRAZO_MAXIMO)
}

/// Confere uma assinatura ECDSA P-256 (DER, base64url) com uma chave pública SEC1 (base64url).
/// Confere a assinatura ECDSA P-256 (DER, base64url) de `mensagem` com a chave pública `chave`
/// (SEC1, base64url).
pub fn verificar(chave: &str, mensagem: &[u8], assinatura: &str) -> Result<(), Erro> {
    let chave = VerifyingKey::from_sec1_bytes(&de_b64(chave)?)
        .map_err(|_| Erro::Corrompido("chave de aprovação inválida".into()))?;
    let assinatura = DerSignature::try_from(de_b64(assinatura)?.as_slice())
        .map_err(|_| Erro::Proibido("assinatura mal formada".into()))?;
    chave
        .verify(mensagem, &assinatura)
        .map_err(|_| Erro::Proibido("assinatura não confere".into()))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn comando_como_se_mostra() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let c = |v: &[&str]| comando_de(&a(v)).unwrap();
        assert_eq!(c(&["sudo", "systemctl", "restart", "x.service"]), "sudo systemctl restart x.service");
        assert_eq!(c(&["sudo", "sh", "-c", "echo 'ola' > /x"]), r#"sudo sh -c "echo 'ola' > /x""#);
        // Os argumentos vazios contam.
        assert_eq!(c(&["sudo", "cmd", "", "x"]), "sudo cmd '' x");
        // O que não se vê sai escapado; as letras acentuadas ficam.
        assert_eq!(c(&["sudo", "a\nb"]), r"sudo 'a\u{a}b'");
        assert_eq!(c(&["sudo", "ls", "\u{202e}hs.x"]), r"sudo ls '\u{202e}hs.x'");
        assert_eq!(c(&["sudo", "cat", "férias"]), "sudo cat 'férias'");
        // Os espaços em série não empurram o resto para fora da vista.
        assert_eq!(c(&["sudo", "sh", "-c", "ls        ; rm x"]), "sudo sh -c 'ls[8 espaços]; rm x'");
        assert_eq!(c(&["ssh", "git@github.com", "git-receive-pack 'x/y.git'"]), r#"ssh git@github.com "git-receive-pack 'x/y.git'""#);
        assert_eq!(c(&["sh", "-c", "echo '$HOME'"]), r"sh -c 'echo '\''$HOME'\'''");
        // Comprido demais: não há comando, em vez de um cortado.
        assert!(comando_de(&a(&["sudo", &"palavra ".repeat(1000)])).is_none());
    }

    #[test]
    fn codigos_do_rfc_6238() {
        let otp = |s: &[u8], a: &str| Otp { segredo: s.to_vec(), algoritmo: a.into(), digitos: 8, periodo: 30 };
        let sha1 = otp(b"12345678901234567890", "SHA1");
        let sha256 = otp(b"12345678901234567890123456789012", "SHA256");
        let sha512 = otp(b"1234567890123456789012345678901234567890123456789012345678901234", "SHA512");
        for (t, a, b, c) in [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!((codigo_otp(&sha1, t), codigo_otp(&sha256, t), codigo_otp(&sha512, t)), (a.into(), b.into(), c.into()), "{t}");
        }
    }

    #[test]
    fn otp_de_otpauth_e_de_chave() {
        let uri = "otpauth://totp/GitHub:ana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=8&algorithm=sha256&period=60";
        let o = ler_otp(uri).unwrap();
        assert_eq!(o, Otp { segredo: b"12345678901234567890".to_vec(), algoritmo: "SHA256".into(), digitos: 8, periodo: 60 });
        // Como os sites a mostram: em minúsculas e aos grupos de quatro.
        let o = ler_otp(" gezd gnbv gy3t qojq gezd gnbv gy3t qojq ").unwrap();
        assert_eq!((o.segredo.as_slice(), o.algoritmo.as_str(), o.digitos, o.periodo), (&b"12345678901234567890"[..], "SHA1", 6, 30));
        for mau in [
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1",
            "otpauth://totp/x?issuer=sem",
            "GEZDGNBV1",
            "GEZDGNBV",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=4",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5",
        ] {
            assert!(ler_otp(mau).is_err(), "{mau}");
        }
    }
}
