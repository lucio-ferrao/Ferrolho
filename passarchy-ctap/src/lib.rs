//! Os comandos CTAP2 de um autenticador Passarchy, passados ao serviço: cada registo e cada
//! entrada é um pedido que espera pela aprovação num telemóvel. Serve a chave virtual do Linux
//! (por HID, que avisa o browser com KEEPALIVE enquanto espera) e o gestor de passkeys do
//! Windows (por COM). Cancelar do lado de quem pediu cancela o pedido no serviço.

use std::{future::Future, sync::Arc, time::Duration};

use ciborium::Value;
use passarchy_servico::{autenticador, b64, de_b64, tls};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::watch;


const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const RESET: u8 = 0x07;
const GET_NEXT_ASSERTION: u8 = 0x08;
const SELECTION: u8 = 0x0B;

const OK: u8 = 0x00;
const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
const CTAP1_ERR_INVALID_LENGTH: u8 = 0x03;
const CTAP2_ERR_CBOR_UNEXPECTED_TYPE: u8 = 0x11;
const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x14;
const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;
const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2D;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
const CTAP2_ERR_USER_ACTION_TIMEOUT: u8 = 0x2F;
const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
const CTAP1_ERR_OTHER: u8 = 0x7F;

const ES256: i128 = -7;

/// Os estados que [`Transacao::vivo`] recebe enquanto espera: a processar e à espera do utilizador
/// (os do KEEPALIVE do CTAPHID).
pub const A_PROCESSAR: u8 = 1;
pub const A_ESPERA: u8 = 2;
/// Quanto tempo o telemóvel tem para aprovar.
const PRAZO_MS: u64 = 120_000;
/// Cada pergunta ao serviço pelo resultado espera no máximo isto.
const ESPERA_MS: u64 = 20_000;

type Resultado = Result<Option<Value>, u8>;

/// O que um registo precisa, lido do CBOR (a chave virtual) ou já lido pelo Windows.
pub struct Registo<'a> {
    pub client_data_hash: &'a [u8],
    pub rp_id: &'a str,
    pub rp_nome: Option<&'a str>,
    pub utilizador_id: &'a [u8],
    pub utilizador_nome: &'a str,
    pub utilizador_visivel: &'a str,
    /// Se o site aceita ES256, o único algoritmo do serviço.
    pub es256: bool,
    /// As credenciais que o site já tem (base64url).
    pub excluir: Vec<String>,
}

/// O que uma entrada precisa.
pub struct Entrada<'a> {
    pub rp_id: &'a str,
    pub client_data_hash: &'a [u8],
    /// As credenciais aceites (base64url); vazia, qualquer uma do site.
    pub lista: Vec<String>,
    /// Com presença do utilizador (aprovada no telemóvel) ou silenciosa.
    pub presenca: bool,
}

/// A resposta de uma entrada.
pub struct Assercao {
    pub id_credencial: Vec<u8>,
    pub dados: Vec<u8>,
    /// Vazia na entrada silenciosa.
    pub assinatura: Vec<u8>,
    pub utilizador: Option<Vec<u8>>,
}

/// Um comando CBOR de quem pede (o browser, o Windows), a correr até ter resposta.
pub struct Transacao {
    pub servico: Arc<tls::Cliente>,
    /// Chamado a cada 100 ms enquanto se espera, com o estado: no HID é o KEEPALIVE ao browser.
    pub vivo: Box<dyn Fn(u8) + Send + Sync>,
    pub cancelar: watch::Receiver<bool>,
    /// O tamanho máximo de uma mensagem, que o getInfo anuncia.
    pub maximo: usize,
}

impl Transacao {
    /// Executa o comando (o primeiro byte) e devolve a resposta: o estado e o CBOR.
    pub async fn executar(&mut self, pedido: &[u8]) -> Vec<u8> {
        let Some((&comando, cbor)) = pedido.split_first() else {
            return vec![CTAP1_ERR_INVALID_LENGTH];
        };
        let r = match comando {
            GET_INFO => Ok(Some(info(self.maximo))),
            MAKE_CREDENTIAL => self.registar(cbor).await,
            GET_ASSERTION => self.entrar(cbor).await,
            SELECTION => Ok(None),
            // Cada entrada devolve uma só conta: a que se escolhe no telemóvel.
            GET_NEXT_ASSERTION => Err(CTAP2_ERR_NOT_ALLOWED),
            // As passkeys vivem no serviço; daqui não se apagam.
            RESET => Err(CTAP2_ERR_OPERATION_DENIED),
            _ => Err(CTAP1_ERR_INVALID_COMMAND),
        };
        match r {
            Ok(Some(v)) => {
                let mut b = vec![OK];
                ciborium::into_writer(&v, &mut b).expect("CBOR");
                b
            }
            Ok(None) => vec![OK],
            Err(codigo) => vec![codigo],
        }
    }

    async fn registar(&mut self, cbor: &[u8]) -> Resultado {
        let m = ler(cbor)?;
        sem_pin(&m, 8)?;
        let rp = mapa(n_(&m, 2))?;
        let u = mapa(n_(&m, 3))?;
        let parametros = n_(&m, 4)
            .ok_or(CTAP2_ERR_MISSING_PARAMETER)?
            .as_array()
            .ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)?;
        let es256 = parametros.iter().filter_map(Value::as_map).any(|p| {
            t_(p, "type").and_then(Value::as_text) == Some("public-key")
                && t_(p, "alg").and_then(Value::as_integer).map(i128::from) == Some(ES256)
        });
        let dados = self
            .registar_com(Registo {
                client_data_hash: bytes(n_(&m, 1))?,
                rp_id: texto(t_(rp, "id"))?,
                rp_nome: t_(rp, "name").and_then(Value::as_text),
                utilizador_id: bytes(t_(u, "id"))?,
                utilizador_nome: t_(u, "name").and_then(Value::as_text).unwrap_or_default(),
                utilizador_visivel: t_(u, "displayName").and_then(Value::as_text).unwrap_or_default(),
                es256,
                excluir: ids(n_(&m, 5))?,
            })
            .await?;
        Ok(Some(Value::Map(vec![
            (n(1), "none".into()),
            (n(2), Value::Bytes(dados)),
            (n(3), Value::Map(Vec::new())),
        ])))
    }

    /// Um registo aprovado no telemóvel; devolve os dados do autenticador (com a credencial nova).
    pub async fn registar_com(&mut self, r: Registo<'_>) -> Result<Vec<u8>, u8> {
        if !r.es256 {
            return Err(CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        eprintln!("registo em {} ({}): a pedir aprovação", r.rp_id, r.utilizador_nome);
        let id = self
            .criar_pedido(
                "/pedidos/registar",
                json!({
                    "rp_id": r.rp_id,
                    "rp_nome": r.rp_nome,
                    "utilizador": {
                        "id": b64(r.utilizador_id),
                        "nome": r.utilizador_nome,
                        "nome_visivel": r.utilizador_visivel,
                    },
                    "client_data_hash": b64(r.client_data_hash),
                    "excluir": r.excluir,
                    "algoritmos": [-7],
                    "prazo_ms": PRAZO_MS,
                }),
            )
            .await?;
        let resultado = self.esperar_resultado(&id).await?;
        eprintln!("registo em {}: aprovado", r.rp_id);
        campo_b64(&resultado, "dados_autenticador")
    }

    async fn entrar(&mut self, cbor: &[u8]) -> Resultado {
        let m = ler(cbor)?;
        sem_pin(&m, 6)?;
        let opcoes = match n_(&m, 5) {
            Some(v) => v.as_map().ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)?.as_slice(),
            None => &[],
        };
        let a = self
            .entrar_com(Entrada {
                rp_id: texto(n_(&m, 1))?,
                client_data_hash: bytes(n_(&m, 2))?,
                lista: ids(n_(&m, 3))?,
                presenca: t_(opcoes, "up").and_then(Value::as_bool).unwrap_or(true),
            })
            .await?;
        // A entrada silenciosa leva a assinatura vazia (ver `silenciosa`).
        let mut resposta = vec![
            (n(1), credencial(a.id_credencial)),
            (n(2), Value::Bytes(a.dados)),
            (n(3), Value::Bytes(a.assinatura)),
        ];
        if let Some(u) = a.utilizador {
            resposta.push((n(4), Value::Map(vec![("id".into(), Value::Bytes(u))])));
        }
        Ok(Some(Value::Map(resposta)))
    }

    /// Uma entrada: aprovada no telemóvel, ou silenciosa (sem presença do utilizador).
    pub async fn entrar_com(&mut self, e: Entrada<'_>) -> Result<Assercao, u8> {
        if !e.presenca {
            return self.silenciosa(e.rp_id, &e.lista).await;
        }
        eprintln!("entrada em {}: a pedir aprovação", e.rp_id);
        let id = self
            .criar_pedido(
                "/pedidos/entrar",
                json!({
                    "rp_id": e.rp_id,
                    "client_data_hash": b64(e.client_data_hash),
                    "lista_permitida": e.lista,
                    "prazo_ms": PRAZO_MS,
                }),
            )
            .await?;
        let r = self.esperar_resultado(&id).await?;
        eprintln!("entrada em {}: aprovada", e.rp_id);
        Ok(Assercao {
            id_credencial: campo_b64(&r, "id_credencial")?,
            dados: campo_b64(&r, "dados_autenticador")?,
            assinatura: campo_b64(&r, "assinatura")?,
            utilizador: match r["utilizador"].as_str() {
                Some(u) => Some(de_b64(u).map_err(|_| CTAP1_ERR_OTHER)?),
                None => None,
            },
        })
    }

    /// Uma entrada sem presença do utilizador: o Firefox e o Chrome usam-na para saber, sem
    /// incomodar ninguém, que credenciais da lista a chave conhece. A lista das passkeys está em
    /// claro no serviço e chega para responder; a assinatura, essa, só com o telemóvel. A resposta
    /// vai por isso sem assinatura, e nunca chega ao site: o browser só a usa para escolher a
    /// credencial do pedido verdadeiro.
    async fn silenciosa(&mut self, rp_id: &str, lista: &[String]) -> Result<Assercao, u8> {
        let servico = self.servico.clone();
        let (codigo, r) = self
            .esperar(A_PROCESSAR, async move { servico.pedir("GET", "/passkeys", None).await })
            .await?
            .map_err(|e| falha(&format!("serviço: {e}")))?;
        if !(200..300).contains(&codigo) {
            return Err(falha(&format!("passkeys: {codigo} {r}")));
        }
        let id = r
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["rp_id"].as_str() == Some(rp_id))
            .filter_map(|p| p["id_credencial"].as_str())
            .find(|id| lista.is_empty() || lista.iter().any(|l| l == id))
            .ok_or(CTAP2_ERR_NO_CREDENTIALS)?;
        let mut dados = Sha256::digest(rp_id.as_bytes()).to_vec();
        dados.push(0); // sem presença nem verificação do utilizador
        dados.extend(0u32.to_be_bytes());
        Ok(Assercao {
            id_credencial: de_b64(id).map_err(|_| CTAP1_ERR_OTHER)?,
            dados,
            assinatura: Vec::new(),
            utilizador: None,
        })
    }

    /// Cria o pedido no serviço e devolve o id.
    async fn criar_pedido(&mut self, caminho: &str, corpo: serde_json::Value) -> Result<String, u8> {
        let servico = self.servico.clone();
        let caminho = caminho.to_string();
        let (codigo, r) = self
            .esperar(A_PROCESSAR, async move { servico.pedir("POST", &caminho, Some(corpo)).await })
            .await?
            .map_err(|e| falha(&format!("serviço: {e}")))?;
        match (codigo, r["erro"].as_str()) {
            (200..300, _) => r["pedido"].as_str().map(str::to_string).ok_or(CTAP1_ERR_OTHER),
            (_, Some("sem-credenciais")) => {
                eprintln!("sem passkeys para este site");
                Err(CTAP2_ERR_NO_CREDENTIALS)
            }
            (_, Some("excluida")) => {
                eprintln!("já há uma passkey desta conta neste site");
                Err(CTAP2_ERR_CREDENTIAL_EXCLUDED)
            }
            _ => Err(falha(&format!("o serviço recusou ({codigo}): {}", r["mensagem"]))),
        }
    }

    /// Espera que o telemóvel aprove ou recuse; se o browser cancelar, cancela o pedido.
    async fn esperar_resultado(&mut self, id: &str) -> Result<serde_json::Value, u8> {
        loop {
            let servico = self.servico.clone();
            let caminho = format!("/pedidos/{id}/resultado?espera_ms={ESPERA_MS}");
            let r = match self
                .esperar(A_ESPERA, async move { servico.pedir("GET", &caminho, None).await })
                .await
            {
                Ok(r) => r,
                Err(codigo) => {
                    eprintln!("o browser cancelou: a cancelar o pedido {id}");
                    let servico = self.servico.clone();
                    let caminho = format!("/pedidos/{id}");
                    tokio::spawn(async move { servico.pedir("DELETE", &caminho, None).await });
                    return Err(codigo);
                }
            };
            let (codigo, r) = r.map_err(|e| falha(&format!("serviço: {e}")))?;
            if !(200..300).contains(&codigo) {
                return Err(falha(&format!("resultado: {codigo} {r}")));
            }
            match r["situacao"].as_str() {
                Some("pendente") => continue,
                Some("aprovado") => return Ok(r["resultado"].clone()),
                Some("recusado") => {
                    eprintln!("recusado no telemóvel");
                    return Err(CTAP2_ERR_OPERATION_DENIED);
                }
                Some("expirado") => {
                    eprintln!("ninguém aprovou a tempo");
                    return Err(CTAP2_ERR_USER_ACTION_TIMEOUT);
                }
                Some("cancelado") => return Err(CTAP2_ERR_KEEPALIVE_CANCEL),
                _ => return Err(falha(&format!("pedido {id}: {r}"))),
            }
        }
    }

    /// Corre `f` a dar sinal de vida a cada 100 ms; cancelar interrompe.
    async fn esperar<F: Future>(&mut self, estado: u8, f: F) -> Result<F::Output, u8> {
        tokio::pin!(f);
        let mut tique = tokio::time::interval(Duration::from_millis(100));
        let (vivo, cancelar) = (&self.vivo, &mut self.cancelar);
        loop {
            tokio::select! {
                r = &mut f => return Ok(r),
                _ = tique.tick() => vivo(estado),
                _ = cancelar.changed() => return Err(CTAP2_ERR_KEEPALIVE_CANCEL),
            }
        }
    }
}

/// O que a chave sabe fazer. A verificação do utilizador (`uv`) é o dedo no telemóvel; não há PIN.
/// O AAGUID é o mesmo que o serviço põe nas passkeys.
pub fn info(maximo: usize) -> Value {
    Value::Map(vec![
        (n(1), Value::Array(vec!["FIDO_2_0".into()])),
        (n(3), Value::Bytes(autenticador::AAGUID.to_vec())),
        (
            n(4),
            Value::Map(vec![
                ("rk".into(), true.into()),
                ("up".into(), true.into()),
                ("uv".into(), true.into()),
                ("plat".into(), false.into()),
            ]),
        ),
        (n(5), n(maximo as i64)),
    ])
}

fn falha(texto: &str) -> u8 {
    eprintln!("{texto}");
    CTAP1_ERR_OTHER
}

fn n(i: i64) -> Value {
    Value::Integer(i.into())
}

fn credencial(id: Vec<u8>) -> Value {
    Value::Map(vec![
        ("id".into(), Value::Bytes(id)),
        ("type".into(), "public-key".into()),
    ])
}

fn ler(cbor: &[u8]) -> Result<Vec<(Value, Value)>, u8> {
    match ciborium::from_reader::<Value, _>(cbor) {
        Ok(Value::Map(m)) => Ok(m),
        Ok(_) => Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE),
        Err(_) => Err(CTAP2_ERR_INVALID_CBOR),
    }
}

/// O campo de chave inteira `chave` de um mapa CTAP2.
fn n_(m: &[(Value, Value)], chave: i64) -> Option<&Value> {
    m.iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(chave.into()))
        .map(|(_, v)| v)
}

/// O campo de chave de texto `chave`.
fn t_<'a>(m: &'a [(Value, Value)], chave: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k.as_text() == Some(chave)).map(|(_, v)| v)
}

fn bytes(v: Option<&Value>) -> Result<&[u8], u8> {
    v.ok_or(CTAP2_ERR_MISSING_PARAMETER)?
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
}

fn texto(v: Option<&Value>) -> Result<&str, u8> {
    v.ok_or(CTAP2_ERR_MISSING_PARAMETER)?
        .as_text()
        .ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
}

fn mapa(v: Option<&Value>) -> Result<&[(Value, Value)], u8> {
    v.ok_or(CTAP2_ERR_MISSING_PARAMETER)?
        .as_map()
        .map(Vec::as_slice)
        .ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
}

/// Os ids (em base64url) de uma lista de descritores de credenciais.
fn ids(v: Option<&Value>) -> Result<Vec<String>, u8> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let lista = v.as_array().ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)?;
    lista
        .iter()
        .map(|d| d.as_map().ok_or(CTAP2_ERR_CBOR_UNEXPECTED_TYPE))
        .filter(|d| {
            d.as_ref().map_or(true, |d| {
                t_(d, "type").and_then(Value::as_text) == Some("public-key")
            })
        })
        .map(|d| Ok(b64(bytes(t_(d?, "id"))?)))
        .collect()
}

/// Esta chave não tem PIN. O Chrome manda um pinAuth vazio para o utilizador escolher a chave
/// quando há várias, e espera esta resposta.
fn sem_pin(m: &[(Value, Value)], chave: i64) -> Result<(), u8> {
    match n_(m, chave) {
        Some(_) => Err(CTAP2_ERR_PIN_NOT_SET),
        None => Ok(()),
    }
}

fn campo_b64(r: &serde_json::Value, nome: &str) -> Result<Vec<u8>, u8> {
    r[nome]
        .as_str()
        .and_then(|t| de_b64(t).ok())
        .ok_or_else(|| falha(&format!("resultado sem {nome}")))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn info_em_cbor_canonico() {
        let mut b = Vec::new();
        ciborium::into_writer(&info(1200), &mut b).unwrap();
        // Mapa de 4, chave 1 com ["FIDO_2_0"], chave 3 com 16 bytes.
        assert_eq!(&b[..4], &[0xA4, 0x01, 0x81, 0x68]);
        assert_eq!(&b[4..12], b"FIDO_2_0");
        assert_eq!(&b[12..14], &[0x03, 0x50]);
    }

    #[test]
    fn lista_de_credenciais() {
        let v = Value::Array(vec![
            credencial(vec![1, 2, 3]),
            Value::Map(vec![
                ("id".into(), Value::Bytes(vec![9])),
                ("type".into(), "outra".into()),
            ]),
        ]);
        assert_eq!(ids(Some(&v)).unwrap(), vec![b64(&[1, 2, 3])]);
        assert_eq!(ids(None).unwrap(), Vec::<String>::new());
        assert_eq!(ids(Some(&n(1))), Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE));
    }
}
