//! O serviço do Passarchy: guarda as passkeys e só usa a chave de uma delas quando um telemóvel
//! registado aprova, com a impressão digital, e abre a sua cópia dessa chave.

pub mod api;
pub mod autenticador;
pub mod cripto;
pub mod ficheiro;
pub mod firebase;
pub mod https;
pub mod processos;
pub mod qr;
pub mod registos;
pub mod servico;
pub mod tls;

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

pub use servico::{Servico, iniciar};

#[derive(Debug)]
pub enum Erro {
    /// A chave não abre a cifra (cadeado ou cofre).
    ChaveErrada,
    /// O ficheiro de estado não se lê.
    Corrompido(String),
    /// Pedido mal formado.
    Invalido(String),
    /// Quem pede não pode fazer isto.
    Proibido(String),
    NaoEncontrado(String),
    /// Não há passkeys para este site.
    SemCredenciais,
    /// Há várias contas do site que servem e não se disse qual.
    VariasContas,
    /// Já existe uma passkey da lista de exclusão.
    Excluida,
    /// O pedido já não está pendente.
    Fechado(String),
    Io(std::io::Error),
}

impl fmt::Display for Erro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Erro::ChaveErrada => write!(f, "a chave não abre"),
            Erro::Corrompido(m) => write!(f, "estado corrompido: {m}"),
            Erro::Invalido(m) | Erro::Proibido(m) | Erro::NaoEncontrado(m) | Erro::Fechado(m) => {
                write!(f, "{m}")
            }
            Erro::SemCredenciais => write!(f, "não há passkeys para este site"),
            Erro::VariasContas => write!(f, "há várias contas neste site: diz qual"),
            Erro::Excluida => write!(f, "já existe uma passkey desta conta"),
            Erro::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Erro {}

impl From<std::io::Error> for Erro {
    fn from(e: std::io::Error) -> Self {
        Erro::Io(e)
    }
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn de_b64(texto: &str) -> Result<Vec<u8>, Erro> {
    URL_SAFE_NO_PAD
        .decode(texto.trim_end_matches('='))
        .map_err(|_| Erro::Invalido("base64url inválido".into()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn agora() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A pasta de configuração do Keyarchy dentro de `base` (a pasta de configuração do sistema):
/// `keyarchy`, ou `passarchy` se só essa existir (o nome antigo, de que o PAM do bloqueio do ecrã
/// ainda depende no Linux).
pub fn pasta_config(base: &std::path::Path) -> std::path::PathBuf {
    let nova = base.join("keyarchy");
    let antiga = base.join("passarchy");
    if !nova.exists() && antiga.exists() {
        antiga
    } else {
        nova
    }
}

pub fn id_novo() -> String {
    b64(&cripto::aleatorio::<9>())
}

#[cfg(test)]
mod testes_pasta {
    use super::pasta_config;

    #[test]
    fn keyarchy_ou_o_nome_antigo() {
        let base = std::env::temp_dir().join(format!("keyarchy-teste-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(pasta_config(&base), base.join("keyarchy"));
        std::fs::create_dir(base.join("passarchy")).unwrap();
        assert_eq!(pasta_config(&base), base.join("passarchy"));
        std::fs::create_dir(base.join("keyarchy")).unwrap();
        assert_eq!(pasta_config(&base), base.join("keyarchy"));
        std::fs::remove_dir_all(&base).unwrap();
    }
}
