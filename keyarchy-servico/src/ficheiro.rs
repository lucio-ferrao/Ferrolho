//! O estado guardado: um só ficheiro JSON, `passarchy.json`, gravado de forma atómica. É também a
//! cópia de segurança.
//!
//! A lista de passkeys (site, conta, nomes) e a de aparelhos ficam em claro, para estarem sempre
//! disponíveis. Cifradas ficam só as chaves privadas: cada passkey tem a sua chave, e dessa chave
//! há uma cópia por telemóvel (que só esse telemóvel abre, com a impressão digital) e uma para a
//! chave mestra. A chave mestra é um par P-256: a metade pública tranca as passkeys novas sem abrir
//! nada; da metade privada há uma cópia por telemóvel e uma para o código de recuperação, e só se
//! abre para registar ou revogar telemóveis.
//!
//! Cada cópia e cada chave cifrada estão presas, pelos dados autenticados da cifra, ao site, à
//! conta e ao destino que a lista lhes dá: se alguém mexer na lista, a cópia deixa de abrir.
//!
//! A identidade TLS do serviço fica à parte, em `identidade.json`, só no Zero: o estado é a cópia
//! de segurança, e com a chave TLS quem a tivesse fazia-se passar pelo serviço.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde::{Deserialize, Serialize};

use crate::Erro;

pub const NOME: &str = "passarchy.json";
pub const NOME_IDENTIDADE: &str = "identidade.json";
pub const NOME_HISTORICO: &str = "historico.json";
/// O histórico guarda as últimas entradas, não mais.
pub const MAXIMO_HISTORICO: usize = 1000;
/// O 4 tirou a identidade TLS do estado (o 3 levava-a): ver `passarchy-servico identidade-nova`.
pub const FORMATO: u32 = 4;

#[derive(Serialize, Deserialize, Clone)]
pub struct Ficheiro {
    pub formato: u32,
    /// Sobe a cada gravação; serve para a cópia de segurança saber se está atrasada.
    pub versao: u64,
    pub aparelhos: Vec<Aparelho>,
    pub passkeys: Vec<PasskeyGuardada>,
    #[serde(default)]
    pub palavras_passe: Vec<PalavraPasseGuardada>,
    /// Metade pública da chave mestra (SEC1, base64url).
    pub mestra: String,
    /// Cópias da metade privada da chave mestra: uma por telemóvel e uma para o código.
    pub copias_mestra: Vec<Copia>,
    /// Metade pública do código de recuperação (SEC1, base64url).
    pub recuperacao: String,
    /// Chave pública da identidade TLS de recuperação, também derivada do código (SEC1,
    /// base64url): o serviço aceita-a no TLS sem convite, só para registar um telemóvel.
    pub recuperacao_tls: String,
    /// O token do Firebase de cada telemóvel, por id de aparelho.
    #[serde(default)]
    pub avisos: BTreeMap<String, String>,
}

/// O certificado e a chave TLS do serviço, em PEM.
#[derive(Serialize, Deserialize, Clone)]
pub struct Identidade {
    pub certificado: String,
    pub chave: String,
}

/// Uma cópia de uma chave (32 bytes), cifrada com o resultado de um acordo ECDH entre uma chave
/// efémera, esquecida logo a seguir, e a metade pública do destino.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Copia {
    pub destino: Destino,
    /// Metade pública efémera, SEC1 (base64url).
    pub efemera: String,
    /// A chave cifrada (base64url).
    pub embrulho: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "tipo", rename_all = "lowercase")]
pub enum Destino {
    /// Abre-a a chave de desbloqueio deste telemóvel.
    Telemovel { aparelho: String },
    /// Abre-a a chave mestra.
    Mestra,
    /// Abre-a o código de recuperação.
    Recuperacao,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Aparelho {
    pub id: String,
    pub nome: String,
    pub tipo: TipoAparelho,
    /// SHA-256 do certificado TLS do aparelho, em hexadecimal.
    pub impressao: String,
    /// Telemóveis: a chave pública com que assinam as aprovações (SEC1, base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chave_aprovacao: Option<String>,
    /// Telemóveis: a metade pública do acordo que abre as suas cópias (SEC1, base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chave_desbloqueio: Option<String>,
    /// Telemóveis: a chave pública para a qual o histórico é selado (SEC1, base64url). Fica com
    /// o histórico a partir do momento em que a regista.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chave_historico: Option<String>,
    pub registado: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum TipoAparelho {
    Pc,
    Telemovel,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PasskeyGuardada {
    pub id_credencial: String,
    pub rp_id: String,
    pub utilizador: Option<String>,
    pub nome: Option<String>,
    pub nome_visivel: Option<String>,
    pub criada: u64,
    /// A chave privada em COSE (CBOR), cifrada com a chave desta passkey (base64url).
    pub chave: String,
    /// As cópias da chave desta passkey.
    pub copias: Vec<Copia>,
}

/// Uma palavra-passe: em claro só o site, a conta e as datas; a palavra-passe vai cifrada com a
/// chave desta entrada, que tem cópias como a de uma passkey.
#[derive(Serialize, Deserialize, Clone)]
pub struct PalavraPasseGuardada {
    pub id: String,
    /// O site, como o browser o diz: `https://anfitriao[:porta]`.
    pub site: String,
    /// A conta (pode ser vazia).
    pub utilizador: String,
    pub criada: u64,
    pub alterada: u64,
    /// A palavra-passe cifrada com a chave desta entrada (base64url).
    pub segredo: String,
    /// As cópias da chave desta entrada.
    pub copias: Vec<Copia>,
    /// O segredo do OTP (TOTP) desta entrada, cifrado com a chave dela, como a palavra-passe. O
    /// serviço calcula o código quando um preenchimento é aprovado, e só o código sai daqui.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    /// O gesto de entrar aprendido no browser. Não é segredo: fica fora da cifra, e o browser
    /// muda-o sem aprovação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gesto: Option<Gesto>,
}

/// O gesto de entrar num site, aprendido quando se entra à mão: o botão em que se carregou, ou o
/// Enter. A extensão repete-o depois de preencher.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Gesto {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enter: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub botao: Option<Botao>,
}

/// O botão, do mais firme para o mais fraco: o id (se não for gerado), o nome, o texto e o rótulo.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Botao {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub nome: String,
    #[serde(default)]
    pub texto: String,
    #[serde(default)]
    pub rotulo: String,
}

impl Gesto {
    /// Um só gesto (o Enter, ou um botão com alguma coisa por onde o encontrar), e curto.
    pub fn valido(&self) -> bool {
        match &self.botao {
            None => self.enter,
            Some(b) => {
                let campos = [&b.id, &b.nome, &b.texto, &b.rotulo];
                !self.enter && campos.iter().any(|c| !c.is_empty()) && campos.iter().all(|c| c.len() <= 200)
            }
        }
    }
}

pub fn caminho(dir: &Path) -> PathBuf {
    dir.join(NOME)
}

impl Ficheiro {
    pub fn ler(dir: &Path) -> Result<Self, Erro> {
        Self::de_json(&fs::read(caminho(dir))?)
    }

    pub fn de_json(bytes: &[u8]) -> Result<Self, Erro> {
        let f: Ficheiro =
            serde_json::from_slice(bytes).map_err(|e| Erro::Corrompido(e.to_string()))?;
        if f.formato == 3 {
            return Err(Erro::Corrompido(
                "estado do formato 3, com a identidade TLS dentro: corre `passarchy-servico identidade-nova`".into(),
            ));
        }
        if f.formato != FORMATO {
            return Err(Erro::Corrompido(format!("formato {} desconhecido", f.formato)));
        }
        Ok(f)
    }

    pub fn novo(mestra: String, recuperacao: String, recuperacao_tls: String) -> Self {
        Ficheiro {
            formato: FORMATO,
            versao: 0,
            aparelhos: Vec::new(),
            passkeys: Vec::new(),
            palavras_passe: Vec::new(),
            mestra,
            copias_mestra: Vec::new(),
            recuperacao,
            recuperacao_tls,
            avisos: BTreeMap::new(),
        }
    }

    /// Grava num ficheiro novo e troca-o pelo antigo, para nunca ficar meio escrito. Só o dono
    /// o lê.
    pub fn gravar(&self, dir: &Path) -> Result<(), Erro> {
        gravar_atomico(dir, NOME, &serde_json::to_vec_pretty(self).expect("serializar o estado"))
    }
}

/// O histórico dos pedidos, à parte do estado. Cada entrada está selada para cada telemóvel que
/// tinha chave de histórico quando ela foi escrita; em claro só fica o id.
#[derive(Serialize, Deserialize, Default)]
pub struct Historico {
    pub entradas: Vec<EntradaHistorico>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct EntradaHistorico {
    pub id: String,
    pub copias: Vec<CopiaHistorico>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CopiaHistorico {
    pub aparelho: String,
    #[serde(flatten)]
    pub selado: crate::cripto::Selado,
}

impl Historico {
    /// O histórico gravado; vazio se ainda não houver.
    pub fn ler(dir: &Path) -> Result<Self, Erro> {
        match fs::read(dir.join(NOME_HISTORICO)) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| Erro::Corrompido(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Historico::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn gravar(&self, dir: &Path) -> Result<(), Erro> {
        gravar_atomico(dir, NOME_HISTORICO, &serde_json::to_vec(self).expect("serializar o histórico"))
    }
}

impl Identidade {
    pub fn ler(dir: &Path) -> Result<Self, Erro> {
        let bytes = fs::read(dir.join(NOME_IDENTIDADE))?;
        serde_json::from_slice(&bytes).map_err(|e| Erro::Corrompido(e.to_string()))
    }

    pub fn gravar(&self, dir: &Path) -> Result<(), Erro> {
        gravar_atomico(dir, NOME_IDENTIDADE, &serde_json::to_vec_pretty(self).expect("serializar a identidade"))
    }
}

/// Escreve `nome` em `dir` num ficheiro novo (0600, criado de raiz) e troca-o pelo antigo.
fn gravar_atomico(dir: &Path, nome: &str, conteudo: &[u8]) -> Result<(), Erro> {
    let final_ = dir.join(nome);
    let novo = dir.join(format!("{nome}.novo"));
    // Um `.novo` deixado por uma gravação interrompida podia ter outras permissões.
    let _ = fs::remove_file(&novo);
    let mut opcoes = fs::OpenOptions::new();
    opcoes.write(true).create_new(true);
    // No Windows, a pasta do perfil já só é do utilizador.
    #[cfg(unix)]
    opcoes.mode(0o600);
    let mut f = opcoes.open(&novo)?;
    f.write_all(conteudo)?;
    f.sync_all()?;
    fs::rename(&novo, &final_)?;
    // Só no Unix uma pasta se abre como ficheiro, para gravar a mudança de nome.
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
