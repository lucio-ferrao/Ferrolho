//! A ligação ao `passkey-authenticator` (1Password): é ele que cria as passkeys e assina as
//! entradas, com o formato dos dados do autenticador e das chaves COSE.
//!
//! A aprovação acontece antes, no telemóvel; o telemóvel também escolhe a conta. Por isso cada
//! operação corre com uma [`Loja`] que só tem as passkeys em causa e com [`Aprovado`], que dá a
//! presença e a verificação do utilizador como feitas.

use async_trait::async_trait;
use passkey_authenticator::{
    Authenticator, CredentialStore, DiscoverabilitySupport, StoreInfo, UiHint, UserCheck,
    UserValidationMethod,
};
use passkey_crypto::{
    CoseKey,
    coset::{CborSerializable, Label, iana},
    rust_crypto::RustCryptoBackend,
};
use passkey_types::{
    Bytes, CredentialExtensions, Passkey,
    ctap2::{Aaguid, Ctap2Error, StatusCode, get_assertion, make_credential},
    webauthn::{
        PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, PublicKeyCredentialType,
        PublicKeyCredentialUserEntity,
    },
};

use zeroize::Zeroizing;

use crate::{Erro, de_b64, ficheiro::PasskeyGuardada};

/// ES256 (ECDSA P-256 com SHA-256), o único algoritmo do serviço.
pub const ES256: i64 = -7;


struct Loja {
    passkeys: Vec<Passkey>,
    nova: Option<Passkey>,
}

#[async_trait]
impl CredentialStore for Loja {
    type PasskeyItem = Passkey;

    async fn find_credentials(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        _user_handle: Option<&[u8]>,
    ) -> Result<Vec<Passkey>, StatusCode> {
        let encontradas: Vec<Passkey> = self
            .passkeys
            .iter()
            .filter(|p| p.rp_id == rp_id)
            .filter(|p| {
                ids.is_none_or(|ids| ids.iter().any(|d| *d.id == *p.credential_id))
            })
            .cloned()
            .collect();
        if encontradas.is_empty() {
            Err(Ctap2Error::NoCredentials.into())
        } else {
            Ok(encontradas)
        }
    }

    async fn save_credential(
        &mut self,
        cred: Passkey,
        _user: make_credential::PublicKeyCredentialUserEntity,
        _rp: make_credential::PublicKeyCredentialRpEntity,
        _options: make_credential::Options,
    ) -> Result<(), StatusCode> {
        self.nova = Some(cred);
        Ok(())
    }

    async fn update_credential(&mut self, _cred: &Passkey) -> Result<(), StatusCode> {
        // Sem contador de assinaturas, não há nada a atualizar.
        Ok(())
    }

    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: DiscoverabilitySupport::ForcedDiscoverable,
        }
    }
}

struct Aprovado;

#[async_trait]
impl UserValidationMethod for Aprovado {
    type PasskeyItem = Passkey;

    async fn check_user<'a>(
        &self,
        _hint: UiHint<'a, Passkey>,
        _presence: bool,
        _verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        Ok(UserCheck {
            presence: true,
            verification: true,
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}

/// O AAGUID do Passarchy (2addea88-2007-4b00-ada5-db7441d7e509, gerado ao acaso a 9/12/2026): vai em
/// cada passkey registada e é por ele que os sites reconhecem o autenticador. A zeros, o webauthn.io
/// dava-o como iCloud Keychain.
pub const AAGUID: [u8; 16] = [
    0x2a, 0xdd, 0xea, 0x88, 0x20, 0x07, 0x4b, 0x00, 0xad, 0xa5, 0xdb, 0x74, 0x41, 0xd7, 0xe5, 0x09,
];

fn autenticador(passkeys: Vec<Passkey>) -> Authenticator<Loja, Aprovado, RustCryptoBackend> {
    let mut a = Authenticator::new(
        Aaguid::from(AAGUID),
        Loja {
            passkeys,
            nova: None,
        },
        Aprovado,
        RustCryptoBackend,
    );
    // Sem contador: as passkeys podem voltar de uma cópia de segurança, e um contador que andasse
    // para trás faria alguns sites recusá-las.
    a.set_make_credentials_with_signature_counter(false);
    a.set_algorithms(&[iana::Algorithm::ES256])
        .expect("ES256 é suportado");
    a
}

fn erro_ctap(e: StatusCode) -> Erro {
    Erro::Invalido(format!("erro do autenticador: {e:?}"))
}

/// A passkey pronta a assinar, com a chave privada já decifrada (`cose`, em CBOR).
pub fn para_passkey(g: &PasskeyGuardada, cose: &[u8]) -> Result<Passkey, Erro> {
    Ok(Passkey {
        key: CoseKey::from_slice(cose).map_err(|_| Erro::Corrompido("chave COSE".into()))?,
        credential_id: de_b64(&g.id_credencial)?.into(),
        rp_id: g.rp_id.clone(),
        user_handle: g.utilizador.as_deref().map(de_b64).transpose()?.map(Into::into),
        username: g.nome.clone(),
        user_display_name: g.nome_visivel.clone(),
        counter: None,
        extensions: CredentialExtensions::default(),
    })
}

/// A chave privada de uma passkey em COSE (CBOR), para a cifrar.
pub fn cose(p: &Passkey) -> Result<Zeroizing<Vec<u8>>, Erro> {
    p.key
        .clone()
        .to_vec()
        .map(Zeroizing::new)
        .map_err(|_| Erro::Corrompido("chave COSE".into()))
}

pub struct Assinatura {
    pub id_credencial: Vec<u8>,
    pub dados_autenticador: Vec<u8>,
    pub assinatura: Vec<u8>,
    pub utilizador: Option<Vec<u8>>,
}

/// Assina uma entrada com `passkey`.
pub async fn assinar(passkey: Passkey, client_data_hash: &[u8]) -> Result<Assinatura, Erro> {
    let rp_id = passkey.rp_id.clone();
    let id = passkey.credential_id.clone();
    let resposta = autenticador(vec![passkey])
        .get_assertion(get_assertion::Request {
            rp_id,
            client_data_hash: client_data_hash.to_vec().into(),
            allow_list: Some(vec![PublicKeyCredentialDescriptor {
                ty: PublicKeyCredentialType::PublicKey,
                id,
                transports: None,
            }]),
            extensions: None,
            options: get_assertion::Options { up: true, uv: true },
            pin_auth: None,
            pin_protocol: None,
        })
        .await
        .map_err(erro_ctap)?;
    Ok(Assinatura {
        id_credencial: resposta
            .credential
            .map(|c| c.id.into())
            .ok_or_else(|| Erro::Invalido("resposta sem credencial".into()))?,
        dados_autenticador: resposta.auth_data.to_vec(),
        assinatura: resposta.signature.into(),
        utilizador: resposta.user.map(|u| u.id.into()),
    })
}

pub struct Utilizador {
    pub id: Vec<u8>,
    pub nome: String,
    pub nome_visivel: String,
}

pub struct Registo {
    /// A passkey nova, com a chave privada em claro: quem chama cifra-a e esquece-a.
    pub passkey: Passkey,
    pub id_credencial: Vec<u8>,
    pub dados_autenticador: Vec<u8>,
    /// O objeto de atestação "none", em CBOR, como o site o espera.
    pub objeto_atestacao: Vec<u8>,
    /// A chave pública em SubjectPublicKeyInfo (DER), como o Android a pede.
    pub chave_publica: Vec<u8>,
}

/// O objeto de atestação "none" de uns dados do autenticador, em CBOR, com as chaves de texto pela
/// ordem canónica do CTAP2: tamanho e depois ordem lexical.
pub fn objeto_atestacao_none(dados_autenticador: &[u8]) -> Vec<u8> {
    let atestacao = ciborium::Value::Map(vec![
        ("fmt".into(), "none".into()),
        ("attStmt".into(), ciborium::Value::Map(Vec::new())),
        ("authData".into(), ciborium::Value::Bytes(dados_autenticador.to_vec())),
    ]);
    let mut objeto = Vec::new();
    ciborium::into_writer(&atestacao, &mut objeto).expect("CBOR");
    objeto
}

/// O id da credencial nos dados do autenticador de um registo: depois do resumo do rp_id (32 bytes),
/// das flags (1), do contador (4) e do AAGUID (16), o tamanho em 2 bytes e o id.
pub fn id_credencial_de(dados_autenticador: &[u8]) -> Option<Vec<u8>> {
    let n = u16::from_be_bytes(dados_autenticador.get(53..55)?.try_into().ok()?) as usize;
    dados_autenticador.get(55..55 + n).map(<[u8]>::to_vec)
}

/// A chave pública da credencial nos dados do autenticador de um registo, como ponto P-256 sem
/// compressão (0x04, x e y): a chave COSE que vem a seguir ao id.
pub fn ponto_publico_de(dados_autenticador: &[u8]) -> Option<Vec<u8>> {
    let n = id_credencial_de(dados_autenticador)?.len();
    let cose: ciborium::Value = ciborium::from_reader(dados_autenticador.get(55 + n..)?).ok()?;
    let coordenada = |k: i64| {
        cose.as_map()?
            .iter()
            .find(|(c, _)| c.as_integer() == Some(k.into()))?
            .1
            .as_bytes()
            .filter(|b| b.len() == 32)
            .cloned()
    };
    let mut ponto = vec![0x04];
    ponto.extend(coordenada(-2)?);
    ponto.extend(coordenada(-3)?);
    Some(ponto)
}

/// Cria uma passkey nova.
pub async fn registar(
    rp_id: &str,
    rp_nome: Option<String>,
    utilizador: Utilizador,
    client_data_hash: &[u8],
) -> Result<Registo, Erro> {
    let mut a = autenticador(Vec::new());
    let resposta = a
        .make_credential(make_credential::Request {
            client_data_hash: client_data_hash.to_vec().into(),
            rp: make_credential::PublicKeyCredentialRpEntity {
                id: rp_id.to_string(),
                name: rp_nome,
            },
            user: PublicKeyCredentialUserEntity {
                id: Bytes::from(utilizador.id),
                display_name: utilizador.nome_visivel,
                name: utilizador.nome,
            },
            pub_key_cred_params: vec![PublicKeyCredentialParameters {
                ty: PublicKeyCredentialType::PublicKey,
                alg: iana::Algorithm::ES256,
            }],
            exclude_list: None,
            extensions: None,
            options: make_credential::Options {
                rk: true,
                up: true,
                uv: true,
            },
            pin_auth: None,
            pin_protocol: None,
        })
        .await
        .map_err(erro_ctap)?;
    let passkey = a
        .store_mut()
        .nova
        .take()
        .ok_or_else(|| Erro::Invalido("o autenticador não guardou a passkey".into()))?;

    let dados = resposta
        .auth_data
        .attested_credential_data
        .as_ref()
        .ok_or_else(|| Erro::Invalido("registo sem dados da credencial".into()))?;
    let coordenada = |rotulo: iana::Ec2KeyParameter| {
        dados
            .key
            .params
            .iter()
            .find(|(l, _)| *l == Label::Int(rotulo as i64))
            .and_then(|(_, v)| v.as_bytes().cloned())
            .filter(|b| b.len() == 32)
            .ok_or_else(|| Erro::Invalido("chave pública sem coordenadas".into()))
    };
    let mut ponto = vec![0x04];
    ponto.extend(coordenada(iana::Ec2KeyParameter::X)?);
    ponto.extend(coordenada(iana::Ec2KeyParameter::Y)?);
    let chave_publica = crate::cripto::spki(&crate::cripto::ler_ponto(&ponto)?);

    let dados_autenticador = resposta.auth_data.to_vec();
    let objeto_atestacao = objeto_atestacao_none(&dados_autenticador);

    Ok(Registo {
        id_credencial: passkey.credential_id.to_vec(),
        passkey,
        dados_autenticador,
        objeto_atestacao,
        chave_publica,
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn id_da_credencial_e_objeto_de_atestacao() {
        // resumo do rp_id, flags, contador e AAGUID; o id [1, 2, 3]; e o início de uma chave COSE
        let mut dados = vec![7u8; 32];
        dados.extend([0x45, 0, 0, 0, 0]);
        dados.extend([9u8; 16]);
        dados.extend([0, 3, 1, 2, 3, 0xa5]);
        assert_eq!(id_credencial_de(&dados), Some(vec![1, 2, 3]));
        assert_eq!(id_credencial_de(&dados[..56]), None);
        assert_eq!(id_credencial_de(&[0u8; 10]), None);

        let objeto: ciborium::Value = ciborium::from_reader(objeto_atestacao_none(&dados).as_slice()).unwrap();
        let mapa = objeto.as_map().unwrap();
        let chaves: Vec<&str> = mapa.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        assert_eq!(chaves, ["fmt", "attStmt", "authData"]);
        assert_eq!(mapa[0].1.as_text(), Some("none"));
        assert_eq!(mapa[1].1.as_map().map(Vec::len), Some(0));
        assert_eq!(mapa[2].1.as_bytes(), Some(&dados));
    }

    #[test]
    fn ponto_publico_da_chave_cose() {
        let mut dados = vec![7u8; 32];
        dados.extend([0x45, 0, 0, 0, 0]);
        dados.extend([9u8; 16]);
        dados.extend([0, 2, 1, 2]);
        let cose = ciborium::Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), ciborium::Value::Bytes(vec![0xaa; 32])),
            ((-3).into(), ciborium::Value::Bytes(vec![0xbb; 32])),
        ]);
        ciborium::into_writer(&cose, &mut dados).unwrap();
        let mut esperado = vec![0x04];
        esperado.extend([0xaa; 32]);
        esperado.extend([0xbb; 32]);
        assert_eq!(ponto_publico_de(&dados), Some(esperado));
        assert_eq!(ponto_publico_de(&dados[..60]), None);
    }
}
