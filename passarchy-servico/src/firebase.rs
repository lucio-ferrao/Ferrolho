//! Os avisos aos telemóveis pelo Firebase Cloud Messaging (API HTTP v1), com a conta de serviço
//! do projeto Firebase.
//!
//! Cada aviso é uma mensagem só de dados, de prioridade alta, com o tipo e o identificador do
//! pedido: nada do site nem da conta passa pela Google. A app vai buscar os detalhes ao serviço e
//! mostra sempre uma notificação.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{net::TcpStream, sync::Mutex};

use crate::{
    Erro, agora, b64,
    registos::Registos,
    servico::{Avisador, Aviso},
};

const ESCOPO: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// O ficheiro JSON da conta de serviço (Definições do projeto → Contas de serviço).
#[derive(Deserialize)]
struct Conta {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

pub struct Firebase {
    projeto: String,
    email: String,
    uri_token: String,
    chave: RsaKeyPair,
    tls: Arc<ClientConfig>,
    acesso: Mutex<Option<(String, Instant)>>,
    registos: Arc<Registos>,
}

fn erro(e: impl std::fmt::Display) -> Erro {
    Erro::Invalido(format!("Firebase: {e}"))
}

impl Firebase {
    pub fn ler(caminho: &Path, registos: Arc<Registos>) -> Result<Arc<Self>, Erro> {
        let conta: Conta = serde_json::from_slice(&std::fs::read(caminho)?)
            .map_err(|_| erro("ficheiro da conta de serviço ilegível"))?;
        let chave = match PrivateKeyDer::from_pem_slice(conta.private_key.as_bytes()) {
            Ok(PrivateKeyDer::Pkcs8(k)) => RsaKeyPair::from_pkcs8(k.secret_pkcs8_der())
                .map_err(|_| erro("chave RSA da conta de serviço inválida"))?,
            _ => return Err(erro("a conta de serviço não tem uma chave PKCS#8")),
        };
        let raizes = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(erro)?
            .with_root_certificates(raizes)
            .with_no_client_auth();
        Ok(Arc::new(Firebase {
            projeto: conta.project_id,
            email: conta.client_email,
            uri_token: conta.token_uri,
            chave,
            tls: Arc::new(tls),
            acesso: Mutex::new(None),
            registos,
        }))
    }

    /// O JWT que troca pela chave de acesso (OAuth 2.0, concessão de conta de serviço).
    fn jwt(&self, agora: u64) -> Result<String, Erro> {
        let cabecalho = b64(json!({ "alg": "RS256", "typ": "JWT" }).to_string().as_bytes());
        let corpo = b64(json!({
            "iss": self.email,
            "scope": ESCOPO,
            "aud": self.uri_token,
            "iat": agora,
            "exp": agora + 3600,
        })
        .to_string()
        .as_bytes());
        let assinado = format!("{cabecalho}.{corpo}");
        let mut assinatura = vec![0u8; self.chave.public().modulus_len()];
        self.chave
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), assinado.as_bytes(), &mut assinatura)
            .map_err(|_| erro("não consegui assinar o JWT"))?;
        Ok(format!("{assinado}.{}", b64(&assinatura)))
    }

    async fn acesso(&self) -> Result<String, Erro> {
        let mut guardado = self.acesso.lock().await;
        if let Some((token, validade)) = guardado.as_ref()
            && Instant::now() < *validade
        {
            return Ok(token.clone());
        }
        let corpo = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
            self.jwt(agora())?
        );
        let (codigo, resposta) = self
            .https(&self.uri_token, "application/x-www-form-urlencoded", None, corpo)
            .await?;
        if codigo != 200 {
            return Err(erro(format!("a Google recusou a conta de serviço ({codigo})")));
        }
        let token = resposta["access_token"]
            .as_str()
            .ok_or_else(|| erro("resposta sem access_token"))?
            .to_string();
        let segundos = resposta["expires_in"].as_u64().unwrap_or(3600);
        // Renova um minuto antes de acabar.
        *guardado = Some((
            token.clone(),
            Instant::now() + Duration::from_secs(segundos.saturating_sub(60)),
        ));
        Ok(token)
    }

    async fn enviar(&self, token: &str, aviso: &Aviso) -> Result<(), Erro> {
        // Um pedido expira em 5 minutos, no máximo, e um fechado fica 5 minutos à vista: depois
        // disso a app já não o vai buscar.
        let (dados, validade) = match aviso {
            Aviso::Pedido(id) => (json!({ "tipo": "pedido", "id": id }), "300s"),
            Aviso::Entrada(id) => (json!({ "tipo": "entrada", "id": id }), "300s"),
        };
        let mensagem = json!({
            "message": {
                "token": token,
                "data": dados,
                "android": { "priority": "HIGH", "ttl": validade },
            }
        });
        let acesso = self.acesso().await?;
        let url = format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            self.projeto
        );
        let (codigo, resposta) = self
            .https(&url, "application/json", Some(&acesso), mensagem.to_string())
            .await?;
        if codigo != 200 {
            let estado = resposta["error"]["status"].as_str().unwrap_or("?");
            return Err(erro(format!("envio recusado ({codigo} {estado})")));
        }
        Ok(())
    }

    /// Um POST por HTTPS, validado pelas autoridades de certificação públicas.
    async fn https(
        &self,
        url: &str,
        tipo: &str,
        portador: Option<&str>,
        corpo: String,
    ) -> Result<(u16, Value), Erro> {
        let uri: hyper::Uri = url.parse().map_err(erro)?;
        let anfitriao = uri.host().ok_or_else(|| erro("URL sem anfitrião"))?.to_string();
        let tcp = TcpStream::connect((anfitriao.as_str(), 443)).await?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(ServerName::try_from(anfitriao.clone()).map_err(erro)?, tcp)
            .await?;
        let (mut envio, ligacao) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(erro)?;
        tokio::spawn(ligacao);
        let mut pedido = Request::post(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
            .header("host", &anfitriao)
            .header("content-type", tipo);
        if let Some(t) = portador {
            pedido = pedido.header("authorization", format!("Bearer {t}"));
        }
        let resposta = envio
            .send_request(pedido.body(Full::new(bytes::Bytes::from(corpo))).map_err(erro)?)
            .await
            .map_err(erro)?;
        let codigo = resposta.status().as_u16();
        let bytes = resposta.into_body().collect().await.map_err(erro)?.to_bytes();
        Ok((codigo, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
    }
}

/// O [`Avisador`] que manda pelo Firebase, sem fazer esperar o pedido.
pub struct AvisadorFirebase(pub Arc<Firebase>);

impl Avisador for AvisadorFirebase {
    fn avisar(&self, tokens: Vec<String>, aviso: Aviso) {
        let firebase = self.0.clone();
        tokio::spawn(async move {
            let mut enviados = 0;
            for token in &tokens {
                match firebase.enviar(token, &aviso).await {
                    Ok(()) => enviados += 1,
                    Err(e) => firebase.registos.escrever(format!("aviso {aviso:?}: {e}")),
                }
            }
            firebase.registos.escrever(format!(
                "aviso {aviso:?} enviado a {enviados} de {} telemóveis",
                tokens.len()
            ));
        });
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::de_b64;
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    use ring::signature::KeyPair;

    #[test]
    fn jwt_assinado_com_a_conta() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/dados");
        let conta = dir.join("conta-de-servico-teste.json");
        let f = Firebase::ler(&conta, Arc::new(Registos::default())).unwrap();
        let jwt = f.jwt(1_000).unwrap();
        let partes: Vec<&str> = jwt.split('.').collect();
        assert_eq!(partes.len(), 3);
        let corpo: Value = serde_json::from_slice(&de_b64(partes[1]).unwrap()).unwrap();
        assert_eq!(corpo["iss"], "teste@passarchy-teste.iam.gserviceaccount.com");
        assert_eq!(corpo["aud"], "https://oauth2.googleapis.com/token");
        assert_eq!(corpo["exp"], 4_600);
        let publica = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, f.chave.public_key().as_ref());
        publica
            .verify(
                format!("{}.{}", partes[0], partes[1]).as_bytes(),
                &de_b64(partes[2]).unwrap(),
            )
            .expect("assinatura RS256");
    }
}
