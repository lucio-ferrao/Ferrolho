//! TLS 1.3 com autenticação mútua por impressão do certificado, sem autoridade de certificação:
//! o serviço só aceita certificados cujo SHA-256 está na lista de ligações (ou a identidade de
//! recuperação, reconhecida pela chave pública, que só tem quem tem o código), e os aparelhos só
//! aceitam o certificado do serviço cuja impressão guardaram.

use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, ring},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use crate::{Erro, ficheiro::Identidade};

/// O nome no certificado do serviço; os aparelhos validam pela impressão, não pelo nome.
pub const NOME_SERVIDOR: &str = "passarchy";

/// Quem pode ligar: as impressões dos aparelhos e a chave pública (SPKI) da identidade de
/// recuperação.
#[derive(Default, Debug)]
pub struct Acessos {
    pub impressoes: HashSet<[u8; 32]>,
    pub recuperacao: Option<Vec<u8>>,
}

pub type Permitidas = Arc<RwLock<Acessos>>;

/// Quem está do outro lado da ligação, posto em cada pedido: a impressão do certificado e se é a
/// identidade de recuperação.
#[derive(Clone, Copy, Debug)]
pub struct Chamador {
    pub impressao: [u8; 32],
    pub recuperacao: bool,
}

/// A chave pública (SPKI, DER) de um certificado.
fn spki_de(certificado: &CertificateDer<'_>) -> Option<Vec<u8>> {
    webpki::EndEntityCert::try_from(certificado)
        .ok()
        .map(|c| c.subject_public_key_info().as_ref().to_vec())
}

fn e_recuperacao(acessos: &Acessos, certificado: &CertificateDer<'_>) -> bool {
    acessos
        .recuperacao
        .as_ref()
        .is_some_and(|r| spki_de(certificado).as_ref() == Some(r))
}

// O ring em vez do aws-lc-rs: compila sem C++ nem cmake para o ARM do Pi Zero. Fica sem a troca
// de chaves pós-quântica, que aqui pouco protege: o que passa na ligação ou é público, ou vai
// disfarçado (desbloqueio), ou já vai cifrado com a chave mestra (cópia de segurança).
#[allow(deprecated)]
fn provedor() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

pub fn impressao_der(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

fn certificados(pem: &str) -> Result<Vec<CertificateDer<'static>>, Erro> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Erro::Invalido("certificado PEM inválido".into()))
        .and_then(|v| {
            if v.is_empty() {
                Err(Erro::Invalido("PEM sem certificado".into()))
            } else {
                Ok(v)
            }
        })
}

fn chave(pem: &str) -> Result<PrivateKeyDer<'static>, Erro> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| Erro::Invalido("chave PEM inválida".into()))
}

pub fn impressao_pem(pem: &str) -> Result<[u8; 32], Erro> {
    Ok(impressao_der(&certificados(pem)?[0]))
}

/// Um certificado autoassinado novo, P-256.
pub fn gerar_identidade(nome: &str) -> Result<Identidade, Erro> {
    let par = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Erro::Invalido(e.to_string()))?;
    identidade_de(nome, par)
}

/// Um certificado autoassinado para uma chave dada (a de recuperação, derivada do código).
pub fn identidade_com_chave(nome: &str, chave: &p256::SecretKey) -> Result<Identidade, Erro> {
    use p256::pkcs8::EncodePrivateKey;
    let der = chave
        .to_pkcs8_der()
        .map_err(|e| Erro::Invalido(e.to_string()))?;
    let par = rcgen::KeyPair::try_from(der.as_bytes()).map_err(|e| Erro::Invalido(e.to_string()))?;
    identidade_de(nome, par)
}

fn identidade_de(nome: &str, par: rcgen::KeyPair) -> Result<Identidade, Erro> {
    let cert = rcgen::CertificateParams::new(vec![nome.to_string()])
        .and_then(|p| p.self_signed(&par))
        .map_err(|e| Erro::Invalido(e.to_string()))?;
    Ok(Identidade {
        certificado: cert.pem(),
        chave: par.serialize_pem(),
    })
}

#[derive(Debug)]
struct VerificadorClientes {
    permitidas: Permitidas,
    algoritmos: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for VerificadorClientes {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificado: &CertificateDer<'_>,
        _intermedios: &[CertificateDer<'_>],
        _agora: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let acessos = self.permitidas.read().unwrap();
        if acessos.impressoes.contains(&impressao_der(certificado)) || e_recuperacao(&acessos, certificado) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General("aparelho desconhecido".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        mensagem: &[u8],
        certificado: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(mensagem, certificado, dss, &self.algoritmos)
    }

    fn verify_tls13_signature(
        &self,
        mensagem: &[u8],
        certificado: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(mensagem, certificado, dss, &self.algoritmos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algoritmos.supported_schemes()
    }
}

#[derive(Debug)]
struct VerificadorServidor {
    impressao: [u8; 32],
    algoritmos: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for VerificadorServidor {
    fn verify_server_cert(
        &self,
        certificado: &CertificateDer<'_>,
        _intermedios: &[CertificateDer<'_>],
        _nome: &ServerName<'_>,
        _ocsp: &[u8],
        _agora: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if impressao_der(certificado) == self.impressao {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("não é o serviço conhecido".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        mensagem: &[u8],
        certificado: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(mensagem, certificado, dss, &self.algoritmos)
    }

    fn verify_tls13_signature(
        &self,
        mensagem: &[u8],
        certificado: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(mensagem, certificado, dss, &self.algoritmos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algoritmos.supported_schemes()
    }
}

pub fn config_servidor(
    identidade: &Identidade,
    permitidas: Permitidas,
) -> Result<Arc<ServerConfig>, Erro> {
    let provedor = provedor();
    let verificador = VerificadorClientes {
        permitidas,
        algoritmos: provedor.signature_verification_algorithms,
    };
    let config = ServerConfig::builder_with_provider(provedor)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Erro::Invalido(e.to_string()))?
        .with_client_cert_verifier(Arc::new(verificador))
        .with_single_cert(
            certificados(&identidade.certificado)?,
            chave(&identidade.chave)?,
        )
        .map_err(|e| Erro::Invalido(e.to_string()))?;
    Ok(Arc::new(config))
}

pub fn config_cliente(
    identidade: &Identidade,
    impressao_servidor: [u8; 32],
) -> Result<Arc<ClientConfig>, Erro> {
    let provedor = provedor();
    let verificador = VerificadorServidor {
        impressao: impressao_servidor,
        algoritmos: provedor.signature_verification_algorithms,
    };
    let config = ClientConfig::builder_with_provider(provedor)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Erro::Invalido(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verificador))
        .with_client_auth_cert(
            certificados(&identidade.certificado)?,
            chave(&identidade.chave)?,
        )
        .map_err(|e| Erro::Invalido(e.to_string()))?;
    Ok(Arc::new(config))
}

/// O máximo de ligações ao mesmo tempo: chega de sobra para os aparelhos de casa e trava quem
/// abra milhares sem acabar o handshake.
const MAXIMO_LIGACOES: usize = 64;
/// O tempo para o handshake TLS e para os cabeçalhos de cada pedido.
const PRAZO_LIGACAO: Duration = Duration::from_secs(10);

/// As recusas vão para os registos, mas no máximo 10 por minuto: o anel guarda só 500 linhas, e um
/// varrimento da Internet empurrava para fora tudo o resto.
#[derive(Default)]
struct Recusas {
    /// O minuto, as linhas escritas nele e as caladas.
    estado: std::sync::Mutex<(u64, u32, u32)>,
}

impl Recusas {
    fn anotar(&self, registos: &crate::registos::Registos, linha: impl FnOnce() -> String) {
        let minuto = crate::agora() / 60;
        let mut e = self.estado.lock().unwrap_or_else(|e| e.into_inner());
        if e.0 != minuto {
            if e.2 > 0 {
                registos.escrever(format!("… e mais {} recusas no minuto anterior", e.2));
            }
            *e = (minuto, 0, 0);
        }
        if e.1 < 10 {
            e.1 += 1;
            registos.escrever(linha());
        } else {
            e.2 += 1;
        }
    }
}

/// Atende ligações para sempre. Cada pedido leva a impressão de quem ligou ([`Chamador`]).
pub async fn servir(
    config: Arc<ServerConfig>,
    escuta: TcpListener,
    rotas: axum::Router,
    permitidas: Permitidas,
    registos: Arc<crate::registos::Registos>,
) {
    let aceitador = tokio_rustls::TlsAcceptor::from(config);
    let limite = Arc::new(tokio::sync::Semaphore::new(MAXIMO_LIGACOES));
    let recusas = Arc::new(Recusas::default());
    loop {
        let (tcp, origem) = match escuta.accept().await {
            Ok(l) => l,
            Err(e) => {
                recusas.anotar(&registos, || format!("ligação recusada pelo sistema: {e}"));
                // Sem descritores (EMFILE), o accept falha logo outra vez: sem pausa, o ciclo
                // gastava o processador todo.
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(vez) = limite.clone().try_acquire_owned() else {
            recusas.anotar(&registos, || format!("ligações a mais: fechada a de {origem}"));
            continue;
        };
        let aceitador = aceitador.clone();
        let rotas = rotas.clone();
        let registos = registos.clone();
        let permitidas = permitidas.clone();
        let recusas = recusas.clone();
        tokio::spawn(async move {
            let _vez = vez;
            let tls = match tokio::time::timeout(PRAZO_LIGACAO, aceitador.accept(tcp)).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    recusas.anotar(&registos, || format!("ligação TLS recusada de {origem}: {e}"));
                    return;
                }
                Err(_) => {
                    recusas.anotar(&registos, || format!("handshake TLS sem fim, de {origem}"));
                    return;
                }
            };
            let Some(certificado) = tls.get_ref().1.peer_certificates().and_then(|c| c.first())
            else {
                return;
            };
            let chamador = Chamador {
                impressao: impressao_der(certificado),
                recuperacao: e_recuperacao(&permitidas.read().unwrap(), certificado),
            };
            let servico = hyper::service::service_fn(move |mut pedido: Request<hyper::body::Incoming>| {
                pedido.extensions_mut().insert(chamador);
                rotas.clone().oneshot(pedido)
            });
            let mut construtor = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            // Os cabeçalhos de cada pedido têm de chegar a tempo; a resposta pode demorar (as
            // esperas pelo telemóvel).
            construtor
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(PRAZO_LIGACAO);
            let _ = construtor.serve_connection(TokioIo::new(tls), servico).await;
        });
    }
}

/// Um cliente mínimo da API, uma ligação por pedido.
#[derive(Clone)]
pub struct Cliente {
    endereco: String,
    config: Arc<ClientConfig>,
}

impl Cliente {
    pub fn novo(
        endereco: &str,
        identidade: &Identidade,
        impressao_servidor: [u8; 32],
    ) -> Result<Self, Erro> {
        Ok(Cliente {
            endereco: endereco.to_string(),
            config: config_cliente(identidade, impressao_servidor)?,
        })
    }

    /// Faz um pedido e devolve o código HTTP e o JSON da resposta (`null` se vier vazia).
    pub async fn pedir(
        &self,
        metodo: &str,
        caminho: &str,
        corpo: Option<serde_json::Value>,
    ) -> Result<(u16, serde_json::Value), Erro> {
        let tcp = TcpStream::connect(&self.endereco).await?;
        let tls = tokio_rustls::TlsConnector::from(self.config.clone())
            .connect(ServerName::try_from(NOME_SERVIDOR).unwrap(), tcp)
            .await?;
        let (mut envio, ligacao) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| Erro::Io(std::io::Error::other(e)))?;
        tokio::spawn(ligacao);
        let corpo = corpo.map(|c| c.to_string()).unwrap_or_default();
        let pedido = Request::builder()
            .method(metodo)
            .uri(caminho)
            .header("host", NOME_SERVIDOR)
            .header("content-type", "application/json")
            .body(Full::new(bytes::Bytes::from(corpo)))
            .map_err(|e| Erro::Invalido(e.to_string()))?;
        let resposta = envio
            .send_request(pedido)
            .await
            .map_err(|e| Erro::Io(std::io::Error::other(e)))?;
        let codigo = resposta.status().as_u16();
        let bytes = resposta
            .into_body()
            .collect()
            .await
            .map_err(|e| Erro::Io(std::io::Error::other(e)))?
            .to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(|e| Erro::Invalido(e.to_string()))?
        };
        Ok((codigo, json))
    }
}
