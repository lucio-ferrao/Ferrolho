//! Pedidos HTTPS para fora (o Firebase, a AWS), por HTTP/1.1, validados pelas autoridades de
//! certificação públicas.

use std::sync::{Arc, OnceLock};

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::net::TcpStream;

use crate::Erro;

fn erro(e: impl std::fmt::Display) -> Erro {
    Erro::Invalido(format!("HTTPS: {e}"))
}

/// A configuração TLS com as raízes públicas, feita uma vez.
fn configuracao() -> Result<Arc<ClientConfig>, Erro> {
    static FEITA: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(c) = FEITA.get() {
        return Ok(c.clone());
    }
    let raizes = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let c = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(erro)?
        .with_root_certificates(raizes)
        .with_no_client_auth();
    Ok(FEITA.get_or_init(|| Arc::new(c)).clone())
}

/// Um POST para `url`, com os cabeçalhos dados (o `host` vem do URL); devolve o código e o corpo.
pub async fn post(url: &str, cabecalhos: &[(&str, &str)], corpo: Vec<u8>) -> Result<(u16, Vec<u8>), Erro> {
    let uri: hyper::Uri = url.parse().map_err(erro)?;
    let anfitriao = uri.host().ok_or_else(|| erro("URL sem anfitrião"))?.to_string();
    let tcp = TcpStream::connect((anfitriao.as_str(), 443)).await?;
    let tls = tokio_rustls::TlsConnector::from(configuracao()?)
        .connect(ServerName::try_from(anfitriao.clone()).map_err(erro)?, tcp)
        .await?;
    let (mut envio, ligacao) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(erro)?;
    tokio::spawn(ligacao);
    let mut pedido = Request::post(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")).header("host", &anfitriao);
    for (nome, valor) in cabecalhos {
        pedido = pedido.header(*nome, *valor);
    }
    let resposta = envio
        .send_request(pedido.body(Full::new(bytes::Bytes::from(corpo))).map_err(erro)?)
        .await
        .map_err(erro)?;
    let codigo = resposta.status().as_u16();
    let bytes = resposta.into_body().collect().await.map_err(erro)?.to_bytes();
    Ok((codigo, bytes.to_vec()))
}
