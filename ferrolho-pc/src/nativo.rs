//! O programa nativo da extensão do browser (as mensagens nativas do Chrome e do Firefox). O
//! browser arranca o `ferrolho` só para a extensão do Ferrolho (`allowed_origins` no manifesto do
//! Chrome, `allowed_extensions` no do Firefox): o Chrome com a origem da extensão no primeiro
//! argumento, o Firefox com o caminho do manifesto e o id da extensão. Cada mensagem chega no stdin com o comprimento em 4 bytes
//! (little-endian) à frente, e a resposta vai da mesma forma no stdout, onde nada mais se escreve.
//!
//! - `{"acao":"preencher","endereco"}`: pede ao serviço a palavra-passe do site, entregue selada a
//!   uma chave temporária deste processo, e devolve `{utilizador, palavra_passe, gesto, codigo}`,
//!   com o gesto de entrar guardado com ela e o código do OTP deste momento, se houver.
//! - `{"acao":"otp","endereco","conta"?}`: pede ao serviço só o código do OTP do site (sem a
//!   palavra-passe) e devolve `{codigo, ate}`, com `ate` em milissegundos.
//! - `{"acao":"guardar","endereco","utilizador","palavra_passe","gesto"?}`: pede para a guardar.
//! - `{"acao":"mudar-conta","endereco","novo"}`: pede para mudar o nome de uma conta do site para
//!   `novo`; o telemóvel escolhe qual.
//! - `{"acao":"gesto","endereco","utilizador"?,"gesto"?}`: muda (ou, sem gesto, esquece) o gesto
//!   de entrar das palavras-passe do site e da conta, sem aprovação; devolve `{mudadas}`.
//!
//! Os erros vêm em `{"erro"}`: `sem-conta`, `varias-contas` (no `otp`, sem `conta`), `recusado`,
//! `expirou`, ou uma mensagem.

use std::{
    io::{self, Read, Write},
    time::Duration,
};

use ferrolho_servico::{
    cripto,
    servico::{rotulo_codigo_otp, rotulo_preenchimento},
    tls,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// O id da extensão no Firefox (`browser_specific_settings.gecko.id` no manifesto).
pub const ID_FIREFOX: &str = "ferrolho@ferrao.org";

/// O maior que uma mensagem pode ser (o Chrome manda no máximo 4 GB, mas aqui nunca passa disto).
const MAXIMO: usize = 1 << 20;

pub fn ler(entrada: &mut impl Read) -> io::Result<Option<Value>> {
    let mut n = [0u8; 4];
    match entrada.read_exact(&mut n) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_le_bytes(n) as usize;
    if n > MAXIMO {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "mensagem grande demais"));
    }
    let mut b = vec![0; n];
    entrada.read_exact(&mut b)?;
    serde_json::from_slice(&b).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn escrever(saida: &mut impl Write, v: &Value) -> io::Result<()> {
    let b = serde_json::to_vec(v)?;
    saida.write_all(&(b.len() as u32).to_le_bytes())?;
    saida.write_all(&b)?;
    saida.flush()
}

/// Responde às mensagens até o Chrome fechar o stdin.
pub async fn servir(cliente: tls::Cliente) -> io::Result<()> {
    while let Some(m) = ler(&mut io::stdin().lock())? {
        let r = match m["acao"].as_str() {
            Some("preencher") => preencher(&cliente, &m).await,
            Some("otp") => otp(&cliente, &m).await,
            Some("guardar") => guardar(&cliente, &m).await,
            Some("mudar-conta") => mudar_conta(&cliente, &m).await,
            Some("gesto") => gesto(&cliente, &m).await,
            _ => Err("ação desconhecida".to_string()),
        };
        escrever(&mut io::stdout().lock(), &r.unwrap_or_else(|e| json!({ "erro": e })))?;
    }
    Ok(())
}

async fn preencher(c: &tls::Cliente, m: &Value) -> Result<Value, String> {
    let endereco = m["endereco"].as_str().ok_or("falta o endereço")?;
    let (r, palavra_passe) = abrir(c, endereco, None, &[]).await?;
    Ok(json!({ "utilizador": r["utilizador"], "palavra_passe": *palavra_passe, "gesto": r["gesto"], "codigo": r["codigo"] }))
}

/// Pede ao serviço a palavra-passe do site (com `alvo`, só a dessa conta), entregue selada a uma
/// chave temporária deste processo, e devolve o resultado do pedido (a conta, o gesto de entrar e,
/// em `codigo`, o código do OTP já aberto) e a palavra-passe. O `contexto` (o comando que a vai
/// usar) aparece no telemóvel.
pub async fn abrir(
    c: &tls::Cliente,
    endereco: &str,
    alvo: Option<&str>,
    contexto: &[String],
) -> Result<(Value, Zeroizing<String>), String> {
    let (temporaria, chave) = cripto::par_novo();
    let mut corpo = json!({ "endereco": endereco, "chave": chave });
    if let Some(alvo) = alvo {
        corpo["alvo"] = json!(alvo);
    }
    if !contexto.is_empty() {
        corpo["contexto"] = json!(contexto);
    }
    let id = criar(c, "/pedidos/preencher", corpo).await?;
    let mut r = esperar(c, &id).await?;
    if !r["codigo"].is_null() {
        let selado: cripto::Selado =
            serde_json::from_value(r["codigo"].clone()).map_err(|_| "o serviço entregou mal o código do OTP")?;
        let codigo = cripto::abrir_selado(&temporaria, &selado, &rotulo_codigo_otp(&chave)).map_err(|e| e.to_string())?;
        r["codigo"] = json!(String::from_utf8_lossy(&codigo));
    }
    let entrega: cripto::Selado =
        serde_json::from_value(r["entrega"].clone()).map_err(|_| "o serviço não entregou a palavra-passe")?;
    let aberta = cripto::abrir_selado(&temporaria, &entrega, &rotulo_preenchimento(&chave)).map_err(|e| e.to_string())?;
    let palavra_passe = String::from_utf8(aberta.to_vec()).map_err(|_| "palavra-passe que não é texto")?;
    Ok((r, Zeroizing::new(palavra_passe)))
}

async fn otp(c: &tls::Cliente, m: &Value) -> Result<Value, String> {
    let endereco = m["endereco"].as_str().ok_or("falta o endereço")?;
    let (codigo, ate) = codigo_otp(c, endereco, m["conta"].as_str()).await?;
    Ok(json!({ "codigo": *codigo, "ate": ate * 1000 }))
}

/// O que tem de faltar a um código para se entregar esse e não o seguinte.
const MARGEM_OTP: u64 = 5;

/// Pede ao serviço só o código do OTP da palavra-passe do site (com `conta`, a dessa conta),
/// entregue selado a uma chave temporária deste processo, e devolve-o com o segundo em que deixa
/// de valer. Se lhe faltarem menos de 5 s, espera pelo período seguinte e entrega o seguinte, que
/// vem no mesmo pedido.
pub async fn codigo_otp(c: &tls::Cliente, endereco: &str, conta: Option<&str>) -> Result<(Zeroizing<String>, u64), String> {
    let (temporaria, chave) = cripto::par_novo();
    let mut corpo = json!({ "endereco": endereco, "chave": chave });
    if let Some(conta) = conta {
        corpo["conta"] = json!(conta);
    }
    let id = criar(c, "/pedidos/ver-otp", corpo).await?;
    let r = esperar(c, &id).await?;
    let fim = r["inicio"].as_u64().zip(r["periodo"].as_u64()).map(|(i, p)| (i + p, p));
    let (fim, periodo) = fim.ok_or("o serviço não disse quando o código vale")?;
    let agora = ferrolho_servico::agora();
    if agora + MARGEM_OTP >= fim + periodo {
        return Err("o código chegou tarde: pede outro".into());
    }
    let (n, ate) = if agora + MARGEM_OTP < fim {
        (0, fim)
    } else {
        tokio::time::sleep(Duration::from_secs(fim.saturating_sub(agora))).await;
        (1, fim + periodo)
    };
    let selado: cripto::Selado =
        serde_json::from_value(r["codigos"][n].clone()).map_err(|_| "o serviço entregou mal o código do OTP")?;
    let aberto = cripto::abrir_selado(&temporaria, &selado, &rotulo_codigo_otp(&chave)).map_err(|e| e.to_string())?;
    let codigo = String::from_utf8(aberto.to_vec()).map_err(|_| "código que não é texto")?;
    Ok((Zeroizing::new(codigo), ate))
}

async fn guardar(c: &tls::Cliente, m: &Value) -> Result<Value, String> {
    let entrada = json!({
        "endereco": m["endereco"],
        "utilizador": m["utilizador"].as_str().unwrap_or_default(),
        "segredo": m["palavra_passe"],
        "gesto": m["gesto"],
    });
    let id = criar(c, "/pedidos/guardar-palavras-passe", json!({ "entradas": [entrada], "prazo_ms": 120_000 })).await?;
    esperar(c, &id).await?;
    Ok(json!({}))
}

async fn mudar_conta(c: &tls::Cliente, m: &Value) -> Result<Value, String> {
    let corpo = json!({ "endereco": m["endereco"], "novo": m["novo"], "prazo_ms": 120_000 });
    let id = criar(c, "/pedidos/mudar-conta", corpo).await?;
    esperar(c, &id).await?;
    Ok(json!({}))
}

async fn gesto(c: &tls::Cliente, m: &Value) -> Result<Value, String> {
    let corpo = json!({ "endereco": m["endereco"], "utilizador": m["utilizador"], "gesto": m["gesto"] });
    let (codigo, r) = c.pedir("POST", "/palavras-passe/gesto", Some(corpo)).await.map_err(|e| e.to_string())?;
    match codigo {
        200..300 => Ok(r),
        _ => Err(r["mensagem"].as_str().map(str::to_string).unwrap_or(format!("erro {codigo}"))),
    }
}

/// Cria o pedido e devolve o id; sem conta para o site, `sem-conta`.
pub async fn criar(c: &tls::Cliente, caminho: &str, corpo: Value) -> Result<String, String> {
    let (codigo, r) = c.pedir("POST", caminho, Some(corpo)).await.map_err(|e| e.to_string())?;
    match codigo {
        200..300 => r["pedido"].as_str().map(str::to_string).ok_or_else(|| "resposta sem pedido".into()),
        _ if r["erro"] == "sem-credenciais" => Err("sem-conta".into()),
        _ if r["erro"] == "varias-contas" => Err("varias-contas".into()),
        _ => Err(r["mensagem"].as_str().map(str::to_string).unwrap_or(format!("erro {codigo}"))),
    }
}

/// Espera que o telemóvel decida e devolve o resultado.
pub async fn esperar(c: &tls::Cliente, id: &str) -> Result<Value, String> {
    loop {
        let (codigo, r) = c
            .pedir("GET", &format!("/pedidos/{id}/resultado?espera_ms=60000"), None)
            .await
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&codigo) {
            return Err(format!("erro {codigo}"));
        }
        match r["situacao"].as_str() {
            Some("pendente") => continue,
            Some("aprovado") => return Ok(r["resultado"].clone()),
            Some("recusado") => return Err("recusado".into()),
            Some("expirado") => return Err("expirou".into()),
            Some(outra) => return Err(r["erro"].as_str().unwrap_or(outra).to_string()),
            None => return Err("resposta sem situação".into()),
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn mensagens_com_comprimento() {
        let mut b = Vec::new();
        escrever(&mut b, &json!({ "acao": "preencher" })).unwrap();
        assert_eq!(u32::from_le_bytes(b[..4].try_into().unwrap()) as usize, b.len() - 4);
        b.extend((3u32).to_le_bytes());
        b.extend(b"[1]");
        let mut r = b.as_slice();
        assert_eq!(ler(&mut r).unwrap(), Some(json!({ "acao": "preencher" })));
        assert_eq!(ler(&mut r).unwrap(), Some(json!([1])));
        assert_eq!(ler(&mut r).unwrap(), None);
        // Um comprimento absurdo não reserva memória nenhuma.
        let mut grande: &[u8] = &u32::MAX.to_le_bytes();
        assert!(ler(&mut grande).is_err());
    }
}
