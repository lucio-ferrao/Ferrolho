//! As credenciais da AWS para o `credential_process` de um perfil: a chave de base, de um
//! utilizador IAM que só pode assumir papéis, vem do serviço, aprovada no telemóvel com o comando do
//! `aws` à vista, e troca-se por credenciais temporárias do papel (STS `AssumeRole`). Nada fica em
//! disco: o `aws` não guarda o que um `credential_process` lhe dá.

use std::path::Path;

use ferrolho_servico::{
    processos,
    servico::{comando_de, comando_de_shell},
};
use ring::hmac;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// O site da chave de base no serviço; a conta é o id da chave de acesso.
pub const SITE: &str = "https://sts.amazonaws.com";
const ANFITRIAO: &str = "sts.amazonaws.com";
/// O STS global assina-se na us-east-1.
const REGIAO: &str = "us-east-1";

/// As credenciais temporárias de um papel.
pub struct Credenciais {
    pub chave_id: String,
    pub segredo: Zeroizing<String>,
    pub token: Zeroizing<String>,
    pub validade: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac256(chave: &[u8], dados: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, chave), dados).as_ref().to_vec()
}

/// O cabeçalho `Authorization` da assinatura versão 4 da AWS. `cabecalhos` são os assinados, com
/// o nome em minúsculas e pela ordem do nome; `data_hora` é a do `x-amz-date` (20150830T123600Z).
#[allow(clippy::too_many_arguments)]
pub fn autorizacao_v4(
    chave_id: &str,
    segredo: &str,
    regiao: &str,
    servico: &str,
    metodo: &str,
    caminho: &str,
    consulta: &str,
    cabecalhos: &[(&str, &str)],
    corpo: &[u8],
    data_hora: &str,
) -> String {
    let canonicos: String = cabecalhos.iter().map(|(n, v)| format!("{n}:{}\n", v.trim())).collect();
    let assinados = cabecalhos.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(";");
    let pedido = format!("{metodo}\n{caminho}\n{consulta}\n{canonicos}\n{assinados}\n{}", hex(&Sha256::digest(corpo)));
    let data = &data_hora[..8];
    let ambito = format!("{data}/{regiao}/{servico}/aws4_request");
    let a_assinar = format!("AWS4-HMAC-SHA256\n{data_hora}\n{ambito}\n{}", hex(&Sha256::digest(pedido.as_bytes())));
    let mut chave = hmac256(format!("AWS4{segredo}").as_bytes(), data.as_bytes());
    for parte in [regiao, servico, "aws4_request"] {
        chave = hmac256(&chave, parte.as_bytes());
    }
    format!(
        "AWS4-HMAC-SHA256 Credential={chave_id}/{ambito}, SignedHeaders={assinados}, Signature={}",
        hex(&hmac256(&chave, a_assinar.as_bytes()))
    )
}

/// O URL codificado como a AWS o assina: só as letras, os algarismos e `-_.~` ficam como estão.
fn codificar(t: &str) -> String {
    t.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// A data e a hora UTC do `x-amz-date`, a partir dos segundos desde 1970 (os dias passam a data
/// pelo algoritmo de Howard Hinnant).
fn data_hora_utc(segundos: u64) -> String {
    let z = (segundos / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let a = yoe + era * 400 + i64::from(m <= 2);
    let s = segundos % 86_400;
    format!("{a:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// O texto de `<nome>` na resposta XML do STS.
fn campo<'a>(xml: &'a str, nome: &str) -> Option<&'a str> {
    let inicio = xml.find(&format!("<{nome}>"))? + nome.len() + 2;
    let fim = inicio + xml[inicio..].find(&format!("</{nome}>"))?;
    Some(&xml[inicio..fim])
}

/// Troca a chave de base pelas credenciais temporárias do `papel`, por `segundos`.
pub async fn assumir_papel(
    chave_id: &str,
    segredo: &str,
    papel: &str,
    sessao: &str,
    segundos: u32,
) -> Result<Credenciais, String> {
    let corpo = format!(
        "Action=AssumeRole&DurationSeconds={segundos}&RoleArn={}&RoleSessionName={}&Version=2011-06-15",
        codificar(papel),
        codificar(sessao)
    );
    let data_hora = data_hora_utc(ferrolho_servico::agora());
    let tipo = "application/x-www-form-urlencoded; charset=utf-8";
    let assinados = [("content-type", tipo), ("host", ANFITRIAO), ("x-amz-date", data_hora.as_str())];
    let autorizacao = autorizacao_v4(chave_id, segredo, REGIAO, "sts", "POST", "/", "", &assinados, corpo.as_bytes(), &data_hora);
    let cabecalhos = [("content-type", tipo), ("x-amz-date", data_hora.as_str()), ("authorization", autorizacao.as_str())];
    let (codigo, resposta) = ferrolho_servico::https::post(&format!("https://{ANFITRIAO}/"), &cabecalhos, corpo.into_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let xml = String::from_utf8_lossy(&resposta);
    if codigo != 200 {
        return Err(format!("a AWS recusou ({codigo}): {}", campo(&xml, "Message").unwrap_or("sem mensagem")));
    }
    let tirar = |nome: &str| campo(&xml, nome).map(str::to_string).ok_or(format!("resposta da AWS sem {nome}"));
    Ok(Credenciais {
        chave_id: tirar("AccessKeyId")?,
        segredo: Zeroizing::new(tirar("SecretAccessKey")?),
        token: Zeroizing::new(tirar("SessionToken")?),
        validade: tirar("Expiration")?,
    })
}

/// O nome da sessão, que o CloudTrail mostra: `ferrolho-<máquina>`.
pub fn sessao() -> String {
    let maquina = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_default();
    let limpo: String = maquina
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+=,.@-".contains(*c))
        .take(54)
        .collect();
    format!("ferrolho-{}", if limpo.is_empty() { "pc" } else { &limpo })
}

/// O contexto do pedido: o comando do `aws` que chamou este processo e, antes, o de quem chamou o
/// `aws`, se tiver argumentos (um script); os programas pelo nome, sem a pasta.
pub fn contexto() -> Vec<String> {
    let aws = processos::pai_deste();
    let mut linhas = vec![];
    if let Some(avo) = processos::pai(aws) {
        let a = processos::argumentos(avo);
        if a.len() > 1 {
            linhas.extend(mostrar(a));
        }
    }
    linhas.extend(mostrar(processos::argumentos(aws)));
    linhas
}

fn mostrar(mut argumentos: Vec<String>) -> Option<String> {
    if let Some(comando) = processos::do_claude_code(&argumentos) {
        return comando_de_shell(&comando);
    }
    if let Some(nome) = argumentos.first().and_then(|p| Path::new(p).file_name()) {
        argumentos[0] = nome.to_string_lossy().into_owned();
    }
    comando_de(&argumentos)
}

#[cfg(test)]
mod testes {
    use super::*;

    /// O exemplo da documentação da AWS: ListUsers no IAM, a 30/8/2015 às 12:36:00 UTC.
    #[test]
    fn assinatura_do_exemplo_da_aws() {
        let a = autorizacao_v4(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "iam",
            "GET",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &[
                ("content-type", "application/x-www-form-urlencoded; charset=utf-8"),
                ("host", "iam.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            b"",
            "20150830T123600Z",
        );
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn data_hora_codificacao_e_xml() {
        assert_eq!(data_hora_utc(1_440_938_160), "20150830T123600Z");
        assert_eq!(data_hora_utc(951_782_400), "20000229T000000Z");
        assert_eq!(codificar("arn:aws:iam::123:role/a b"), "arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fa%20b");
        let xml = "<AssumeRoleResponse><Credentials><AccessKeyId>ASIA1</AccessKeyId>\
                   <Expiration>2026-12-15T01:00:00Z</Expiration></Credentials></AssumeRoleResponse>";
        assert_eq!(campo(xml, "AccessKeyId"), Some("ASIA1"));
        assert_eq!(campo(xml, "Expiration"), Some("2026-12-15T01:00:00Z"));
        assert_eq!(campo(xml, "SessionToken"), None);
    }

    #[test]
    fn programa_pelo_nome() {
        let a = vec!["/usr/local/aws-cli/v2/current/dist/aws".to_string(), "s3".into(), "ls".into()];
        assert_eq!(mostrar(a).as_deref(), Some("aws s3 ls"));
    }
}
