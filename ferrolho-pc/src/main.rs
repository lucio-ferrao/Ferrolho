//! `ferrolho`: o PC do Ferrolho. Cria a identidade TLS deste PC, liga-o ao serviço, convida e
//! revoga aparelhos (aprovando com o código de recuperação, se for preciso) e guarda as cópias de
//! segurança.
//!
//! Configuração em `~/.config/ferrolho/`: `pc/certificado.pem` e `pc/chave.pem` (a identidade) e
//! `servico.json` (endereço e impressão do serviço).

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(target_os = "linux")]
mod chave;
mod aws;
mod nativo;

use clap::{Parser, Subcommand, ValueEnum};
use ferrolho_servico::{Erro, agora, ficheiro::Identidade, hex, tls};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "ferrolho", about = "O PC do Ferrolho: ligar, convidar, desbloquear e cópias")]
struct Args {
    /// Outra pasta de configuração (por omissão ~/.config/ferrolho, ou ~/.config/passarchy se só essa
    /// existir).
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Clone, Copy, ValueEnum)]
enum Tipo {
    Telemovel,
    Pc,
}

#[derive(Subcommand)]
enum Comando {
    /// Cria a identidade TLS deste PC, se ainda não existir, e mostra a impressão.
    Identidade {
        #[arg(long, default_value = "pc")]
        nome: String,
    },
    /// Guarda o endereço (anfitrião:porta) e a impressão do serviço.
    Configurar { endereco: String, impressao: String },
    /// Mostra a ligação passarchy:// que configura a app no telemóvel.
    Ligacao {
        /// O endereço do serviço visto do telemóvel, se for diferente do deste PC.
        #[arg(long)]
        endereco: Option<String>,
    },
    /// Desde quando está a correr, e quantos aparelhos e passkeys tem.
    Estado,
    /// Convida um aparelho novo pela impressão do certificado dele e espera que ele peça o registo;
    /// depois aprova-o um telemóvel ou, com --codigo, o código de recuperação.
    Convidar {
        #[arg(long)]
        nome: String,
        #[arg(long, value_enum)]
        tipo: Tipo,
        #[arg(long)]
        impressao: String,
        /// Aprovar com o código de recuperação, em vez de um telemóvel (é assim o primeiro).
        #[arg(long)]
        codigo: bool,
    },
    /// Pede o registo deste PC, depois de outro aparelho o convidar, e espera pela aprovação.
    Registar,
    /// Os aparelhos registados.
    Aparelhos,
    /// Revoga um aparelho (pelo id de `aparelhos`); as chaves mudam todas.
    Revogar {
        id: String,
        #[arg(long)]
        codigo: bool,
    },
    /// As passkeys guardadas (sem chaves).
    Passkeys,
    /// Guarda a cópia de segurança numa pasta; com --sempre, de novo a cada alteração.
    Copia {
        #[arg(long)]
        pasta: PathBuf,
        #[arg(long)]
        sempre: bool,
    },
    /// As últimas linhas dos registos do serviço.
    Registos,
    /// Guarda no serviço as palavras-passe de um CSV exportado do Bitwarden, do Chrome ou do
    /// Firefox; um telemóvel aprova o lote. As palavras-passe não se mostram.
    Importar { ficheiro: PathBuf },
    /// Muda o site das palavras-passe guardadas para `atual` (por exemplo para o domínio de cima,
    /// que serve em todos os subdomínios): abre cada uma, guarda-a com o site novo (e com o gesto
    /// de entrar) e só depois apaga a antiga. Um telemóvel aprova cada passo; as palavras-passe não
    /// se mostram.
    MudarSite { atual: String, novo: String },
    /// Corre um comando com a palavra-passe do `site`, guardada no serviço, na variável de ambiente
    /// `variavel`, e só nela: um telemóvel aprova cada vez, com o comando à vista. Por exemplo o gh:
    /// `ferrolho correr --site https://api.github.com --variavel GH_TOKEN -- gh pr list`.
    Correr {
        #[arg(long)]
        site: String,
        #[arg(long)]
        variavel: String,
        /// O comando e os seus argumentos.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        comando: Vec<String>,
    },
    /// As credenciais de um papel da AWS, para o `credential_process` de um perfil: um telemóvel
    /// aprova cada comando do `aws`, que mostra, e a chave de base (a de `https://sts.amazonaws.com`
    /// no serviço) troca-se por credenciais temporárias do `papel`. Nada fica em disco.
    Aws {
        /// O ARN do papel (arn:aws:iam::<conta>:role/<nome>).
        #[arg(long)]
        papel: String,
        /// Quanto duram as credenciais, em segundos (de 900 ao máximo do papel).
        #[arg(long, default_value_t = 3600)]
        duracao: u32,
    },
    /// O código do OTP da palavra-passe do `site` (com várias contas com OTP no site, a da `conta`),
    /// sem a palavra-passe: um telemóvel aprova, e sai só o código, para ir direto a um comando:
    /// `npm publish --otp "$(ferrolho otp --site https://www.npmjs.com)"`. Se lhe faltarem menos
    /// de 5 s, espera pelo seguinte.
    Otp {
        #[arg(long)]
        site: String,
        #[arg(long)]
        conta: Option<String>,
    },
    /// Guarda no serviço uma palavra-passe lida do stdin (num terminal, sem eco) para o `site` e a
    /// `conta`; um telemóvel aprova. Por exemplo o token do gh:
    /// `gh auth token | ferrolho guardar --site https://api.github.com --conta lucio-ferrao`.
    Guardar {
        #[arg(long)]
        site: String,
        #[arg(long, default_value = "")]
        conta: String,
    },
    /// O histórico dos pedidos (aprovados, recusados, expirados…). Um telemóvel aprova e sela-o
    /// para uma chave temporária deste comando. Com --passkey ou --aparelho, só o dessa passkey ou
    /// desse aparelho (os ids de `ferrolho passkeys` e `ferrolho aparelhos`).
    Historico {
        #[arg(long, conflicts_with = "aparelho")]
        passkey: Option<String>,
        #[arg(long)]
        aparelho: Option<String>,
    },
    /// A chave de segurança virtual para o Firefox e o Chrome: cria-a pelo /dev/uhid e passa cada
    /// registo e entrada ao serviço, para aprovar num telemóvel. Fica a correr até ser parada.
    #[cfg(target_os = "linux")]
    Chave,
    /// Refaz o papel de recuperação (QR com o serviço e o código) a partir do código. Pede o
    /// código sem o mostrar; com --pdf grava-o para imprimir (apaga-o depois).
    QrRecuperacao {
        /// O endereço do serviço visto dos telemóveis, se for diferente do deste PC.
        #[arg(long)]
        endereco: Option<String>,
        #[arg(long)]
        pdf: Option<PathBuf>,
    },
}

struct Config {
    pasta: PathBuf,
}

impl Config {
    fn identidade(&self) -> PathBuf {
        self.pasta.join("pc")
    }

    fn ler_identidade(&self) -> Result<Identidade, Erro> {
        let d = self.identidade();
        Ok(Identidade {
            certificado: fs::read_to_string(d.join("certificado.pem")).map_err(|_| {
                Erro::Invalido("este PC ainda não tem identidade: ferrolho identidade".into())
            })?,
            chave: fs::read_to_string(d.join("chave.pem"))?,
        })
    }

    fn servico(&self) -> Result<Value, Erro> {
        let texto = fs::read_to_string(self.pasta.join("servico.json")).map_err(|_| {
            Erro::Invalido("falta ligar ao serviço: ferrolho configurar <endereço> <impressão>".into())
        })?;
        serde_json::from_str(&texto).map_err(|e| Erro::Corrompido(e.to_string()))
    }

    fn cliente(&self) -> Result<tls::Cliente, Erro> {
        let s = self.servico()?;
        let impressao = s["impressao"].as_str().unwrap_or_default();
        tls::Cliente::novo(
            s["endereco"].as_str().unwrap_or_default(),
            &self.ler_identidade()?,
            impressao_de(impressao)?,
        )
    }
}

fn impressao_de(texto: &str) -> Result<[u8; 32], Erro> {
    let texto = texto.trim().to_lowercase();
    if texto.len() != 64 || !texto.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Erro::Invalido("a impressão tem 64 caracteres hexadecimais".into()));
    }
    let mut b = [0u8; 32];
    for (i, par) in texto.as_bytes().chunks(2).enumerate() {
        b[i] = u8::from_str_radix(std::str::from_utf8(par).unwrap(), 16).unwrap();
    }
    Ok(b)
}

/// Um ficheiro novo só do utilizador: 0600 no Unix; no Windows a pasta do perfil já só é dele.
fn escrever_privado(caminho: &Path, conteudo: &[u8]) -> std::io::Result<()> {
    let mut opcoes = fs::OpenOptions::new();
    opcoes.write(true).create_new(true);
    #[cfg(unix)]
    opcoes.mode(0o600);
    opcoes.open(caminho)?.write_all(conteudo)
}

/// Um pedido que tem de correr bem; o erro do serviço passa a erro do programa.
async fn pedir(c: &tls::Cliente, metodo: &str, caminho: &str, corpo: Option<Value>) -> Result<Value, Erro> {
    let (codigo, r) = c.pedir(metodo, caminho, corpo).await?;
    if (200..300).contains(&codigo) {
        Ok(r)
    } else {
        Err(Erro::Invalido(
            r["mensagem"].as_str().map(str::to_string).unwrap_or(format!("erro {codigo}")),
        ))
    }
}

/// O código de recuperação: do terminal sem eco, ou de uma linha do stdin se não for terminal.
fn ler_codigo() -> Result<String, Erro> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password("Código de recuperação: ").map_err(Erro::Io);
    }
    let mut linha = String::new();
    std::io::stdin().read_line(&mut linha)?;
    Ok(linha.trim().to_string())
}

/// Pede o histórico, espera pela aprovação, confere a assinatura do telemóvel e mostra-o.
async fn historico(c: &tls::Cliente, passkey: Option<String>, aparelho: Option<String>) -> Result<(), Erro> {
    use ferrolho_servico::{
        cripto,
        servico::{Operacao, mensagem_aprovacao, rotulo_entrega, verificar},
    };
    let filtro = passkey.map(|p| format!("passkey:{p}")).or(aparelho.map(|a| format!("aparelho:{a}")));
    let (temporaria, publica) = cripto::par_novo();
    let r = pedir(
        c,
        "POST",
        "/pedidos/historico",
        Some(json!({ "chave": publica, "filtro": filtro, "prazo_ms": 120_000 })),
    )
    .await?;
    let id = r["pedido"].as_str().unwrap_or_default().to_string();
    println!("À espera da aprovação num telemóvel…");
    let resultado = loop {
        let r = pedir(c, "GET", &format!("/pedidos/{id}/resultado?espera_ms=60000"), None).await?;
        match r["situacao"].as_str() {
            Some("pendente") => continue,
            Some("aprovado") => break r["resultado"].clone(),
            Some(outra) => return Err(Erro::Invalido(format!("pedido {outra}"))),
            None => return Err(Erro::Invalido("resposta sem situação".into())),
        }
    };
    let entrega: cripto::Selado =
        serde_json::from_value(resultado["entrega"].clone()).map_err(|e| Erro::Corrompido(e.to_string()))?;
    // Só se aceita o que um telemóvel registado assinou para esta chave e este filtro.
    let operacao = Operacao::VerHistorico {
        chave: publica,
        filtro,
        alvo: String::new(),
    };
    let mensagem = mensagem_aprovacao(&id, &operacao, Some(&cripto::resumo_selado(&entrega)));
    let assinatura = resultado["assinatura"].as_str().unwrap_or_default();
    let aparelhos = pedir(c, "GET", "/aparelhos", None).await?;
    let assinado = aparelhos
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["chave_aprovacao"].as_str())
        .any(|chave| verificar(chave, &mensagem, assinatura).is_ok());
    if !assinado {
        return Err(Erro::Proibido("o histórico não vem assinado por um telemóvel registado".into()));
    }
    let texto = cripto::abrir_selado(&temporaria, &entrega, &rotulo_entrega(&id))?;
    let mut entradas: Vec<Value> = serde_json::from_slice(&texto).map_err(|e| Erro::Corrompido(e.to_string()))?;
    entradas.sort_by_key(|e| std::cmp::Reverse(e["fechado"].as_u64().unwrap_or_default()));
    if entradas.is_empty() {
        println!("Sem entradas.");
    }
    for e in &entradas {
        let o = &e["operacao"];
        let texto = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let pormenor = match o["tipo"].as_str().unwrap_or_default() {
            "entrar" => {
                let conta = o["contas"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|c| c["id_credencial"] == e["conta"])
                    .and_then(|c| c["nome"].as_str().or(c["nome_visivel"].as_str()))
                    .unwrap_or("?");
                let contexto: Vec<&str> = o["contexto"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                if contexto.is_empty() {
                    format!("{} ({conta})", texto(&o["rp_id"]))
                } else {
                    format!("{} ({conta}): {}", texto(&o["rp_id"]), contexto.join(" · "))
                }
            }
            "registar" => format!("{} ({})", texto(&o["rp_id"]), texto(&o["utilizador"]["nome"])),
            "registar-aparelho" => format!("{} ({})", texto(&o["nome"]), texto(&o["aparelho_tipo"])),
            "revogar-aparelho" => texto(&o["nome"]),
            "apagar-passkey" => format!("{} ({})", texto(&o["rp_id"]), texto(&o["nome"])),
            "autorizar" => texto(&o["comando"]),
            "ver-historico" => texto(&o["alvo"]),
            "guardar-palavras-passe" => match o["entradas"].as_array().map(Vec::as_slice) {
                Some([e]) => format!("{} ({})", texto(&e["site"]), texto(&e["utilizador"])),
                Some(v) => format!("{} palavras-passe", v.len()),
                None => String::new(),
            },
            "preencher" | "mudar-conta" => {
                let conta = o["contas"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|c| c["id"] == e["conta"])
                    .map(|c| texto(&c["utilizador"]))
                    .unwrap_or_else(|| "?".into());
                match o["novo"].as_str() {
                    Some(novo) => format!("{} ({conta} → {novo})", texto(&o["site"])),
                    None => format!("{} ({conta})", texto(&o["site"])),
                }
            }
            "apagar-palavra-passe" | "guardar-otp" | "ver-otp" => {
                format!("{} ({})", texto(&o["site"]), texto(&o["utilizador"]))
            }
            _ => String::new(),
        };
        let decisor = e["decisor"].as_str().map(|d| format!(", por {d}")).unwrap_or_default();
        println!(
            "{}  {:<9} {:<17} {pormenor}  — {}{decisor}",
            hora_de_lisboa(e["fechado"].as_u64().unwrap_or_default()),
            texto(&e["situacao"]),
            texto(&o["tipo"]),
            e["origem_nome"].as_str().unwrap_or("?"),
        );
    }
    Ok(())
}

/// A data e a hora em Lisboa (UTC+0, e UTC+1 entre o último domingo de março e o de outubro, à
/// 1 h UTC, como em toda a UE), sem depender do fuso do sistema.
fn hora_de_lisboa(segundos: u64) -> String {
    let civil = |dias: i64| {
        // Howard Hinnant, civil_from_days.
        let z = dias + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + i64::from(m <= 2), m, d)
    };
    let dias_de = |a: i64, m: i64, d: i64| {
        let a = if m <= 2 { a - 1 } else { a };
        let era = a.div_euclid(400);
        let yoe = a.rem_euclid(400);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
    };
    // O último domingo do mês `m` (o dia 1 de 1970 foi quinta-feira), à 1 h UTC.
    let ultimo_domingo = |a: i64, m: i64| {
        let fim = dias_de(a, m + 1, 1) - 1;
        let dia_semana = (fim + 4).rem_euclid(7); // 0 = domingo
        (fim - dia_semana) * 86_400 + 3600
    };
    let t = segundos as i64;
    let (ano, _, _) = civil(t.div_euclid(86_400));
    let verao = t >= ultimo_domingo(ano, 3) && t < ultimo_domingo(ano, 10);
    let local = t + if verao { 3600 } else { 0 };
    let (a, m, d) = civil(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{a:04}-{m:02}-{d:02} {:02}:{:02}", s / 3600, s % 3600 / 60)
}

fn ha(segundos: u64) -> String {
    let d = agora().saturating_sub(segundos);
    match d {
        0..60 => "há menos de um minuto".into(),
        60..3600 => format!("há {} min", d / 60),
        3600..86_400 => format!("há {} h {} min", d / 3600, d % 3600 / 60),
        _ => format!("há {} dias", d / 86_400),
    }
}

/// Aprova o pedido `id` com o código, ou espera que um telemóvel o aprove.
async fn aprovar(c: &tls::Cliente, id: &str, codigo: Option<String>) -> Result<(), Erro> {
    match codigo {
        Some(codigo) => {
            pedir(c, "POST", &format!("/pedidos/{id}/aprovar-codigo"), Some(json!({ "codigo": codigo }))).await?;
            Ok(())
        }
        None => esperar_aprovacao(c, id).await,
    }
}

/// Espera que um telemóvel aprove (ou recuse) o pedido `id`.
async fn esperar_aprovacao(c: &tls::Cliente, id: &str) -> Result<(), Erro> {
    println!("À espera da aprovação num telemóvel…");
    loop {
        let r = pedir(c, "GET", &format!("/pedidos/{id}/resultado?espera_ms=60000"), None).await?;
        match r["situacao"].as_str() {
            Some("pendente") => continue,
            Some("aprovado") => return Ok(()),
            Some(outra) => return Err(Erro::Invalido(format!("pedido {outra}"))),
            None => return Err(Erro::Invalido("resposta sem situação".into())),
        }
    }
}

async fn correr(args: Args) -> Result<(), Erro> {
    let cfg = Config {
        pasta: args
            .config
            .or_else(|| dirs::config_dir().map(|d| ferrolho_servico::pasta_config(&d)))
            .ok_or_else(|| Erro::Invalido("sem pasta de configuração".into()))?,
    };
    match args.comando {
        Comando::Identidade { nome } => {
            let d = cfg.identidade();
            if !d.join("certificado.pem").exists() {
                let id = tls::gerar_identidade(&nome)?;
                fs::create_dir_all(&d)?;
                #[cfg(unix)]
                fs::set_permissions(&cfg.pasta, fs::Permissions::from_mode(0o700))?;
                escrever_privado(&d.join("chave.pem"), id.chave.as_bytes())?;
                escrever_privado(&d.join("certificado.pem"), id.certificado.as_bytes())?;
                println!("Identidade criada em {}.", d.display());
            }
            let id = cfg.ler_identidade()?;
            println!("Impressão deste PC: {}", hex(&tls::impressao_pem(&id.certificado)?));
        }
        Comando::Configurar { endereco, impressao } => {
            impressao_de(&impressao)?;
            fs::create_dir_all(&cfg.pasta)?;
            fs::write(
                cfg.pasta.join("servico.json"),
                serde_json::to_vec_pretty(&json!({ "endereco": endereco, "impressao": impressao.trim().to_lowercase() }))
                    .unwrap(),
            )?;
            let c = cfg.cliente()?;
            let r = pedir(&c, "GET", "/aparelhos/registo", None).await?;
            if r["situacao"] != "registado" {
                println!("Configurado. Este PC ainda não está registado: ferrolho registar.");
                return Ok(());
            }
            let e = pedir(&c, "GET", "/estado", None).await?;
            println!(
                "Ligado: {} aparelhos, {} passkeys.",
                e["aparelhos"], e["passkeys"]
            );
        }
        Comando::Registar => {
            let c = cfg.cliente()?;
            pedir(&c, "POST", "/aparelhos/registo", Some(json!({}))).await?;
            println!("Registo pedido: aprova-o no telemóvel.");
            loop {
                let r = pedir(&c, "GET", "/aparelhos/registo", None).await?;
                match r["situacao"].as_str() {
                    Some("registado") | Some("aprovado") => break,
                    Some("pendente") | Some("convidado") => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await
                    }
                    Some(outra) => return Err(Erro::Invalido(format!("registo {outra}"))),
                    None => return Err(Erro::Invalido("resposta sem situação".into())),
                }
            }
            println!("PC registado.");
        }
        Comando::Ligacao { endereco } => {
            let s = cfg.servico()?;
            let endereco = endereco.unwrap_or_else(|| s["endereco"].as_str().unwrap_or_default().to_string());
            println!(
                "passarchy://ligar?endereco={endereco}&impressao={}",
                s["impressao"].as_str().unwrap_or_default()
            );
        }
        Comando::Estado => {
            let e = pedir(&cfg.cliente()?, "GET", "/estado", None).await?;
            println!(
                "Arrancou {}; {} aparelhos, {} passkeys; versão {}.",
                ha(e["arranque"].as_u64().unwrap_or(0)),
                e["aparelhos"],
                e["passkeys"],
                e["versao"]
            );
        }
        Comando::Convidar {
            nome,
            tipo,
            impressao,
            codigo,
        } => {
            let c = cfg.cliente()?;
            impressao_de(&impressao)?;
            let tipo = match tipo {
                Tipo::Telemovel => "telemovel",
                Tipo::Pc => "pc",
            };
            let codigo = if codigo { Some(ler_codigo()?) } else { None };
            let r = pedir(
                &c,
                "POST",
                "/aparelhos/convites",
                Some(json!({ "nome": nome, "tipo": tipo, "impressao": impressao.trim().to_lowercase() })),
            )
            .await?;
            let convite = r["convite"].as_str().unwrap_or_default().to_string();
            println!("Convite válido durante 10 minutos: no aparelho {nome}, pede o registo.");
            let pedido = loop {
                let r = pedir(&c, "GET", &format!("/aparelhos/convites/{convite}?espera_ms=60000"), None).await?;
                if let Some(p) = r["pedido"].as_str() {
                    break p.to_string();
                }
            };
            aprovar(&c, &pedido, codigo).await?;
            println!("Aparelho {nome} registado.");
        }
        Comando::Aparelhos => {
            let r = pedir(&cfg.cliente()?, "GET", "/aparelhos", None).await?;
            for a in r.as_array().into_iter().flatten() {
                println!(
                    "{:<14} {:<10} {:<9} {}… registado {}",
                    a["id"].as_str().unwrap_or_default(),
                    a["nome"].as_str().unwrap_or_default(),
                    a["tipo"].as_str().unwrap_or_default(),
                    &a["impressao"].as_str().unwrap_or_default()[..16],
                    ha(a["registado"].as_u64().unwrap_or(0))
                );
            }
        }
        Comando::Revogar { id, codigo } => {
            let c = cfg.cliente()?;
            let codigo = if codigo { Some(ler_codigo()?) } else { None };
            let r = pedir(&c, "POST", &format!("/aparelhos/{id}/revogar"), None).await?;
            aprovar(&c, r["pedido"].as_str().unwrap_or_default(), codigo).await?;
            println!("Revogado; as chaves mudaram. As cópias de segurança antigas ainda abrem com ele.");
        }
        Comando::Passkeys => {
            let r = pedir(&cfg.cliente()?, "GET", "/passkeys", None).await?;
            for p in r.as_array().into_iter().flatten() {
                println!(
                    "{:<28} {:<28} criada {}",
                    p["rp_id"].as_str().unwrap_or_default(),
                    p["nome"].as_str().or(p["nome_visivel"].as_str()).unwrap_or("(sem nome)"),
                    ha(p["criada"].as_u64().unwrap_or(0))
                );
            }
        }
        Comando::Copia { pasta, sempre } => {
            let c = cfg.cliente()?;
            fs::create_dir_all(&pasta)?;
            let mut versao: Option<u64> = None;
            loop {
                let caminho = match versao {
                    None => "/copia".to_string(),
                    Some(v) => format!("/copia?depois_de={v}&espera_ms=60000"),
                };
                let f = pedir(&c, "GET", &caminho, None).await?;
                let v = f["versao"].as_u64().unwrap_or(0);
                if versao != Some(v) {
                    let destino = pasta.join(format!("passarchy-v{v:06}.json"));
                    if !destino.exists() {
                        escrever_privado(&destino, &serde_json::to_vec_pretty(&f).unwrap())?;
                        println!("{}", destino.display());
                    }
                    versao = Some(v);
                }
                if !sempre {
                    break;
                }
            }
        }
        Comando::QrRecuperacao { endereco, pdf } => {
            let s = cfg.servico()?;
            let endereco = endereco.unwrap_or_else(|| s["endereco"].as_str().unwrap_or_default().to_string());
            let impressao = s["impressao"].as_str().unwrap_or_default().to_string();
            let codigo = ler_codigo()?;
            let codigo = codigo.trim();
            // Confere o código com a metade pública que o serviço guarda, antes de desenhar: um
            // código mal escrito dava um papel que não recupera nada. O código não sai daqui.
            let estado = pedir(&cfg.cliente()?, "GET", "/copia", None).await?;
            if estado["recuperacao"].as_str() != Some(ferrolho_servico::cripto::recuperacao_do_codigo(codigo)?.as_str()) {
                return Err(Erro::Invalido("este não é o código de recuperação deste serviço".into()));
            }
            match pdf {
                Some(f) => {
                    let data = ferrolho_servico::registos::data_utc(agora());
                    let conteudo = ferrolho_servico::qr::pdf_recuperacao(&endereco, &impressao, codigo, &data[..10])?;
                    escrever_privado(&f, &conteudo)?;
                    println!("Papel de recuperação em {}: imprime-o e apaga o ficheiro.", f.display());
                }
                None => println!(
                    "{}",
                    ferrolho_servico::qr::terminal(&ferrolho_servico::qr::ligacao_recuperacao(&endereco, &impressao, codigo))?
                ),
            }
        }
        #[cfg(target_os = "linux")]
        Comando::Chave => chave::servir(cfg.cliente()?).await?,
        Comando::Historico { passkey, aparelho } => historico(&cfg.cliente()?, passkey, aparelho).await?,
        Comando::Registos => {
            let r = pedir(&cfg.cliente()?, "GET", "/registos", None).await?;
            for l in r.as_array().into_iter().flatten() {
                println!("{}", l.as_str().unwrap_or_default());
            }
        }
        Comando::Importar { ficheiro } => {
            let lido = ler_csv(fs::File::open(&ficheiro)?)?;
            if lido.entradas.is_empty() {
                return Err(Erro::Invalido("o ficheiro não tem palavras-passe de sites".into()));
            }
            let c = cfg.cliente()?;
            let n = lido.entradas.len();
            let entradas: Vec<Value> = lido
                .entradas
                .into_iter()
                .map(|(endereco, utilizador, segredo)| json!({ "endereco": endereco, "utilizador": utilizador, "segredo": *segredo }))
                .collect();
            let r = pedir(
                &c,
                "POST",
                "/pedidos/guardar-palavras-passe",
                Some(json!({ "entradas": entradas, "prazo_ms": 120_000 })),
            )
            .await?;
            esperar_aprovacao(&c, r["pedido"].as_str().unwrap_or_default()).await?;
            println!("Importadas {n} palavras-passe.");
            if lido.ignoradas > 0 {
                println!("Ignoradas {} linhas: sem site (apps, notas), sem palavra-passe, ou não http(s).", lido.ignoradas);
            }
        }
        Comando::Correr { site, variavel, comando } => {
            let c = cfg.cliente()?;
            // O que o telemóvel mostra: o comando, com o programa pelo nome (gh, não /usr/bin/gh).
            let mut mostrado = comando.clone();
            if let Some(nome) = Path::new(&comando[0]).file_name() {
                mostrado[0] = nome.to_string_lossy().into_owned();
            }
            let linha = ferrolho_servico::servico::comando_de(&mostrado)
                .ok_or_else(|| Erro::Invalido("comando comprido demais para o mostrar no telemóvel".into()))?;
            eprintln!("Ferrolho: aprova no telemóvel: {linha}");
            let (_, segredo) = nativo::abrir(&c, &site, None, &[linha]).await.map_err(|e| explicar(e, &site))?;
            let mut processo = std::process::Command::new(&comando[0]);
            processo.args(&comando[1..]).env(&variavel, segredo.as_str());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                // Este processo dá lugar ao comando: a palavra-passe fica só no ambiente dele.
                return Err(Erro::Io(processo.exec()));
            }
            #[cfg(not(unix))]
            std::process::exit(processo.status()?.code().unwrap_or(1));
        }
        Comando::Aws { papel, duracao } => {
            let c = cfg.cliente()?;
            let contexto = aws::contexto();
            eprintln!("Ferrolho: aprova no telemóvel: {}", contexto.last().map_or("aws", String::as_str));
            let (r, segredo) = nativo::abrir(&c, aws::SITE, None, &contexto).await.map_err(|e| explicar(e, aws::SITE))?;
            let chave_id = r["utilizador"].as_str().unwrap_or_default();
            let credenciais = aws::assumir_papel(chave_id, &segredo, &papel, &aws::sessao(), duracao)
                .await
                .map_err(Erro::Invalido)?;
            // O que o credential_process entrega ao aws (formato da versão 1).
            println!(
                "{}",
                json!({
                    "Version": 1,
                    "AccessKeyId": credenciais.chave_id,
                    "SecretAccessKey": credenciais.segredo.as_str(),
                    "SessionToken": credenciais.token.as_str(),
                    "Expiration": credenciais.validade,
                })
            );
        }
        Comando::Otp { site, conta } => {
            let c = cfg.cliente()?;
            eprintln!("Ferrolho: aprova no telemóvel o código OTP de {site}");
            let (codigo, _) = nativo::codigo_otp(&c, &site, conta.as_deref()).await.map_err(|e| explicar(e, &site))?;
            println!("{}", codigo.as_str());
        }
        Comando::Guardar { site, conta } => {
            use std::io::{IsTerminal, Read};
            let lido = if std::io::stdin().is_terminal() {
                zeroize::Zeroizing::new(rpassword::prompt_password("Palavra-passe: ").map_err(Erro::Io)?)
            } else {
                let mut s = zeroize::Zeroizing::new(String::new());
                std::io::stdin().read_to_string(&mut s)?;
                s
            };
            let segredo = zeroize::Zeroizing::new(lido.trim_end_matches(['\n', '\r']).to_string());
            if segredo.is_empty() {
                return Err(Erro::Invalido("palavra-passe vazia".into()));
            }
            let c = cfg.cliente()?;
            let entrada = json!({ "endereco": site, "utilizador": conta, "segredo": segredo.as_str() });
            let r = pedir(
                &c,
                "POST",
                "/pedidos/guardar-palavras-passe",
                Some(json!({ "entradas": [entrada], "prazo_ms": 120_000 })),
            )
            .await?;
            esperar_aprovacao(&c, r["pedido"].as_str().unwrap_or_default()).await?;
            println!("Palavra-passe de {site} guardada.");
        }
        Comando::MudarSite { atual, novo } => {
            let atual = ferrolho_servico::servico::origem_de(&atual)?;
            let novo = ferrolho_servico::servico::origem_de(&novo)?;
            let c = cfg.cliente()?;
            // As contas desse site exatamente, pelo ficheiro de estado (sem as palavras-passe em claro).
            let estado = pedir(&c, "GET", "/copia", None).await?;
            let do_site = || estado["palavras_passe"].as_array().into_iter().flatten().filter(|p| p["site"] == atual.as_str());
            let contas: Vec<(String, String)> = do_site()
                .map(|p| (p["id"].as_str().unwrap_or_default().to_string(), p["utilizador"].as_str().unwrap_or_default().to_string()))
                .collect();
            // O segredo do OTP está cifrado com a chave da entrada, que não sai do serviço.
            for p in do_site().filter(|p| !p["otp"].is_null()) {
                println!("Aviso: a de {} tem OTP, que não passa para {novo}: volta a lê-lo no telemóvel.", p["utilizador"].as_str().unwrap_or_default());
            }
            if contas.is_empty() {
                return Err(Erro::Invalido(format!("não há palavras-passe guardadas para {atual}")));
            }
            let falhou = |passo: &str, e: String| Erro::Invalido(format!("{passo}: {e}; nada foi apagado"));
            let mut entradas = Vec::new();
            for (id, utilizador) in &contas {
                println!("A abrir {atual} ({utilizador}): aprova no telemóvel…");
                let (r, segredo) = nativo::abrir(&c, &atual, Some(id), &[]).await.map_err(|e| falhou("ao abrir", e))?;
                entradas.push(json!({ "endereco": novo, "utilizador": utilizador, "segredo": *segredo, "gesto": r["gesto"] }));
            }
            println!("A guardar em {novo}: aprova no telemóvel…");
            let pedido = nativo::criar(&c, "/pedidos/guardar-palavras-passe", json!({ "entradas": entradas, "prazo_ms": 120_000 }))
                .await
                .map_err(|e| falhou("ao guardar", e))?;
            nativo::esperar(&c, &pedido).await.map_err(|e| falhou("ao guardar", e))?;
            for (id, utilizador) in &contas {
                println!("A apagar a de {atual} ({utilizador}): aprova no telemóvel…");
                let pedido = nativo::criar(&c, "/pedidos/apagar-palavra-passe", json!({ "id": id }))
                    .await
                    .map_err(|e| Erro::Invalido(format!("ao apagar: {e}; a de {novo} já está guardada")))?;
                nativo::esperar(&c, &pedido)
                    .await
                    .map_err(|e| Erro::Invalido(format!("ao apagar: {e}; a de {novo} já está guardada")))?;
            }
            println!("Mudadas {} palavras-passe de {atual} para {novo}.", contas.len());
        }
    }
    Ok(())
}

/// Os erros de abrir uma palavra-passe, em palavras.
fn explicar(e: String, site: &str) -> Erro {
    Erro::Invalido(match e.as_str() {
        "sem-conta" => format!("não há palavra-passe guardada para {site}"),
        "varias-contas" => format!("há várias contas com OTP em {site}: diz qual com --conta"),
        "recusado" => "recusado no telemóvel".into(),
        "expirou" => "ninguém aprovou a tempo".into(),
        _ => e,
    })
}

/// As palavras-passe de um CSV: `(endereço, conta, palavra-passe)` e quantas linhas ficaram de fora.
struct Csv {
    entradas: Vec<(String, String, zeroize::Zeroizing<String>)>,
    ignoradas: usize,
}

/// Lê o CSV do Bitwarden (`login_uri`, `login_username`, `login_password`, `type`), do Chrome
/// (`url`, `username`, `password`) ou do Firefox (os mesmos). Ficam de fora as linhas sem site
/// http(s) ou sem palavra-passe; o serviço volta a conferir os sites.
fn ler_csv(ficheiro: impl std::io::Read) -> Result<Csv, Erro> {
    let mut r = csv::ReaderBuilder::new().flexible(true).from_reader(ficheiro);
    let cabecalho: Vec<String> = r
        .headers()
        .map_err(|e| Erro::Invalido(format!("CSV: {e}")))?
        .iter()
        .map(|c| c.trim_start_matches('\u{feff}').trim().to_lowercase())
        .collect();
    let coluna = |nomes: &[&str]| cabecalho.iter().position(|c| nomes.contains(&c.as_str()));
    let (Some(url), Some(senha)) = (coluna(&["login_uri", "url"]), coluna(&["login_password", "password"])) else {
        return Err(Erro::Invalido("o CSV não tem as colunas do endereço e da palavra-passe".into()));
    };
    let utilizador = coluna(&["login_username", "username"]);
    let tipo = coluna(&["type"]);
    let mut lido = Csv { entradas: Vec::new(), ignoradas: 0 };
    for linha in r.records() {
        let linha = linha.map_err(|e| Erro::Invalido(format!("CSV: {e}")))?;
        let campo = |i: Option<usize>| i.and_then(|i| linha.get(i)).unwrap_or_default().trim().to_string();
        // O Bitwarden exporta também notas e cartões; e vários endereços separados por vírgulas.
        let endereco = campo(Some(url)).split(',').next().unwrap_or_default().trim().to_string();
        let segredo = zeroize::Zeroizing::new(linha.get(senha).unwrap_or_default().to_string());
        let e_login = tipo.is_none() || campo(tipo) == "login";
        if !e_login || segredo.is_empty() || ferrolho_servico::servico::origem_de(&endereco).is_err() {
            lido.ignoradas += 1;
            continue;
        }
        lido.entradas.push((endereco, campo(utilizador), segredo));
    }
    Ok(lido)
}

#[tokio::main]
async fn main() -> ExitCode {
    // Arrancado pelo browser para a extensão: o programa nativo, sem mais nada no stdout. O Chrome
    // passa a origem da extensão; o Firefox, o caminho do manifesto e o id da extensão.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a.starts_with("chrome-extension://")) || args.iter().any(|a| a == nativo::ID_FIREFOX) {
        let cfg = Config {
            pasta: ferrolho_servico::pasta_config(&dirs::config_dir().unwrap_or_default()),
        };
        let r = match cfg.cliente() {
            Ok(c) => nativo::servir(c).await.map_err(Erro::from),
            Err(e) => Err(e),
        };
        return match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ferrolho (nativo): {e}");
                ExitCode::FAILURE
            }
        };
    }
    match correr(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod testes {
    use super::{hora_de_lisboa, ler_csv};

    #[test]
    fn csv_do_bitwarden_do_chrome_e_do_firefox() {
        let bitwarden = "\u{feff}folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
            ,,login,GitHub,,,0,\"https://github.com/login,https://gist.github.com\",ana,\"a,b \"\"c\"\"\",\n\
            ,,note,Nota,texto,,0,,,,\n\
            ,,login,App,,,0,androidapp://pt.app,eu,x,\n";
        let l = ler_csv(bitwarden.as_bytes()).unwrap();
        assert_eq!(l.entradas.len(), 1);
        let (endereco, conta, segredo) = &l.entradas[0];
        assert_eq!((endereco.as_str(), conta.as_str(), segredo.as_str()), ("https://github.com/login", "ana", "a,b \"c\""));
        assert_eq!(l.ignoradas, 2);

        let chrome = "name,url,username,password,note\nexemplo.pt,https://exemplo.pt/entrar,eu,s,\nvazio,https://v.pt,eu,,\n";
        let l = ler_csv(chrome.as_bytes()).unwrap();
        assert_eq!((l.entradas.len(), l.ignoradas), (1, 1));

        let firefox = "\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://a.pt\",\"\",\"p\",\"\"\n";
        let l = ler_csv(firefox.as_bytes()).unwrap();
        assert_eq!(l.entradas[0].1, "");

        assert!(ler_csv("a,b\n1,2\n".as_bytes()).is_err());
    }

    #[test]
    fn hora_de_lisboa_com_e_sem_verao() {
        // 9/12/2026 05:04:45 UTC: inverno, a mesma hora.
        assert_eq!(hora_de_lisboa(1_796_792_685), "2026-12-09 05:04");
        // 1/7/2026 12:00 UTC: verão, mais uma hora.
        assert_eq!(hora_de_lisboa(1_782_907_200), "2026-07-01 13:00");
        // 29/3/2026, último domingo de março: às 00:59 UTC ainda é inverno, à 01:00 já é verão.
        assert_eq!(hora_de_lisboa(1_774_745_940), "2026-03-29 00:59");
        assert_eq!(hora_de_lisboa(1_774_746_000), "2026-03-29 02:00");
    }
}
