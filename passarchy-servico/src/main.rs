use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use clap::{Parser, Subcommand};
use passarchy_servico::{
    Erro, Servico, api,
    ficheiro::Ficheiro,
    firebase::{AvisadorFirebase, Firebase},
    iniciar,
    registos::Registos,
    servico::Avisador,
    tls,
};

#[derive(Parser)]
#[command(name = "passarchy-servico", about = "Guarda as passkeys e só assina com aprovação de um telemóvel")]
struct Args {
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Subcommand)]
enum Comando {
    /// Cria o estado de um serviço novo, com um PC já registado (o que aprova o primeiro telemóvel
    /// com o código de recuperação). Mostra o código uma única vez.
    Iniciar {
        #[arg(long)]
        dados: PathBuf,
        /// O certificado do PC (PEM), gerado com `passarchy identidade` no PC.
        #[arg(long)]
        pc: PathBuf,
        #[arg(long, default_value = "pc")]
        nome: String,
        /// O endereço do serviço visto dos telemóveis (anfitrião:porta), para o papel.
        #[arg(long)]
        endereco: String,
        /// Grava o papel de recuperação em PDF, pronto a imprimir (apaga-o depois).
        #[arg(long)]
        pdf: Option<PathBuf>,
    },
    /// Atende pedidos.
    Servir {
        #[arg(long)]
        dados: PathBuf,
        #[arg(long, default_value = "0.0.0.0:8443")]
        endereco: String,
        /// O JSON da conta de serviço do projeto Firebase. Sem ele, os avisos só vão para os
        /// registos.
        #[arg(long)]
        firebase: Option<PathBuf>,
    },
    /// Gera uma identidade TLS nova para o serviço, em `identidade.json`, e tira a antiga de um estado
    /// do formato 3 (que a levava dentro, e por isso também nas cópias de segurança). Mostra a
    /// impressão nova: os aparelhos e o papel de recuperação têm de a fixar. O serviço só a usa
    /// depois de reiniciar.
    IdentidadeNova {
        #[arg(long)]
        dados: PathBuf,
    },
    /// Grava uma cópia de segurança como estado do serviço (num Zero novo, por exemplo).
    Restaurar {
        #[arg(long)]
        copia: PathBuf,
        #[arg(long)]
        dados: PathBuf,
        /// Substituir o estado que lá estiver.
        #[arg(long)]
        substituir: bool,
    },
}

async fn correr(args: Args) -> Result<(), Erro> {
    match args.comando {
        Comando::Iniciar {
            dados,
            pc,
            nome,
            endereco,
            pdf,
        } => {
            let certificado = fs::read_to_string(&pc)?;
            let (codigo, impressao) = iniciar(&dados, &nome, &certificado)?;
            println!("Estado criado em {}.", dados.display());
            println!("Impressão do serviço: {impressao}");
            println!();
            println!("Código de recuperação (só aparece agora; escreve-o em papel):");
            println!();
            println!("    {codigo}");
            println!();
            let ligacao = passarchy_servico::qr::ligacao_recuperacao(&endereco, &impressao, &codigo);
            println!("O mesmo código em QR, com o serviço, para a app ler:");
            println!("{}", passarchy_servico::qr::terminal(&ligacao)?);
            if let Some(f) = pdf {
                let data = passarchy_servico::registos::data_utc(passarchy_servico::agora());
                let conteudo = passarchy_servico::qr::pdf_recuperacao(&endereco, &impressao, &codigo, &data[..10])?;
                let mut ficheiro = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&f)?;
                ficheiro.write_all(&conteudo)?;
                println!("Papel de recuperação em {}: imprime-o e apaga o ficheiro.", f.display());
            }
        }
        Comando::Servir {
            dados,
            endereco,
            firebase,
        } => {
            let registos = Arc::new(Registos::default());
            let avisador: Option<Box<dyn Avisador>> = match firebase {
                Some(conta) => Some(Box::new(AvisadorFirebase(Firebase::ler(&conta, registos.clone())?))),
                None => None,
            };
            let servico = Servico::abrir_com(&dados, avisador, registos)?;
            let config = tls::config_servidor(servico.identidade(), servico.permitidas())?;
            let escuta = tokio::net::TcpListener::bind(&endereco).await?;
            servico.registos.escrever(format!("à escuta em {endereco}"));
            let varredor = servico.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    varredor.varrer().await;
                }
            });
            tokio::select! {
                _ = tls::servir(config, escuta, api::rotas(servico.clone()), servico.permitidas(), servico.registos.clone()) => {}
                _ = tokio::signal::ctrl_c() => servico.registos.escrever("a terminar"),
            }
        }
        Comando::Restaurar {
            copia,
            dados,
            substituir,
        } => {
            let f = Ficheiro::de_json(&fs::read(&copia)?)?;
            if passarchy_servico::ficheiro::caminho(&dados).exists() && !substituir {
                return Err(Erro::Invalido(format!(
                    "já há estado em {}; usa --substituir",
                    dados.display()
                )));
            }
            fs::create_dir_all(&dados)?;
            f.gravar(&dados)?;
            println!(
                "Cópia da versão {} gravada em {}.",
                f.versao,
                dados.display()
            );
            // A identidade TLS não vai nas cópias: um serviço restaurado tem uma nova.
            if !dados.join(passarchy_servico::ficheiro::NOME_IDENTIDADE).exists() {
                let identidade = tls::gerar_identidade(tls::NOME_SERVIDOR)?;
                identidade.gravar(&dados)?;
                println!(
                    "Identidade TLS nova: {}. Fixa-a nos aparelhos e num papel de recuperação novo.",
                    passarchy_servico::hex(&tls::impressao_pem(&identidade.certificado)?)
                );
            }
        }
        Comando::IdentidadeNova { dados } => {
            let mut estado: serde_json::Value = serde_json::from_slice(&fs::read(passarchy_servico::ficheiro::caminho(&dados))?)
                .map_err(|e| Erro::Corrompido(e.to_string()))?;
            if estado["formato"] == 3 {
                if let Some(o) = estado.as_object_mut() {
                    o.remove("identidade");
                }
                estado["formato"] = serde_json::json!(passarchy_servico::ficheiro::FORMATO);
            }
            let f = Ficheiro::de_json(&serde_json::to_vec(&estado).expect("JSON"))?;
            let identidade = tls::gerar_identidade(tls::NOME_SERVIDOR)?;
            identidade.gravar(&dados)?;
            f.gravar(&dados)?;
            println!(
                "Impressão nova do serviço: {}",
                passarchy_servico::hex(&tls::impressao_pem(&identidade.certificado)?)
            );
            println!("Reinicia o serviço e fixa-a nos aparelhos e num papel de recuperação novo.");
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match correr(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
