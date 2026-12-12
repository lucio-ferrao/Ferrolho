//! Ferramenta do módulo PAM:
//! - `passarchy-pam-teste fixar <pasta>`: fixa as chaves de aprovação dos telemóveis registados;
//! - `passarchy-pam-teste <pasta> <comando…>`: corre a autorização do módulo sem o sudo.

use std::{path::Path, process::ExitCode, time::Duration};

use pam_passarchy::{Decisao, autorizar, fixar};
use passarchy_servico::servico::comando_de;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("fixar") {
        let Some(config) = args.get(1) else {
            eprintln!("uso: passarchy-pam-teste fixar <pasta>");
            return ExitCode::FAILURE;
        };
        return match fixar(Path::new(config)) {
            Ok(nomes) => {
                println!("Telemóveis fixados: {}", nomes.join(", "));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let Some((config, comando)) = args.split_first() else {
        eprintln!("uso: passarchy-pam-teste <pasta de config> <comando…> | fixar <pasta>");
        return ExitCode::FAILURE;
    };
    let utilizador = std::env::var("USER").unwrap_or_default();
    let Some(comando) = comando_de(comando) else {
        eprintln!("comando comprido demais para o mostrar inteiro");
        return ExitCode::FAILURE;
    };
    let d = autorizar(Path::new(config), "sudo", &utilizador, &comando, Duration::from_secs(60), &|t| eprintln!("{t}"));
    println!("{d:?}");
    if d == Decisao::Aprovado { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
