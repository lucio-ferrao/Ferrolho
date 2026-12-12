//! Os registos do serviço: vão para o stderr e ficam os últimos em memória, para a API.
//! Nunca levam segredos: nem códigos, nem chaves, nem resumos de pedidos.

use std::{collections::VecDeque, sync::Mutex};

const MAXIMO: usize = 500;

#[derive(Default)]
pub struct Registos {
    linhas: Mutex<VecDeque<String>>,
}

impl Registos {
    pub fn escrever(&self, texto: impl AsRef<str>) {
        let linha = format!("{} {}", data_utc(crate::agora()), texto.as_ref());
        eprintln!("{linha}");
        let mut linhas = self.linhas.lock().unwrap();
        if linhas.len() == MAXIMO {
            linhas.pop_front();
        }
        linhas.push_back(linha);
    }

    pub fn ultimos(&self) -> Vec<String> {
        self.linhas.lock().unwrap().iter().cloned().collect()
    }
}

/// Segundos desde 1970 em `AAAA-MM-DDTHH:MM:SSZ` (algoritmo dos dias civis de Howard Hinnant).
pub fn data_utc(segundos: u64) -> String {
    let dias = (segundos / 86_400) as i64;
    let resto = segundos % 86_400;
    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dia = doy - (153 * mp + 2) / 5 + 1;
    let mes = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = yoe + era * 400 + i64::from(mes <= 2);
    format!(
        "{ano:04}-{mes:02}-{dia:02}T{:02}:{:02}:{:02}Z",
        resto / 3_600,
        resto % 3_600 / 60,
        resto % 60
    )
}

#[cfg(test)]
mod testes {
    #[test]
    fn data() {
        assert_eq!(super::data_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::data_utc(1_796_701_108), "2026-12-08T03:38:28Z");
    }
}
