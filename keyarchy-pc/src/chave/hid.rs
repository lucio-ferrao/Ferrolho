//! O transporte CTAPHID: cada mensagem vai partida em relatórios de 64 bytes, todos com o canal à
//! frente. O primeiro leva o comando e o tamanho; os seguintes, um número de sequência.

use std::time::{Duration, Instant};

pub const TAMANHO: usize = 64;
/// O canal de quem ainda não tem canal: só serve para pedir um (INIT).
pub const DIFUSAO: u32 = 0xFFFF_FFFF;

pub const PING: u8 = 0x81;
pub const INIT: u8 = 0x86;
pub const WINK: u8 = 0x88;
pub const CBOR: u8 = 0x90;
pub const CANCEL: u8 = 0x91;
pub const KEEPALIVE: u8 = 0xBB;
pub const ERRO: u8 = 0xBF;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;

pub const CAPACIDADE_WINK: u8 = 0x01;
pub const CAPACIDADE_CBOR: u8 = 0x04;
/// Sem as mensagens U2F (CTAP1).
pub const CAPACIDADE_NMSG: u8 = 0x08;

const DADOS_PRIMEIRO: usize = TAMANHO - 7;
const DADOS_SEGUINTE: usize = TAMANHO - 5;
/// A maior mensagem possível: o primeiro relatório e 128 de continuação.
pub const MAXIMO: usize = DADOS_PRIMEIRO + 128 * DADOS_SEGUINTE;

/// O máximo entre dois relatórios da mesma mensagem; depois disso, a mensagem é abandonada.
const PRAZO_CONTINUACAO: Duration = Duration::from_millis(500);

#[derive(Debug)]
pub struct Mensagem {
    pub cid: u32,
    pub comando: u8,
    pub dados: Vec<u8>,
}

#[derive(Debug)]
pub enum Recebido {
    Mensagem(Mensagem),
    Nada,
    Erro { cid: u32, codigo: u8 },
}

struct Parcial {
    cid: u32,
    comando: u8,
    total: usize,
    dados: Vec<u8>,
    seq: u8,
    ultimo: Instant,
}

/// Junta os relatórios de uma mensagem. Só há uma a meio de cada vez, como numa chave real.
#[derive(Default)]
pub struct Montagem {
    parcial: Option<Parcial>,
}

impl Montagem {
    pub fn receber(&mut self, r: &[u8]) -> Recebido {
        if r.len() < 5 {
            return Recebido::Nada;
        }
        let cid = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
        if self.parcial.as_ref().is_some_and(|p| p.ultimo.elapsed() > PRAZO_CONTINUACAO) {
            self.parcial = None;
        }
        if r[4] & 0x80 == 0 {
            return self.continuacao(cid, r[4], &r[5..]);
        }
        let comando = r[4];
        if r.len() < 7 {
            return Recebido::Erro { cid, codigo: ERR_INVALID_LEN };
        }
        if self.parcial.as_ref().is_some_and(|p| p.cid != cid) && comando != INIT {
            return Recebido::Erro { cid, codigo: ERR_CHANNEL_BUSY };
        }
        let total = u16::from_be_bytes([r[5], r[6]]) as usize;
        if total > MAXIMO {
            return Recebido::Erro { cid, codigo: ERR_INVALID_LEN };
        }
        let dados: Vec<u8> = r[7..].iter().take(total).copied().collect();
        if dados.len() == total {
            if self.parcial.as_ref().is_some_and(|p| p.cid == cid) {
                self.parcial = None;
            }
            return Recebido::Mensagem(Mensagem { cid, comando, dados });
        }
        if comando == INIT {
            return Recebido::Erro { cid, codigo: ERR_INVALID_LEN };
        }
        self.parcial = Some(Parcial {
            cid,
            comando,
            total,
            dados,
            seq: 0,
            ultimo: Instant::now(),
        });
        Recebido::Nada
    }

    fn continuacao(&mut self, cid: u32, seq: u8, resto: &[u8]) -> Recebido {
        // Uma continuação sem mensagem começada é resto de uma abandonada: ignora-se.
        let Some(p) = self.parcial.as_mut() else {
            return Recebido::Nada;
        };
        if p.cid != cid {
            return Recebido::Erro { cid, codigo: ERR_CHANNEL_BUSY };
        }
        if seq != p.seq {
            self.parcial = None;
            return Recebido::Erro { cid, codigo: ERR_INVALID_SEQ };
        }
        let falta = p.total - p.dados.len();
        p.dados.extend(resto.iter().take(falta));
        p.seq += 1;
        p.ultimo = Instant::now();
        if p.dados.len() < p.total {
            return Recebido::Nada;
        }
        let p = self.parcial.take().expect("mensagem a meio");
        Recebido::Mensagem(Mensagem {
            cid: p.cid,
            comando: p.comando,
            dados: p.dados,
        })
    }
}

/// Parte uma mensagem em relatórios.
pub fn relatorios(cid: u32, comando: u8, dados: &[u8]) -> Vec<[u8; TAMANHO]> {
    let mut v = Vec::with_capacity(1 + dados.len() / DADOS_SEGUINTE);
    let mut r = [0u8; TAMANHO];
    r[0..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = comando;
    r[5..7].copy_from_slice(&(dados.len() as u16).to_be_bytes());
    let n = dados.len().min(DADOS_PRIMEIRO);
    r[7..7 + n].copy_from_slice(&dados[..n]);
    v.push(r);
    for (seq, bloco) in dados[n..].chunks(DADOS_SEGUINTE).enumerate() {
        let mut r = [0u8; TAMANHO];
        r[0..4].copy_from_slice(&cid.to_be_bytes());
        r[4] = seq as u8;
        r[5..5 + bloco.len()].copy_from_slice(bloco);
        v.push(r);
    }
    v
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn mensagem_grande_vai_e_volta() {
        let dados: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
        let rs = relatorios(0x0102_0304, CBOR, &dados);
        assert_eq!(rs.len(), 1 + (300 - 57usize).div_ceil(59));
        let mut m = Montagem::default();
        let (ultimo, antes) = rs.split_last().unwrap();
        for r in antes {
            assert!(matches!(m.receber(r), Recebido::Nada));
        }
        match m.receber(ultimo) {
            Recebido::Mensagem(msg) => {
                assert_eq!(msg.cid, 0x0102_0304);
                assert_eq!(msg.comando, CBOR);
                assert_eq!(msg.dados, dados);
            }
            outro => panic!("{outro:?}"),
        }
    }

    #[test]
    fn sequencia_errada_e_outro_canal() {
        let rs = relatorios(7, CBOR, &[1; 100]);
        let mut m = Montagem::default();
        m.receber(&rs[0]);
        // Outro canal a meio da mensagem: ocupado.
        let outro = relatorios(8, PING, &[1]);
        assert!(matches!(m.receber(&outro[0]), Recebido::Erro { cid: 8, codigo: ERR_CHANNEL_BUSY }));
        // Continuação com a sequência errada.
        let mut r = rs[1];
        r[4] = 3;
        assert!(matches!(m.receber(&r), Recebido::Erro { cid: 7, codigo: ERR_INVALID_SEQ }));
    }
}
