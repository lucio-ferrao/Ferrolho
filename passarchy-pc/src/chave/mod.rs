//! A chave de segurança virtual: um aparelho HID FIDO criado pelo /dev/uhid, que o Firefox e o
//! Chrome veem como uma chave USB. Cada registo e cada entrada passa ao serviço como pedido, e a
//! chave espera que um telemóvel o aprove.

mod hid;
mod uhid;

use std::sync::{Arc, Mutex};

use passarchy_servico::{Erro, tls};
use tokio::sync::{mpsc, watch};

use hid::{Mensagem, Montagem, Recebido};
use passarchy_ctap as ctap;
use uhid::{Evento, Uhid};

/// O comando CBOR em curso: um de cada vez, como numa chave real.
struct Ocupado {
    cid: u32,
    numero: u64,
    cancelar: watch::Sender<bool>,
}

struct Chave {
    uhid: Arc<Uhid>,
    servico: Arc<tls::Cliente>,
    montagem: Montagem,
    ocupado: Arc<Mutex<Option<Ocupado>>>,
    numero: u64,
}

/// Cria a chave e atende o browser até o programa ser parado.
pub async fn servir(servico: tls::Cliente) -> Result<(), Erro> {
    let uhid = Arc::new(Uhid::criar("Keyarchy")?);
    eprintln!("chave virtual criada");
    let (tx, mut eventos) = mpsc::channel(64);
    let leitor = uhid.clone();
    std::thread::spawn(move || {
        loop {
            match leitor.ler() {
                Ok(e) => {
                    if tx.blocking_send(e).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("uhid: {e}");
                    break;
                }
            }
        }
    });
    let mut chave = Chave {
        uhid,
        servico: Arc::new(servico),
        montagem: Montagem::default(),
        ocupado: Arc::new(Mutex::new(None)),
        numero: 0,
    };
    while let Some(e) = eventos.recv().await {
        match e {
            Evento::Saida(r) => chave.receber(&r),
            e @ (Evento::PedirRelatorio(_) | Evento::DefinirRelatorio(_)) => chave.uhid.recusar(&e)?,
            Evento::Outro => {}
        }
    }
    Err(Erro::Io(std::io::Error::other("o /dev/uhid deixou de responder")))
}

impl Chave {
    fn receber(&mut self, r: &[u8]) {
        match self.montagem.receber(r) {
            Recebido::Nada => {}
            Recebido::Erro { cid, codigo } => erro(&self.uhid, cid, codigo),
            Recebido::Mensagem(m) => self.mensagem(m),
        }
    }

    fn mensagem(&mut self, m: Mensagem) {
        if m.comando == hid::INIT {
            return self.init(m);
        }
        // Os canais não se guardam: qualquer um serve, menos o 0 e o de difusão.
        if m.cid == hid::DIFUSAO || m.cid == 0 {
            return erro(&self.uhid, m.cid, hid::ERR_INVALID_CHANNEL);
        }
        if m.comando == hid::CANCEL {
            return self.cancelar(m.cid);
        }
        if self.trancado().is_some() {
            return erro(&self.uhid, m.cid, hid::ERR_CHANNEL_BUSY);
        }
        match m.comando {
            hid::PING => enviar(&self.uhid, m.cid, hid::PING, &m.dados),
            hid::WINK => enviar(&self.uhid, m.cid, hid::WINK, &[]),
            hid::CBOR if m.dados.is_empty() => erro(&self.uhid, m.cid, hid::ERR_INVALID_LEN),
            hid::CBOR => self.cbor(m),
            _ => erro(&self.uhid, m.cid, hid::ERR_INVALID_CMD),
        }
    }

    /// Dá um canal novo a quem pede no de difusão; noutro canal, recomeça-o.
    fn init(&mut self, m: Mensagem) {
        if m.dados.len() != 8 {
            return erro(&self.uhid, m.cid, hid::ERR_INVALID_LEN);
        }
        let canal = if m.cid == hid::DIFUSAO {
            canal_novo()
        } else {
            self.cancelar(m.cid);
            m.cid
        };
        let mut d = m.dados;
        d.extend(canal.to_be_bytes());
        // Versão 2 do protocolo, versão 1.0.0 da chave.
        d.extend([2, 1, 0, 0, hid::CAPACIDADE_WINK | hid::CAPACIDADE_CBOR | hid::CAPACIDADE_NMSG]);
        enviar(&self.uhid, m.cid, hid::INIT, &d);
    }

    fn cancelar(&self, cid: u32) {
        if let Some(o) = self.trancado().as_ref().filter(|o| o.cid == cid) {
            let _ = o.cancelar.send(true);
        }
    }

    fn trancado(&self) -> std::sync::MutexGuard<'_, Option<Ocupado>> {
        self.ocupado.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn cbor(&mut self, m: Mensagem) {
        let (tx, rx) = watch::channel(false);
        self.numero += 1;
        let numero = self.numero;
        *self.trancado() = Some(Ocupado {
            cid: m.cid,
            numero,
            cancelar: tx,
        });
        let (uhid_vivo, cid) = (self.uhid.clone(), m.cid);
        let mut t = ctap::Transacao {
            servico: self.servico.clone(),
            vivo: Box::new(move |estado| enviar(&uhid_vivo, cid, hid::KEEPALIVE, &[estado])),
            cancelar: rx,
            maximo: hid::MAXIMO,
        };
        let ocupado = self.ocupado.clone();
        let uhid = self.uhid.clone();
        tokio::spawn(async move {
            let resposta = t.executar(&m.dados).await;
            // O canal fica livre antes da resposta: o browser pode mandar logo o comando seguinte.
            {
                let mut o = ocupado.lock().unwrap_or_else(|e| e.into_inner());
                if o.as_ref().is_some_and(|o| o.numero == numero) {
                    *o = None;
                }
            }
            enviar(&uhid, m.cid, hid::CBOR, &resposta);
        });
    }
}

fn canal_novo() -> u32 {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("gerador de números aleatórios do sistema");
        let c = u32::from_be_bytes(b);
        if c != 0 && c != hid::DIFUSAO {
            return c;
        }
    }
}

/// Manda uma mensagem ao browser, partida em relatórios.
fn enviar(uhid: &Uhid, cid: u32, comando: u8, dados: &[u8]) {
    for r in hid::relatorios(cid, comando, dados) {
        if let Err(e) = uhid.enviar(&r) {
            eprintln!("uhid: {e}");
            return;
        }
    }
}

fn erro(uhid: &Uhid, cid: u32, codigo: u8) {
    enviar(uhid, cid, hid::ERRO, &[codigo]);
}
