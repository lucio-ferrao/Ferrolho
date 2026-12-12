//! O aparelho HID virtual, pelo /dev/uhid do kernel. O que o browser escreve no hidraw chega aqui
//! como relatórios de saída; o que lhe respondemos vai como relatórios de entrada.
//!
//! Os eventos são a `struct uhid_event` de `linux/uhid.h`: o tipo em 4 bytes e a união, compacta,
//! com o tamanho da maior (o pedido de criação).

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    sync::Mutex,
};

const TAMANHO_EVENTO: usize = 4 + 128 + 64 + 64 + 2 + 2 + 4 * 4 + 4096;

const UHID_OUTPUT: u32 = 6;
const UHID_GET_REPORT: u32 = 9;
const UHID_GET_REPORT_REPLY: u32 = 10;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_SET_REPORT: u32 = 13;
const UHID_SET_REPORT_REPLY: u32 = 14;

const BUS_USB: u16 = 0x03;
const EIO: u16 = 5;

/// pid.codes: o fabricante dos projetos abertos e um dos produtos que reserva a testes.
const FABRICANTE: u32 = 0x1209;
const PRODUTO: u32 = 0x0001;

/// O descritor de uma chave FIDO: a página de uso da FIDO Alliance e relatórios de 64 bytes nos
/// dois sentidos, sem números de relatório. É por esta página que o udev (fido_id) a reconhece e
/// dá acesso ao utilizador da sessão, e que os browsers a procuram.
const DESCRITOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, //       Usage (CTAPHID)
    0xA1, 0x01, //       Collection (Application)
    0x09, 0x20, //         Usage (dados de entrada)
    0x15, 0x00, //         Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //         Report Size (8)
    0x95, 0x40, //         Report Count (64)
    0x81, 0x02, //         Input (Data, Var, Abs)
    0x09, 0x21, //         Usage (dados de saída)
    0x15, 0x00, //         Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //         Report Size (8)
    0x95, 0x40, //         Report Count (64)
    0x91, 0x02, //         Output (Data, Var, Abs)
    0xC0, //             End Collection
];

pub enum Evento {
    /// Um relatório de 64 bytes do browser.
    Saida(Vec<u8>),
    /// Pedidos de relatórios de funcionalidade, que uma chave FIDO não tem: recusam-se.
    PedirRelatorio(u32),
    DefinirRelatorio(u32),
    /// Arranque, abertura e fecho do aparelho: nada a fazer.
    Outro,
}

pub struct Uhid {
    ficheiro: File,
    escrita: Mutex<()>,
}

impl Uhid {
    /// Cria o aparelho; desaparece quando o ficheiro fecha (o programa termina).
    pub fn criar(nome: &str) -> io::Result<Self> {
        let ficheiro = OpenOptions::new().read(true).write(true).open("/dev/uhid")?;
        let u = Uhid {
            ficheiro,
            escrita: Mutex::new(()),
        };
        let mut e = evento(UHID_CREATE2);
        let nome = &nome.as_bytes()[..nome.len().min(127)];
        e[4..4 + nome.len()].copy_from_slice(nome);
        let fisico = b"passarchy";
        e[132..132 + fisico.len()].copy_from_slice(fisico);
        e[260..262].copy_from_slice(&(DESCRITOR.len() as u16).to_le_bytes());
        e[262..264].copy_from_slice(&BUS_USB.to_le_bytes());
        e[264..268].copy_from_slice(&FABRICANTE.to_le_bytes());
        e[268..272].copy_from_slice(&PRODUTO.to_le_bytes());
        e[280..280 + DESCRITOR.len()].copy_from_slice(&DESCRITOR);
        u.escrever(&e)?;
        Ok(u)
    }

    /// Espera pelo evento seguinte do kernel (bloqueia: corre numa thread à parte).
    pub fn ler(&self) -> io::Result<Evento> {
        let mut e = vec![0u8; TAMANHO_EVENTO];
        let n = (&self.ficheiro).read(&mut e)?;
        if n < 12 {
            return Ok(Evento::Outro);
        }
        let numero = || u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        Ok(match u32::from_le_bytes([e[0], e[1], e[2], e[3]]) {
            UHID_OUTPUT => {
                let tamanho = (u16::from_le_bytes([e[4100], e[4101]]) as usize).min(4096);
                let mut dados = e[4..4 + tamanho].to_vec();
                // Sem números de relatório no descritor, o hidraw passa à frente o byte 0.
                if dados.len() == 65 {
                    dados.remove(0);
                }
                Evento::Saida(dados)
            }
            UHID_GET_REPORT => Evento::PedirRelatorio(numero()),
            UHID_SET_REPORT => Evento::DefinirRelatorio(numero()),
            _ => Evento::Outro,
        })
    }

    pub fn enviar(&self, relatorio: &[u8; 64]) -> io::Result<()> {
        let mut e = evento(UHID_INPUT2);
        e[4..6].copy_from_slice(&64u16.to_le_bytes());
        e[6..70].copy_from_slice(relatorio);
        self.escrever(&e)
    }

    /// Recusa um pedido de relatório de funcionalidade; sem resposta, quem pediu fica 5 s à espera.
    pub fn recusar(&self, pedido: &Evento) -> io::Result<()> {
        let (tipo, numero) = match pedido {
            Evento::PedirRelatorio(n) => (UHID_GET_REPORT_REPLY, *n),
            Evento::DefinirRelatorio(n) => (UHID_SET_REPORT_REPLY, *n),
            _ => return Ok(()),
        };
        let mut e = evento(tipo);
        e[4..8].copy_from_slice(&numero.to_le_bytes());
        e[8..10].copy_from_slice(&EIO.to_le_bytes());
        self.escrever(&e)
    }

    fn escrever(&self, e: &[u8]) -> io::Result<()> {
        let _vez = self.escrita.lock().unwrap_or_else(|e| e.into_inner());
        (&self.ficheiro).write_all(e)
    }
}

fn evento(tipo: u32) -> Vec<u8> {
    let mut e = vec![0u8; TAMANHO_EVENTO];
    e[0..4].copy_from_slice(&tipo.to_le_bytes());
    e
}
