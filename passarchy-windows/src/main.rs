//! O gestor de passkeys do Passarchy no Windows (o «plugin authenticator» do Windows 11): o Windows
//! entrega-lhe os registos e as entradas dos browsers, e ele pede-os ao serviço, para aprovar num
//! telemóvel, como a chave virtual faz no Linux.
//!
//! - Arrancado pelo Windows com `-PluginActivated` (pelo manifesto do pacote): serve o COM.
//! - Aberto pelo menu Iniciar: regista o gestor no Windows e passa-lhe as passkeys do serviço.
//!   Tem de ser dentro do pacote, que dá a identidade que o Windows pede.
//!
//! A identidade e o serviço são os do comando `passarchy` (`%APPDATA%\passarchy`).

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod gestor;

#[cfg(windows)]
fn main() {
    gestor::main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("O gestor de passkeys só existe no Windows.");
}
