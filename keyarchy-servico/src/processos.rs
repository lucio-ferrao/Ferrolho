//! Os processos à volta deste: o pai, o pai de outro, e a linha de comandos de cada um. Servem o
//! contexto dos pedidos, o comando que o telemóvel mostra (`git push`, `aws s3 ls`): informam, não
//! garantem, porque um programa do mesmo utilizador pode fazer-se passar por outro.

pub use sistema::{argumentos, pai, pai_deste};

/// No Linux: pelo `/proc`.
#[cfg(unix)]
mod sistema {
    use std::fs;

    pub fn pai_deste() -> u32 {
        std::os::unix::process::parent_id()
    }

    pub fn pai(pid: u32) -> Option<u32> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Depois do nome entre parênteses (que pode ter espaços): o estado e o pai.
        stat[stat.rfind(')')? + 1..].split_whitespace().nth(1)?.parse().ok()
    }

    pub fn argumentos(pid: u32) -> Vec<String> {
        let bytes = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if bytes.is_empty() {
            return vec![];
        }
        // Os argumentos acabam todos em NUL; só o último NUL não separa nada.
        bytes
            .strip_suffix(&[0])
            .unwrap_or(&bytes)
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect()
    }
}

/// No Windows: o pai pela lista do Toolhelp e a linha de comandos de outro processo pelo
/// `NtQueryInformationProcess`, partida em argumentos como o Windows a parte.
#[cfg(windows)]
mod sistema {
    use windows_sys::{
        Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation},
        Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE, LocalFree, UNICODE_STRING},
            System::{
                Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
                Threading::{GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
            },
            UI::Shell::CommandLineToArgvW,
        },
    };

    pub fn pai_deste() -> u32 {
        // SAFETY: não mexe em memória.
        pai(unsafe { GetCurrentProcessId() }).unwrap_or(0)
    }

    pub fn pai(pid: u32) -> Option<u32> {
        // SAFETY: a fotografia dos processos fecha-se no fim; a entrada leva o seu tamanho.
        unsafe {
            let s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if s == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            let mut encontrado = None;
            let mut ok = Process32FirstW(s, &mut e);
            while ok != 0 {
                if e.th32ProcessID == pid {
                    encontrado = Some(e.th32ParentProcessID);
                    break;
                }
                ok = Process32NextW(s, &mut e);
            }
            CloseHandle(s);
            encontrado.filter(|p| *p != 0)
        }
    }

    pub fn argumentos(pid: u32) -> Vec<String> {
        // SAFETY: o processo abre-se só para consulta e fecha-se; o buffer (alinhado a 8, de u64)
        // recebe um UNICODE_STRING seguido do texto, que o Windows diz caber; a lista do
        // CommandLineToArgvW liberta-se com LocalFree.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return vec![];
            }
            let mut buf = vec![0u64; 1024];
            let mut n = 0u32;
            let mut r = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut n);
            if r < 0 && n as usize > buf.len() * 8 {
                buf = vec![0u64; (n as usize).div_ceil(8)];
                r = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut n);
            }
            CloseHandle(h);
            if r < 0 {
                return vec![];
            }
            let u = &*buf.as_ptr().cast::<UNICODE_STRING>();
            if u.Buffer.is_null() || u.Length == 0 {
                return vec![];
            }
            let mut texto = std::slice::from_raw_parts(u.Buffer, usize::from(u.Length / 2)).to_vec();
            texto.push(0);
            let mut quantos = 0;
            let lista = CommandLineToArgvW(texto.as_ptr(), &mut quantos);
            if lista.is_null() {
                return vec![String::from_utf16_lossy(&texto[..texto.len() - 1])];
            }
            let argumentos = (0..quantos.max(0) as usize)
                .map(|i| {
                    let p = *lista.add(i);
                    let mut l = 0;
                    while *p.add(l) != 0 {
                        l += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, l))
                })
                .collect();
            LocalFree(lista.cast());
            argumentos
        }
    }
}
