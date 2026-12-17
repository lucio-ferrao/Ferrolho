//! Os processos à volta deste: o pai, o pai de outro, e a linha de comandos de cada um. Servem o
//! contexto dos pedidos, o comando que o telemóvel mostra (`git push`, `aws s3 ls`): informam, não
//! garantem, porque um programa do mesmo utilizador pode fazer-se passar por outro.

pub use sistema::{argumentos, pai, pai_deste};

/// O comando que o Claude Code mandou correr, tirado do invólucro em que o corre:
/// `bash -c 'source <…/.claude/shell-snapshots/…> … && eval '<comando>' [< /dev/null] && pwd -P >| <ficheiro>'`,
/// cerca de 550 caracteres à volta do que interessa. Se o fim não for exatamente esse, `None`: o
/// que vier depois do comando também corre, e mostra-se tudo.
pub fn do_claude_code(argumentos: &[String]) -> Option<String> {
    let [shell, c, fonte] = argumentos else { return None };
    let shell = shell.rsplit('/').next().unwrap_or(shell);
    if !matches!(shell, "bash" | "sh" | "zsh") || c != "-c" {
        return None;
    }
    let snapshot = fonte.strip_prefix("source ")?.split(' ').next()?;
    if !snapshot.contains("/.claude/shell-snapshots/") {
        return None;
    }
    let (_, resto) = fonte.split_once(" && eval ")?;
    let (comando, resto) = palavra(resto)?;
    let resto = resto.trim_start();
    let resto = resto.strip_prefix("< /dev/null").unwrap_or(resto).trim_start();
    let ficheiro = resto.strip_prefix("&& pwd -P >| ")?;
    if ficheiro.is_empty() || ficheiro.contains(|c: char| c.is_whitespace() || ";&|<>$`\\'\"(){}".contains(c)) {
        return None;
    }
    Some(comando)
}

/// A primeira palavra de shell de `texto` (plicas, aspas e `\`), já sem eles, e o que fica depois.
fn palavra(texto: &str) -> Option<(String, &str)> {
    let mut saida = String::new();
    let mut letras = texto.char_indices();
    while let Some((i, c)) = letras.next() {
        match c {
            '\'' => loop {
                match letras.next()? {
                    (_, '\'') => break,
                    (_, c) => saida.push(c),
                }
            },
            '"' => loop {
                match letras.next()? {
                    (_, '"') => break,
                    (_, '\\') => {
                        let (_, c) = letras.next()?;
                        if !"$`\"\\\n".contains(c) {
                            saida.push('\\');
                        }
                        saida.push(c);
                    }
                    (_, c) => saida.push(c),
                }
            },
            '\\' => saida.push(letras.next()?.1),
            c if c.is_whitespace() => return Some((saida, &texto[i..])),
            c => saida.push(c),
        }
    }
    Some((saida, ""))
}

#[cfg(test)]
mod testes {
    use super::*;

    const ANTES: &str = "source /home/lef/.claude/shell-snapshots/snapshot-bash-1796911835994-8hegxx.sh 2>/dev/null || true && \\builtin shopt -u extglob 2>/dev/null || true && { \\builtin unalias -- 'which'; \\builtin unset -f -- 'which'; } >/dev/null 2>&1 || true && { \\builtin unalias -- 'unsetenv'; \\builtin unset -f -- 'unsetenv'; } >/dev/null 2>&1 || true && eval ";

    fn bash(fonte: &str) -> Vec<String> {
        vec!["/bin/bash".into(), "-c".into(), fonte.into()]
    }

    #[test]
    fn comando_dentro_do_involucro_do_claude_code() {
        let interior = r#"'ssh solmaior '"'"'cd ~/solx && aws/distribute bo1 a7da5ce4'"'"' 2>&1 | tail -15'"#;
        let fim = " < /dev/null && pwd -P >| /home/lef/.cache/claude-tmp/claude-1e73-cwd";
        assert_eq!(
            do_claude_code(&bash(&format!("{ANTES}{interior}{fim}"))).as_deref(),
            Some("ssh solmaior 'cd ~/solx && aws/distribute bo1 a7da5ce4' 2>&1 | tail -15")
        );
        // Sem o `< /dev/null` (quando o comando lê do stdin), e com aspas e mudanças de linha.
        let interior = "'echo \"a b\"\ncat <<EOF\nx\nEOF'";
        let fim = " && pwd -P >| /home/lef/.cache/claude-tmp/claude-ab12-cwd";
        assert_eq!(
            do_claude_code(&bash(&format!("{ANTES}{interior}{fim}"))).as_deref(),
            Some("echo \"a b\"\ncat <<EOF\nx\nEOF")
        );
    }

    #[test]
    fn fora_do_involucro_mostra_se_tudo() {
        let fim = " < /dev/null && pwd -P >| /tmp/claude-cwd";
        for fonte in [
            // Depois do comando, mais alguma coisa que também corre.
            format!("{ANTES}'ls' < /dev/null && pwd -P >| /tmp/x && rm -f y"),
            format!("{ANTES}'ls' ; rm -f y{fim}"),
            format!("{ANTES}'ls' < /dev/null && pwd -P >| $(rm y)"),
            // Outro script, sem o snapshot do Claude Code.
            format!("source /tmp/x.sh && eval 'ls'{fim}"),
            "ls -la".to_string(),
        ] {
            assert_eq!(do_claude_code(&bash(&fonte)), None, "{fonte}");
        }
        assert_eq!(do_claude_code(&["python3".into(), "-c".into(), format!("{ANTES}'ls'{fim}")]), None);
    }
}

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
