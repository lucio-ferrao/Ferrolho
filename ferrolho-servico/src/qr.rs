//! Os códigos QR que a app lê (a ligação ao serviço e o papel de recuperação) e o PDF do papel.

use qrcode::{Color, QrCode, render::unicode};

use crate::Erro;

/// O papel de recuperação: o serviço (endereço e impressão) e o código. Num telemóvel novo, a app
/// lê-o, liga-se ao serviço com a identidade derivada do código e regista-se sem mais nada.
pub fn ligacao_recuperacao(endereco: &str, impressao: &str, codigo: &str) -> String {
    format!("passarchy://recuperar?endereco={endereco}&impressao={impressao}&codigo={codigo}")
}

fn codigo_qr(texto: &str) -> Result<QrCode, Erro> {
    QrCode::new(texto.as_bytes()).map_err(|e| Erro::Invalido(e.to_string()))
}

/// O QR em blocos Unicode, para o terminal (claro sobre escuro, como os terminais costumam estar).
pub fn terminal(texto: &str) -> Result<String, Erro> {
    Ok(codigo_qr(texto)?
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

/// Texto para uma string literal de PDF, em WinAnsi (os acentos do português cabem lá), com os
/// caracteres especiais escapados em octal.
fn texto_pdf(texto: &str) -> String {
    let mut s = String::new();
    for c in texto.chars() {
        let byte = match c {
            '(' | ')' | '\\' => {
                s.push('\\');
                s.push(c);
                continue;
            }
            ' '..='~' => {
                s.push(c);
                continue;
            }
            '\u{a0}'..='\u{ff}' => c as u32 as u8,
            '—' => 0x97,
            '–' => 0x96,
            '…' => 0x85,
            '’' => 0x92,
            _ => b'?',
        };
        s.push_str(&format!("\\{byte:03o}"));
    }
    s
}

/// Uma página A4 em PDF com o QR de recuperação, o código por extenso, o serviço e as instruções.
pub fn pdf_recuperacao(endereco: &str, impressao: &str, codigo: &str, data: &str) -> Result<Vec<u8>, Erro> {
    let qr = codigo_qr(&ligacao_recuperacao(endereco, impressao, codigo))?;
    let n = qr.width();
    let cores = qr.to_colors();

    let mut c = String::new();
    let mut linha = |fonte: &str, tamanho: f32, x: f32, y: f32, texto: &str| {
        c.push_str(&format!(
            "BT /{fonte} {tamanho} Tf {x:.1} {y:.1} Td ({}) Tj ET\n",
            texto_pdf(texto)
        ));
    };
    linha("F2", 20.0, 50.0, 780.0, "Ferrolho — código de recuperação");
    linha("F1", 11.0, 50.0, 752.0, &format!("Serviço: {endereco}"));
    linha("F1", 11.0, 50.0, 734.0, "Impressão do serviço:");
    linha("F3", 9.0, 50.0, 720.0, impressao);

    // Os códigos por extenso, em letra de largura fixa e centrados (Courier: 0,6 da altura).
    let largura_codigo = codigo.chars().count() as f32 * 0.6 * 16.0;
    linha("F3", 16.0, (595.0 - largura_codigo) / 2.0, 368.0, codigo);

    let instrucoes = [
        "Para registar um telemóvel novo só com este papel: na app Ferrolho,",
        "carrega em «Ler código QR» e lê o código acima.",
        "No PC, o código também aprova registos e revogações de aparelhos (--codigo).",
        "",
        "Quem tiver este papel consegue registar um telemóvel e usar todas as tuas passkeys.",
        "Guarda-o fora de casa e não o fotografes.",
        "",
        &format!("Criado em {data}."),
    ];
    let mut y = 330.0;
    for t in instrucoes {
        linha("F1", 11.0, 50.0, y, t);
        y -= 16.0;
    }

    // O QR: 300 pt de lado, centrado, com a margem branca de 4 módulos.
    let lado = 300.0_f32;
    let modulo = lado / (n + 8) as f32;
    let x0 = (595.0 - lado) / 2.0 + 4.0 * modulo;
    let topo = 700.0 - 4.0 * modulo;
    c.push_str("0 g\n");
    for (i, cor) in cores.iter().enumerate() {
        if *cor == Color::Dark {
            let (col, lin) = (i % n, i / n);
            c.push_str(&format!(
                "{:.2} {:.2} {:.2} {:.2} re f\n",
                x0 + col as f32 * modulo,
                topo - (lin + 1) as f32 * modulo,
                modulo,
                modulo
            ));
        }
    }

    let objetos = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R \
         /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> >>"
            .to_string(),
        format!("<< /Length {} >>\nstream\n{c}endstream", c.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".to_string(),
    ];
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut posicoes = Vec::new();
    for (i, o) in objetos.iter().enumerate() {
        posicoes.push(pdf.len());
        pdf.extend(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = pdf.len();
    pdf.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objetos.len() + 1).as_bytes());
    for p in posicoes {
        pdf.extend(format!("{p:010} 00000 n \n").as_bytes());
    }
    pdf.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objetos.len() + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}
