//! A criptografia das cópias: cada chave guardada (a de uma passkey ou a mestra) tem cópias, e cada
//! cópia está cifrada com uma chave que sai de um acordo ECDH (P-256) entre uma chave efémera,
//! gerada ao trancar e logo esquecida, e a metade pública do destino:
//! - **telemóvel:** a metade privada está no Keystore e só trabalha depois da impressão digital.
//!   Para abrir, o serviço disfarça a metade pública efémera `C` com um escalar aleatório `r` e
//!   manda `r·C`; o Keystore devolve o `x` de `s·r·C`; o serviço tira o disfarce com `r⁻¹` e fica
//!   com o `x` de `s·C`. O telemóvel nunca vê a chave nem um valor que sirva duas vezes, e quem
//!   apanhar a resposta sem `r` não abre nada (troca McCallum-Relyea, a do Tang/Clevis).
//! - **chave mestra e código de recuperação:** a metade privada está no próprio serviço (a mestra,
//!   depois de aberta) ou deriva do código em papel; o serviço faz o acordo ele próprio.
//!
//! Fazer uma cópia só precisa da metade pública do destino.

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use p256::{
    AffinePoint, NonZeroScalar, ProjectivePoint, PublicKey, SecretKey,
    elliptic_curve::{point::AffineCoordinates, sec1::ToSec1Point},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Erro, b64, de_b64};

pub type Chave = Zeroizing<[u8; 32]>;

const TAM_NONCE: usize = 24;
const INFO_CADEADO: &[u8] = b"passarchy cadeado v1";
const INFO_RECUPERACAO: &[u8] = b"passarchy recuperacao v1";
const INFO_RECUPERACAO_TLS: &[u8] = b"passarchy recuperacao tls v1";
const BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Bytes aleatórios do código de recuperação: 160 bits, 32 caracteres.
const TAM_CODIGO: usize = 20;

pub fn aleatorio<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("gerador de números aleatórios do sistema");
    b
}

pub fn chave_nova() -> Chave {
    Zeroizing::new(aleatorio())
}

/// Cifra com XChaCha20-Poly1305; devolve o nonce seguido do texto cifrado.
pub fn cifrar(chave: &[u8; 32], dados: &[u8], aad: &[u8]) -> Vec<u8> {
    let cifra = XChaCha20Poly1305::new(chave.into());
    let nonce: [u8; TAM_NONCE] = aleatorio();
    let mut saida = nonce.to_vec();
    saida.extend(
        cifra
            .encrypt(&XNonce::from(nonce), Payload { msg: dados, aad })
            .expect("cifrar"),
    );
    saida
}

pub fn decifrar(chave: &[u8; 32], cifrado: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, Erro> {
    if cifrado.len() < TAM_NONCE {
        return Err(Erro::Corrompido("cifra curta".into()));
    }
    let (nonce, resto) = cifrado.split_at(TAM_NONCE);
    let nonce: [u8; TAM_NONCE] = nonce.try_into().expect("24 bytes");
    XChaCha20Poly1305::new(chave.into())
        .decrypt(&XNonce::from(nonce), Payload { msg: resto, aad })
        .map(Zeroizing::new)
        .map_err(|_| Erro::ChaveErrada)
}

fn derivar(ikm: &[u8], sal: &[u8], info: &[u8]) -> Chave {
    let mut saida = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(sal), ikm)
        .expand(info, saida.as_mut())
        .expect("32 bytes cabem no HKDF");
    saida
}

pub fn escalar_aleatorio() -> NonZeroScalar {
    loop {
        if let Ok(s) = SecretKey::from_slice(&aleatorio::<32>()) {
            return s.to_nonzero_scalar();
        }
    }
}

/// A chave pública em SubjectPublicKeyInfo (DER): o início fixo do P-256 e o ponto.
pub fn spki(p: &PublicKey) -> Vec<u8> {
    const INICIO: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut v = INICIO.to_vec();
    v.extend(ponto_sec1(p));
    v
}

pub fn ponto_sec1(p: &PublicKey) -> Vec<u8> {
    p.to_sec1_point(false).as_bytes().to_vec()
}

pub fn ler_ponto(bytes: &[u8]) -> Result<PublicKey, Erro> {
    PublicKey::from_sec1_bytes(bytes).map_err(|_| Erro::Invalido("ponto P-256 inválido".into()))
}

fn x_de(p: &AffinePoint) -> [u8; 32] {
    p.x().into()
}

/// O que fica gravado de um cadeado.
pub struct Trancado {
    /// `C`, a metade pública efémera (SEC1 sem compressão).
    pub efemera: Vec<u8>,
    /// A chave mestra cifrada.
    pub embrulho: Vec<u8>,
}

fn aad_cadeado(id: &str, efemera: &[u8]) -> Vec<u8> {
    let mut aad = id.as_bytes().to_vec();
    aad.push(0);
    aad.extend(efemera);
    aad
}

/// Tranca `mestra` para o dono de `destino`.
pub fn trancar(mestra: &[u8; 32], destino: &PublicKey, id: &str) -> Trancado {
    let c = escalar_aleatorio();
    let efemera = PublicKey::from_secret_scalar(&c);
    let partilhado = (ProjectivePoint::from(*destino.as_affine()) * *c).to_affine();
    let kek = derivar(&x_de(&partilhado), id.as_bytes(), INFO_CADEADO);
    let efemera = ponto_sec1(&efemera);
    let embrulho = cifrar(&kek, mestra, &aad_cadeado(id, &efemera));
    Trancado { efemera, embrulho }
}

/// Abre um cadeado com o `x` do acordo já feito.
pub fn abrir(id: &str, efemera: &[u8], embrulho: &[u8], x: &[u8; 32]) -> Result<Chave, Erro> {
    let kek = derivar(x, id.as_bytes(), INFO_CADEADO);
    let aberto = decifrar(&kek, embrulho, &aad_cadeado(id, efemera))?;
    let mestra: [u8; 32] = aberto
        .as_slice()
        .try_into()
        .map_err(|_| Erro::Corrompido("chave mestra com tamanho errado".into()))?;
    Ok(Zeroizing::new(mestra))
}

/// Disfarça a metade pública efémera de um cadeado: devolve `r` (fica só na memória) e `r·C`.
pub fn disfarcar(efemera: &[u8]) -> Result<(NonZeroScalar, Vec<u8>), Erro> {
    let c = ler_ponto(efemera)?;
    let r = escalar_aleatorio();
    let disfarcado = PublicKey::from_affine((ProjectivePoint::from(*c.as_affine()) * *r).to_affine())
        .map_err(|_| Erro::Invalido("ponto no infinito".into()))?;
    Ok((r, ponto_sec1(&disfarcado)))
}

/// Tira o disfarce à resposta do telemóvel (o `x` de `s·r·C`) e devolve o `x` de `s·C`.
///
/// O Keystore só devolve o `x`; qualquer dos dois pontos com esse `x` serve, porque `P` e `-P`
/// multiplicados pelo mesmo escalar dão pontos com o mesmo `x`.
pub fn tirar_disfarce(r: &NonZeroScalar, x: &[u8]) -> Result<[u8; 32], Erro> {
    if x.len() != 32 {
        return Err(Erro::Invalido("a resposta tem de ter 32 bytes".into()));
    }
    let mut comprimido = vec![0x02];
    comprimido.extend(x);
    let p = ler_ponto(&comprimido)?;
    // r não é zero, por isso tem sempre inverso.
    let r_inv: p256::Scalar = Option::from(r.invert()).expect("inverso de um escalar não nulo");
    Ok(x_de(&(ProjectivePoint::from(*p.as_affine()) * r_inv).to_affine()))
}

/// Dados selados para uma chave pública (ECIES): a chave efémera e a cifra, em base64url.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Selado {
    pub efemera: String,
    pub cifra: String,
}

/// Sela `dados` para a chave pública `destino` (SEC1): uma chave efémera, o `x` do acordo, HKDF
/// (sal: a efémera; info: o `rotulo`) e ChaCha20-Poly1305 com o nonce a zeros, que cada chave
/// serve uma só vez. O `rotulo` vai também nos dados autenticados. Ao contrário das cópias das
/// passkeys, isto abre-se no próprio telemóvel, com o Keystore e o javax.crypto (sem XChaCha).
pub fn selar(destino: &[u8], rotulo: &str, dados: &[u8]) -> Result<Selado, Erro> {
    let e = escalar_aleatorio();
    let efemera = ponto_sec1(&PublicKey::from_secret_scalar(&e));
    let x = Zeroizing::new(acordo(&e, destino)?);
    let chave = derivar(x.as_ref(), &efemera, rotulo.as_bytes());
    let cifra = ChaCha20Poly1305::new((&*chave).into())
        .encrypt(&Nonce::from([0u8; 12]), Payload { msg: dados, aad: rotulo.as_bytes() })
        .expect("cifrar");
    Ok(Selado {
        efemera: b64(&efemera),
        cifra: b64(&cifra),
    })
}

/// Abre um [`Selado`] com o `x` do acordo entre a chave de destino e a efémera.
pub fn abrir_selado_x(x: &[u8; 32], s: &Selado, rotulo: &str) -> Result<Zeroizing<Vec<u8>>, Erro> {
    let chave = derivar(x, &de_b64(&s.efemera)?, rotulo.as_bytes());
    ChaCha20Poly1305::new((&*chave).into())
        .decrypt(&Nonce::from([0u8; 12]), Payload { msg: &de_b64(&s.cifra)?, aad: rotulo.as_bytes() })
        .map(Zeroizing::new)
        .map_err(|_| Erro::ChaveErrada)
}

/// Abre um [`Selado`] com a metade privada do destino.
pub fn abrir_selado(segredo: &NonZeroScalar, s: &Selado, rotulo: &str) -> Result<Zeroizing<Vec<u8>>, Erro> {
    let x = Zeroizing::new(acordo(segredo, &de_b64(&s.efemera)?)?);
    abrir_selado_x(&x, s, rotulo)
}

/// Um par novo, para quem precise de receber algo selado: o escalar e a metade pública (SEC1,
/// base64url).
pub fn par_novo() -> (NonZeroScalar, String) {
    let s = escalar_aleatorio();
    let publica = b64(&ponto_sec1(&PublicKey::from_secret_scalar(&s)));
    (s, publica)
}

/// O resumo de um [`Selado`] que se assina: o SHA-256 de `efemera\ncifra`, em base64url.
pub fn resumo_selado(s: &Selado) -> String {
    b64(&Sha256::digest(format!("{}\n{}", s.efemera, s.cifra)))
}

/// O que o telemóvel faz no Keystore: o `x` de `s·ponto`. Aqui para os testes e para quem
/// precisar de simular um telemóvel.
pub fn acordo(s: &NonZeroScalar, ponto: &[u8]) -> Result<[u8; 32], Erro> {
    let p = ler_ponto(ponto)?;
    Ok(x_de(&(ProjectivePoint::from(*p.as_affine()) * **s).to_affine()))
}

/// Um código de recuperação novo, em base32 de Crockford e em grupos de 4: `XXXX-XXXX-…`.
pub fn codigo_novo() -> String {
    let bytes: [u8; TAM_CODIGO] = aleatorio();
    let mut letras = String::new();
    let mut acumulado: u32 = 0;
    let mut bits = 0;
    for b in bytes {
        acumulado = (acumulado << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            letras.push(BASE32[((acumulado >> bits) & 31) as usize] as char);
        }
    }
    letras
        .as_bytes()
        .chunks(4)
        .map(|g| std::str::from_utf8(g).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

fn bytes_do_codigo(codigo: &str) -> Result<Zeroizing<Vec<u8>>, Erro> {
    let mut acumulado: u32 = 0;
    let mut bits = 0;
    let mut bytes = Zeroizing::new(Vec::new());
    for ch in codigo.chars().filter(|c| !matches!(c, '-' | ' ')) {
        let ch = match ch.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = BASE32
            .iter()
            .position(|&l| l as char == ch)
            .ok_or_else(|| Erro::Invalido("código com caracteres inválidos".into()))?;
        acumulado = (acumulado << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acumulado >> bits) as u8);
        }
    }
    if bytes.len() != TAM_CODIGO {
        return Err(Erro::Invalido("o código tem 32 caracteres".into()));
    }
    Ok(bytes)
}

/// A metade privada da cópia de recuperação da chave mestra, derivada do código.
pub fn escalar_do_codigo(codigo: &str) -> Result<NonZeroScalar, Erro> {
    escalar_derivado(codigo, INFO_RECUPERACAO)
}

/// A metade pública da recuperação (SEC1, base64url), como o estado a guarda: diz se um código é
/// o deste serviço sem o mandar a ninguém.
pub fn recuperacao_do_codigo(codigo: &str) -> Result<String, Erro> {
    Ok(crate::b64(&ponto_sec1(&PublicKey::from_secret_scalar(&escalar_do_codigo(codigo)?))))
}

/// A chave da identidade TLS de recuperação: quem tem o código liga-se ao serviço com ela, sem
/// convite, para registar um telemóvel novo. É outra chave, para não usar a mesma em ECDH e em
/// assinaturas.
pub fn escalar_tls_do_codigo(codigo: &str) -> Result<NonZeroScalar, Erro> {
    escalar_derivado(codigo, INFO_RECUPERACAO_TLS)
}

/// HKDF-SHA256 do código (sal vazio, `info` seguido de um contador), até dar um escalar válido.
fn escalar_derivado(codigo: &str, info_base: &[u8]) -> Result<NonZeroScalar, Erro> {
    let bytes = bytes_do_codigo(codigo)?;
    for contador in 0u8.. {
        let mut info = info_base.to_vec();
        info.push(contador);
        let candidato = derivar(&bytes, b"", &info);
        if let Ok(s) = SecretKey::from_slice(candidato.as_ref()) {
            return Ok(s.to_nonzero_scalar());
        }
    }
    unreachable!()
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn cadeado_abre_com_o_disfarce() {
        let mestra = chave_nova();
        let s = escalar_aleatorio();
        let publica = PublicKey::from_secret_scalar(&s);
        let t = trancar(&mestra, &publica, "cad1");

        let (r, disfarcado) = disfarcar(&t.efemera).unwrap();
        assert_ne!(disfarcado, t.efemera);
        let resposta = acordo(&s, &disfarcado).unwrap();
        let x = tirar_disfarce(&r, &resposta).unwrap();
        assert_eq!(*abrir("cad1", &t.efemera, &t.embrulho, &x).unwrap(), *mestra);

        // A resposta sem o r não abre.
        assert!(abrir("cad1", &t.efemera, &t.embrulho, &resposta).is_err());
        // Outro id não abre.
        assert!(abrir("cad2", &t.efemera, &t.embrulho, &x).is_err());
    }

    #[test]
    fn codigo_de_recuperacao() {
        let codigo = codigo_novo();
        assert_eq!(codigo.len(), 32 + 7);
        let s = escalar_do_codigo(&codigo).unwrap();
        let mestra = chave_nova();
        let t = trancar(&mestra, &PublicKey::from_secret_scalar(&s), "rec");
        // Minúsculas, sem traços e com O/I trocados pelos algarismos dão o mesmo código.
        let escrito = codigo.replace('-', "").to_lowercase().replace('0', "o").replace('1', "i");
        let s2 = escalar_do_codigo(&escrito).unwrap();
        let x = acordo(&s2, &t.efemera).unwrap();
        assert_eq!(*abrir("rec", &t.efemera, &t.embrulho, &x).unwrap(), *mestra);
        assert!(escalar_do_codigo("ABCD").is_err());
    }
}
