//! O serviço inteiro por TLS mútuo, com um PC e telemóveis simulados. O telemóvel faz o que o
//! Keystore fará: assina as aprovações (ECDSA P-256) e faz o acordo de chaves que abre a sua cópia.
//! Monta a mensagem a assinar a partir do JSON do pedido, como a app.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use p256::{
    NonZeroScalar, PublicKey,
    ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey, signature::Signer, signature::Verifier},
};
use ferrolho_servico::{
    Servico, api, b64, cripto, de_b64,
    ficheiro::{Ficheiro, Identidade},
    hex, iniciar,
    servico::{
        Avisador, Aviso, EntradaPalavraPasse, codigo_otp, ler_otp, mensagem_registo, resumo_entradas, rotulo_codigo_otp,
        rotulo_preenchimento,
    },
    tls,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, task::JoinHandle};

fn pasta(nome: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(nome);
    let _ = std::fs::remove_dir_all(&p);
    p
}

struct Ligado {
    endereco: String,
    impressao: [u8; 32],
    tarefa: JoinHandle<()>,
}

impl Drop for Ligado {
    fn drop(&mut self) {
        self.tarefa.abort();
    }
}

async fn arrancar(dir: &std::path::Path) -> Ligado {
    arrancar_com(dir, None).await
}

async fn arrancar_com(dir: &std::path::Path, avisador: Option<Box<dyn Avisador>>) -> Ligado {
    let servico = Servico::abrir(dir, avisador).unwrap();
    let identidade = servico.identidade().clone();
    let config = tls::config_servidor(&identidade, servico.permitidas()).unwrap();
    let escuta = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endereco = escuta.local_addr().unwrap().to_string();
    let tarefa = tokio::spawn(tls::servir(
        config,
        escuta,
        api::rotas(servico.clone()),
        servico.permitidas(),
        servico.registos.clone(),
    ));
    Ligado {
        impressao: tls::impressao_pem(&identidade.certificado).unwrap(),
        endereco,
        tarefa,
    }
}

struct Aparelho {
    identidade: Identidade,
    impressao: String,
}

impl Aparelho {
    fn novo(nome: &str) -> Self {
        let identidade = tls::gerar_identidade(nome).unwrap();
        let impressao = hex(&tls::impressao_pem(&identidade.certificado).unwrap());
        Aparelho { identidade, impressao }
    }

    fn cliente(&self, l: &Ligado) -> tls::Cliente {
        tls::Cliente::novo(&l.endereco, &self.identidade, l.impressao).unwrap()
    }

    /// O id deste aparelho no serviço, pela impressão.
    async fn id(&self, l: &Ligado) -> String {
        let lista = pedir_ok(&self.cliente(l), "GET", "/aparelhos", None).await;
        let a = lista.as_array().unwrap().iter().find(|a| a["impressao"] == self.impressao.as_str());
        a.unwrap_or_else(|| panic!("{} não está registado: {lista}", self.impressao))["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

struct Telemovel {
    aparelho: Aparelho,
    aprovacao: SigningKey,
    desbloqueio: NonZeroScalar,
    historico: NonZeroScalar,
}

impl Telemovel {
    fn novo(nome: &str) -> Self {
        Telemovel {
            aparelho: Aparelho::novo(nome),
            aprovacao: SigningKey::from(cripto::escalar_aleatorio()),
            desbloqueio: cripto::escalar_aleatorio(),
            historico: cripto::escalar_aleatorio(),
        }
    }

    fn assinar(&self, mensagem: &[u8]) -> String {
        let s: Signature = self.aprovacao.sign(mensagem);
        b64(s.to_der().as_bytes())
    }

    fn chave_aprovacao(&self) -> String {
        b64(&cripto::ponto_sec1(
            &PublicKey::from_affine(*self.aprovacao.verifying_key().as_affine()).unwrap(),
        ))
    }

    /// Regista a chave de histórico, como a app faz na primeira vez que se abre o histórico.
    async fn ativar_historico(&self, l: &Ligado) {
        let chave = b64(&cripto::ponto_sec1(&PublicKey::from_secret_scalar(&self.historico)));
        let assinatura = self.assinar(&ferrolho_servico::servico::mensagem_chave_historico(&self.aparelho.impressao, &chave));
        pedir_ok(
            &self.aparelho.cliente(l),
            "POST",
            "/aparelhos/historico",
            Some(json!({ "chave": chave, "assinatura": assinatura })),
        )
        .await;
    }

    /// O histórico aberto, como a app o abre: cada entrada com a chave de histórico.
    async fn ler_historico(&self, l: &Ligado) -> Vec<Value> {
        let lista = pedir_ok(&self.aparelho.cliente(l), "GET", "/historico", None).await;
        let id = self.aparelho.id(l).await;
        lista
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let selado = cripto::Selado {
                    efemera: e["efemera"].as_str().unwrap().into(),
                    cifra: e["cifra"].as_str().unwrap().into(),
                };
                let rotulo = ferrolho_servico::servico::rotulo_historico(e["id"].as_str().unwrap(), &id);
                serde_json::from_slice(&cripto::abrir_selado(&self.historico, &selado, &rotulo).unwrap()).unwrap()
            })
            .collect()
    }

    fn chave_desbloqueio(&self) -> String {
        b64(&cripto::ponto_sec1(&PublicKey::from_secret_scalar(&self.desbloqueio)))
    }

    /// Com um convite, pede o registo; devolve o código HTTP e a resposta.
    async fn pedir_registo(&self, l: &Ligado, prova: Option<String>) -> (u16, Value) {
        let desbloqueio = self.chave_desbloqueio();
        let prova = prova
            .unwrap_or_else(|| self.assinar(&mensagem_registo(&self.aparelho.impressao, &desbloqueio)));
        self.aparelho
            .cliente(l)
            .pedir(
                "POST",
                "/aparelhos/registo",
                Some(json!({
                    "chave_aprovacao": self.chave_aprovacao(),
                    "chave_desbloqueio": desbloqueio,
                    "prova": prova,
                })),
            )
            .await
            .unwrap()
    }

    /// Recuperação só com o papel: liga-se com a identidade derivada do código e regista-se.
    async fn recuperar(&self, l: &Ligado, codigo: &str, prova: Option<String>) -> (u16, Value) {
        let desbloqueio = self.chave_desbloqueio();
        let prova = prova
            .unwrap_or_else(|| self.assinar(&mensagem_registo(&self.aparelho.impressao, &desbloqueio)));
        let c = cliente_recuperacao(l, codigo);
        c.pedir(
            "POST",
            "/aparelhos/recuperar",
            Some(json!({
                "nome": "telemovel",
                "impressao": self.aparelho.impressao,
                "chave_aprovacao": self.chave_aprovacao(),
                "chave_desbloqueio": desbloqueio,
                "prova": prova,
                "codigo": codigo,
            })),
        )
        .await
        .unwrap()
    }

    /// A mensagem de aprovação, montada só com o que o pedido mostra.
    fn mensagem(p: &Value, id_credencial: Option<&str>) -> Vec<u8> {
        Self::mensagem_com(p, id_credencial)
    }

    /// A mensagem de aprovação; `complemento` é a conta escolhida, ou o resumo da entrega.
    fn mensagem_com(p: &Value, complemento: Option<&str>) -> Vec<u8> {
        let id_credencial = complemento;
        let s = |v: &Value| v.as_str().unwrap().to_string();
        let mut l = vec!["passarchy aprovacao v1".to_string(), s(&p["id"])];
        match p["tipo"].as_str().unwrap() {
            "entrar" => {
                l.extend([
                    "entrar".into(),
                    s(&p["rp_id"]),
                    s(&p["client_data_hash"]),
                    id_credencial.unwrap().to_string(),
                ]);
                l.extend(p["contexto"].as_array().into_iter().flatten().map(s));
            }
            "registar" => l.extend([
                "registar".into(),
                s(&p["rp_id"]),
                s(&p["utilizador"]["id"]),
                s(&p["client_data_hash"]),
            ]),
            "registar-aparelho" => l.extend([
                "registar-aparelho".into(),
                s(&p["impressao"]),
                s(&p["aparelho_tipo"]),
                s(&p["nome"]),
            ]),
            "revogar-aparelho" => l.extend(["revogar-aparelho".into(), s(&p["aparelho"])]),
            "apagar-passkey" => l.extend(["apagar-passkey".into(), s(&p["rp_id"]), s(&p["id_credencial"])]),
            "autorizar" => l.extend(["autorizar".into(), s(&p["servico"]), s(&p["utilizador"]), s(&p["comando"])]),
            "ver-historico" => l.extend([
                "ver-historico".into(),
                s(&p["chave"]),
                p["filtro"].as_str().unwrap_or_default().to_string(),
                complemento.unwrap_or_default().to_string(),
            ]),
            "guardar-palavras-passe" => {
                let entradas: Vec<EntradaPalavraPasse> = serde_json::from_value(p["entradas"].clone()).unwrap();
                l.extend(["guardar-palavras-passe".into(), resumo_entradas(&entradas)]);
            }
            "preencher" => {
                l.extend([
                    "preencher".into(),
                    s(&p["site"]),
                    s(&p["chave"]),
                    complemento.unwrap().to_string(),
                ]);
                l.extend(p["contexto"].as_array().into_iter().flatten().map(s));
            }
            "apagar-palavra-passe" => l.extend(["apagar-palavra-passe".into(), s(&p["palavra_passe"])]),
            "mudar-conta" => l.extend([
                "mudar-conta".into(),
                s(&p["site"]),
                s(&p["novo"]),
                complemento.unwrap().to_string(),
            ]),
            "guardar-otp" => l.extend(["guardar-otp".into(), s(&p["palavra_passe"])]),
            "ver-otp" => l.extend(["ver-otp".into(), s(&p["palavra_passe"]), s(&p["chave"])]),
            t => panic!("tipo {t}"),
        }
        l.join("\n").into_bytes()
    }

    /// O corpo da aprovação de `p`: a assinatura e, se o pedido o pedir, a resposta ao desafio
    /// (o que o Keystore faz: o `x` de s·ponto). `x_falso` troca a resposta por lixo.
    async fn corpo_aprovacao(&self, l: &Ligado, p: &Value, x_falso: bool) -> Value {
        let c = self.aparelho.cliente(l);
        let id = p["id"].as_str().unwrap();
        // A primeira conta: a de uma passkey numa entrada, a de uma palavra-passe num preenchimento.
        let conta = p["contas"][0]["id_credencial"]
            .as_str()
            .or(p["contas"][0]["id"].as_str())
            .map(str::to_string);
        let mut corpo = json!({
            "id_credencial": conta,
            "assinatura": self.assinar(&Self::mensagem(p, conta.as_deref())),
        });
        let d = pedir_ok(&c, "POST", &format!("/pedidos/{id}/desafio"), Some(json!({ "id_credencial": conta }))).await;
        if let Some(desafio) = d["desafio"].as_str() {
            let x = if x_falso {
                cripto::aleatorio::<32>()
            } else {
                cripto::acordo(&self.desbloqueio, &de_b64(d["ponto"].as_str().unwrap()).unwrap()).unwrap()
            };
            corpo["desafio"] = json!(desafio);
            corpo["x"] = json!(b64(&x));
        }
        corpo
    }

    /// Vai buscar o pedido pendente `id` e aprova-o (na primeira conta, se for uma entrada).
    async fn aprovar(&self, l: &Ligado, id: &str) -> (u16, Value) {
        let c = self.aparelho.cliente(l);
        let pendentes = pedir_ok(&c, "GET", "/pedidos", None).await;
        let p = pendentes
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap_or_else(|| panic!("{id} não está pendente: {pendentes}"))
            .clone();
        let corpo = self.corpo_aprovacao(l, &p, false).await;
        c.pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(corpo)).await.unwrap()
    }
}

/// O cliente com a identidade de recuperação, derivada do código (o que a app faz com o papel).
fn cliente_recuperacao(l: &Ligado, codigo: &str) -> tls::Cliente {
    let chave = p256::SecretKey::from(cripto::escalar_tls_do_codigo(codigo).unwrap());
    let identidade = tls::identidade_com_chave("passarchy recuperacao", &chave).unwrap();
    tls::Cliente::novo(&l.endereco, &identidade, l.impressao).unwrap()
}

fn resumo(texto: &str) -> String {
    b64(&Sha256::digest(texto.as_bytes()))
}

async fn pedir_ok(c: &tls::Cliente, metodo: &str, caminho: &str, corpo: Option<Value>) -> Value {
    let (codigo, r) = c.pedir(metodo, caminho, corpo).await.unwrap();
    assert_eq!(codigo, 200, "{metodo} {caminho}: {r}");
    r
}

async fn resultado(c: &tls::Cliente, id: &str) -> Value {
    pedir_ok(c, "GET", &format!("/pedidos/{id}/resultado?espera_ms=2000"), None).await
}

enum Aprovador<'a> {
    /// O PC aprova com o código.
    Codigo(&'a str),
    Telemovel(&'a Telemovel),
}

/// Convida e regista `tel`: o PC convida, o telemóvel pede o registo e `aprovador` aprova.
/// Devolve o id do aparelho novo.
async fn registar_telemovel(l: &Ligado, pc: &Aparelho, tel: &Telemovel, aprovador: Aprovador<'_>) -> String {
    let c = pc.cliente(l);
    let r = pedir_ok(
        &c,
        "POST",
        "/aparelhos/convites",
        Some(json!({ "nome": "telemovel", "tipo": "telemovel", "impressao": tel.aparelho.impressao })),
    )
    .await;
    let convite = r["convite"].as_str().unwrap().to_string();
    let (codigo, r) = tel.pedir_registo(l, None).await;
    assert_eq!(codigo, 200, "{r}");
    let pedido = r["pedido"].as_str().unwrap().to_string();
    let r = pedir_ok(&c, "GET", &format!("/aparelhos/convites/{convite}?espera_ms=1000"), None).await;
    assert_eq!(r["pedido"], pedido.as_str());
    let tc = tel.aparelho.cliente(l);
    assert_eq!(pedir_ok(&tc, "GET", "/aparelhos/registo", None).await["situacao"], "pendente");
    match aprovador {
        Aprovador::Codigo(codigo) => {
            pedir_ok(&c, "POST", &format!("/pedidos/{pedido}/aprovar-codigo"), Some(json!({ "codigo": codigo }))).await;
        }
        Aprovador::Telemovel(t) => {
            let (codigo, r) = t.aprovar(l, &pedido).await;
            assert_eq!(codigo, 200, "{r}");
        }
    }
    assert_eq!(resultado(&c, &pedido).await["situacao"], "aprovado");
    assert_eq!(pedir_ok(&tc, "GET", "/aparelhos/registo", None).await["situacao"], "registado");
    let aparelhos = pedir_ok(&c, "GET", "/aparelhos", None).await;
    aparelhos
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["impressao"] == tel.aparelho.impressao.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Serviço novo com um telemóvel registado só com o papel (a recuperação com o código).
async fn montar(nome: &str) -> (PathBuf, Ligado, Aparelho, Telemovel, String) {
    let dir = pasta(nome);
    let pc = Aparelho::novo("pc");
    let (codigo, _) = iniciar(&dir, "pc", &pc.identidade.certificado).unwrap();
    let l = arrancar(&dir).await;
    let tel = Telemovel::novo("pixel");
    let (estado, r) = tel.recuperar(&l, &codigo, None).await;
    assert_eq!(estado, 200, "{r}");
    (dir, l, pc, tel, codigo)
}

async fn registar_passkey(l: &Ligado, pc: &Aparelho, tel: &Telemovel, rp: &str, utilizador: &str) -> Value {
    let c = pc.cliente(l);
    let r = pedir_ok(
        &c,
        "POST",
        "/pedidos/registar",
        Some(json!({
            "rp_id": rp,
            "utilizador": { "id": b64(utilizador.as_bytes()), "nome": utilizador, "nome_visivel": utilizador },
            "client_data_hash": resumo("registo"),
            "algoritmos": [-7, -257],
        })),
    )
    .await;
    let id = r["pedido"].as_str().unwrap();
    let (codigo, a) = tel.aprovar(l, id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, id).await;
    assert_eq!(r["situacao"], "aprovado", "{r}");
    // Os dados do autenticador: o resumo do rp_id (32), as marcas (1), o contador (4) e o AAGUID.
    let dados = ferrolho_servico::de_b64(r["resultado"]["dados_autenticador"].as_str().unwrap()).unwrap();
    assert_eq!(&dados[37..53], &ferrolho_servico::autenticador::AAGUID);
    r["resultado"].clone()
}

async fn pedir_entrada(l: &Ligado, pc: &Aparelho, rp: &str) -> (String, String) {
    let cdh = resumo(&format!("entrada {}", hex(&cripto::aleatorio::<8>())));
    let r = pedir_ok(
        &pc.cliente(l),
        "POST",
        "/pedidos/entrar",
        Some(json!({ "rp_id": rp, "client_data_hash": cdh })),
    )
    .await;
    (r["pedido"].as_str().unwrap().to_string(), cdh)
}

/// Entra e confere a assinatura com a chave pública do registo, como o site.
async fn entrar_e_conferir(l: &Ligado, pc: &Aparelho, tel: &Telemovel, rp: &str, chave_publica: &str) -> Value {
    let c = pc.cliente(l);
    let (id, cdh) = pedir_entrada(l, pc, rp).await;
    let (codigo, a) = tel.aprovar(l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, &id).await;
    assert_eq!(r["situacao"], "aprovado", "{r}");
    let res = &r["resultado"];
    let dados = de_b64(res["dados_autenticador"].as_str().unwrap()).unwrap();
    assert_eq!(&dados[..32], Sha256::digest(rp.as_bytes()).as_slice());
    assert_eq!(dados[32] & 0x05, 0x05, "marcas UP e UV");
    let spki = de_b64(chave_publica).unwrap();
    let chave = VerifyingKey::from_sec1_bytes(&spki[26..]).unwrap();
    let mut assinado = dados.clone();
    assinado.extend(de_b64(&cdh).unwrap());
    let assinatura =
        DerSignature::try_from(de_b64(res["assinatura"].as_str().unwrap()).unwrap().as_slice()).unwrap();
    chave.verify(&assinado, &assinatura).expect("assinatura da entrada");
    res.clone()
}

#[tokio::test]
async fn desconhecidos_codigo_e_lista_em_claro() {
    let dir = pasta("desconhecidos");
    let pc = Aparelho::novo("pc");
    let (codigo, impressao) = iniciar(&dir, "pc", &pc.identidade.certificado).unwrap();
    let l = arrancar(&dir).await;
    assert_eq!(impressao, hex(&l.impressao));
    let c = pc.cliente(&l);
    let e = pedir_ok(&c, "GET", "/estado", None).await;
    assert_eq!((e["aparelhos"].as_u64(), e["passkeys"].as_u64()), (Some(1), Some(0)));

    // Um aparelho desconhecido nem chega à API; o cliente recusa um serviço com outra identidade.
    let estranho = Aparelho::novo("estranho");
    assert!(estranho.cliente(&l).pedir("GET", "/estado", None).await.is_err());
    let falso = tls::Cliente::novo(&l.endereco, &pc.identidade, [7; 32]).unwrap();
    assert!(falso.pedir("GET", "/estado", None).await.is_err());

    // A identidade de recuperação de um código errado nem passa do TLS; a do certo liga, mas só
    // serve para recuperar, e com uma prova falsa não regista.
    let errado = cripto::codigo_novo();
    assert!(cliente_recuperacao(&l, &errado).pedir("GET", "/estado", None).await.is_err());
    let (codigo_http, _) = cliente_recuperacao(&l, &codigo).pedir("GET", "/estado", None).await.unwrap();
    assert_eq!(codigo_http, 403);
    let falso = Telemovel::novo("falso");
    let (codigo_http, _) = falso.recuperar(&l, &codigo, Some(falso.assinar(b"outra coisa"))).await;
    assert_eq!(codigo_http, 403);
    // Com outro código mas a identidade certa (só quem tem o código a tem), o código errado não abre.
    let (codigo_http, _) = cliente_recuperacao(&l, &codigo)
        .pedir(
            "POST",
            "/aparelhos/recuperar",
            Some(json!({
                "nome": "falso",
                "impressao": falso.aparelho.impressao,
                "chave_aprovacao": falso.chave_aprovacao(),
                "chave_desbloqueio": falso.chave_desbloqueio(),
                "prova": falso.assinar(&mensagem_registo(&falso.aparelho.impressao, &falso.chave_desbloqueio())),
                "codigo": errado,
            })),
        )
        .await
        .unwrap();
    assert_eq!(codigo_http, 403);

    // O registo do primeiro telemóvel com o código errado não passa; com o certo, sim.
    let tel = Telemovel::novo("pixel");
    let r = pedir_ok(
        &c,
        "POST",
        "/aparelhos/convites",
        Some(json!({ "nome": "pixel", "tipo": "telemovel", "impressao": tel.aparelho.impressao })),
    )
    .await;
    assert!(r["convite"].is_string());
    // Uma prova de registo falsa não passa.
    let (codigo_http, _) = tel.pedir_registo(&l, Some(tel.assinar(b"outra coisa"))).await;
    assert_eq!(codigo_http, 403);
    let (_, r) = tel.pedir_registo(&l, None).await;
    let pedido = r["pedido"].as_str().unwrap();
    let (codigo_http, _) = c
        .pedir(
            "POST",
            &format!("/pedidos/{pedido}/aprovar-codigo"),
            Some(json!({ "codigo": cripto::codigo_novo() })),
        )
        .await
        .unwrap();
    assert_eq!(codigo_http, 403);
    pedir_ok(&c, "POST", &format!("/pedidos/{pedido}/aprovar-codigo"), Some(json!({ "codigo": codigo }))).await;

    // O código não aprova entradas.
    let reg = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let (codigo_http, _) = c
        .pedir("POST", &format!("/pedidos/{id}/aprovar-codigo"), Some(json!({ "codigo": codigo })))
        .await
        .unwrap();
    assert_eq!(codigo_http, 403);

    // A lista está em claro no ficheiro (é a escolha); a chave privada não.
    let bruto = std::fs::read_to_string(ferrolho_servico::ficheiro::caminho(&dir)).unwrap();
    assert!(bruto.contains("exemplo.pt") && bruto.contains("pixel"));
    let f = Ficheiro::ler(&dir).unwrap();
    assert_eq!(f.passkeys[0].copias.len(), 2, "o telemóvel e a mestra");
    assert_eq!(f.copias_mestra.len(), 2, "o telemóvel e o código");
    assert_eq!(f.passkeys[0].id_credencial, reg["id_credencial"].as_str().unwrap());
}

#[tokio::test]
async fn registo_entrada_e_recusas() {
    let (_dir, l, pc, tel, _) = montar("registo").await;
    let c = pc.cliente(&l);

    let reg = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    // O objeto de atestação "none" traz os mesmos dados do autenticador.
    let att: ciborium::Value =
        ciborium::from_reader(de_b64(reg["objeto_atestacao"].as_str().unwrap()).unwrap().as_slice()).unwrap();
    let mapa = att.as_map().unwrap();
    assert_eq!(mapa[0].0.as_text(), Some("fmt"));
    assert_eq!(mapa[0].1.as_text(), Some("none"));
    assert_eq!(
        mapa[2].1.as_bytes().unwrap(),
        &de_b64(reg["dados_autenticador"].as_str().unwrap()).unwrap()
    );
    let dados = de_b64(reg["dados_autenticador"].as_str().unwrap()).unwrap();
    assert_eq!(dados[32] & 0x45, 0x45, "marcas UP, UV e AT");
    assert_eq!(reg["algoritmo"], -7);

    let chave_publica = reg["chave_publica"].as_str().unwrap();
    let e = entrar_e_conferir(&l, &pc, &tel, "exemplo.pt", chave_publica).await;
    assert_eq!(e["id_credencial"], reg["id_credencial"]);
    assert_eq!(e["utilizador"], b64(b"ana"));

    // Sem passkeys para o site.
    let (codigo, r) = c
        .pedir("POST", "/pedidos/entrar", Some(json!({ "rp_id": "outro.pt", "client_data_hash": resumo("a") })))
        .await
        .unwrap();
    assert_eq!((codigo, r["erro"].as_str()), (404, Some("sem-credenciais")));

    // A lista de exclusão.
    let (codigo, r) = c
        .pedir(
            "POST",
            "/pedidos/registar",
            Some(json!({
                "rp_id": "exemplo.pt",
                "utilizador": { "id": b64(b"ana"), "nome": "ana", "nome_visivel": "ana" },
                "client_data_hash": resumo("b"),
                "excluir": [reg["id_credencial"]],
            })),
        )
        .await
        .unwrap();
    assert_eq!((codigo, r["erro"].as_str()), (409, Some("excluida")));

    // Uma assinatura de outro resumo não serve (o pedido fica pendente); o PC não aprova; recusa-se.
    let tc = tel.aparelho.cliente(&l);
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    let mut outro = p.clone();
    outro["client_data_hash"] = json!(resumo("outra coisa"));
    let mut corpo = tel.corpo_aprovacao(&l, &p, false).await;
    corpo["assinatura"] = json!(tel.assinar(&Telemovel::mensagem(&outro, p["contas"][0]["id_credencial"].as_str())));
    let (codigo, _) = tc.pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(corpo.clone())).await.unwrap();
    assert_eq!(codigo, 403);
    let (codigo, _) = c.pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(corpo)).await.unwrap();
    assert_eq!(codigo, 403);
    pedir_ok(&tc, "POST", &format!("/pedidos/{id}/recusar"), None).await;
    assert_eq!(resultado(&c, &id).await["situacao"], "recusado");

    // Uma resposta ao desafio que não é do Keystore não abre a cópia: o pedido falha.
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    let corpo = tel.corpo_aprovacao(&l, &p, true).await;
    let (codigo, _) = tc.pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(corpo)).await.unwrap();
    assert_eq!(codigo, 403);
    assert_eq!(resultado(&c, &id).await["situacao"], "falhou");

    // Cancelado pelo PC: já não se aprova.
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    pedir_ok(&c, "DELETE", &format!("/pedidos/{id}"), None).await;
    let (codigo, _) = tc
        .pedir("POST", &format!("/pedidos/{id}/desafio"), Some(json!({ "id_credencial": p["contas"][0]["id_credencial"] })))
        .await
        .unwrap();
    assert_eq!(codigo, 410);

    // Expira.
    let r = pedir_ok(
        &c,
        "POST",
        "/pedidos/entrar",
        Some(json!({ "rp_id": "exemplo.pt", "client_data_hash": resumo("e"), "prazo_ms": 200 })),
    )
    .await;
    let id = r["pedido"].as_str().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(resultado(&c, id).await["situacao"], "expirado");

    // A passkey aparece na lista, sem chave e com o identificador do utilizador (para o Windows).
    let lista = pedir_ok(&c, "GET", "/passkeys", None).await;
    assert_eq!(lista.as_array().unwrap().len(), 1);
    assert!(lista[0].get("chave").is_none() && lista[0].get("copias").is_none());
    assert_eq!(lista[0]["utilizador"], json!(b64(b"ana")));
}

#[tokio::test]
async fn reinicio_e_copia() {
    let (dir, l, pc, tel, _) = montar("reinicio").await;
    let reg = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let chave_publica = reg["chave_publica"].as_str().unwrap().to_string();

    // A cópia de segurança: espera por uma versão nova.
    let c = pc.cliente(&l);
    let atual = pedir_ok(&c, "GET", "/estado", None).await["versao"].as_u64().unwrap();
    let espera = {
        let c = c.clone();
        tokio::spawn(async move { pedir_ok(&c, "GET", &format!("/copia?depois_de={atual}&espera_ms=5000"), None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    registar_passkey(&l, &pc, &tel, "outro.pt", "ana").await;
    let copia = espera.await.unwrap();
    assert!(copia["versao"].as_u64().unwrap() > atual);
    drop(l);

    // Depois de um arranque não há nada a desbloquear: entra-se logo.
    let l = arrancar(&dir).await;
    entrar_e_conferir(&l, &pc, &tel, "exemplo.pt", &chave_publica).await;
    drop(l);

    // A cópia restaurada noutra pasta tem as duas passkeys e funciona com o mesmo telemóvel.
    let outra = pasta("reinicio-copia");
    std::fs::create_dir_all(&outra).unwrap();
    Ficheiro::de_json(copia.to_string().as_bytes()).unwrap().gravar(&outra).unwrap();
    // A identidade TLS não vem na cópia: o serviço restaurado tem uma nova.
    tls::gerar_identidade(tls::NOME_SERVIDOR).unwrap().gravar(&outra).unwrap();
    let l = arrancar(&outra).await;
    let lista = pedir_ok(&pc.cliente(&l), "GET", "/passkeys", None).await;
    assert_eq!(lista.as_array().unwrap().len(), 2);
    entrar_e_conferir(&l, &pc, &tel, "exemplo.pt", &chave_publica).await;
    // A cópia nunca leva a identidade TLS do serviço: com ela, fazia-se passar por ele.
    let texto = serde_json::to_string(&pedir_ok(&pc.cliente(&l), "GET", "/copia", None).await).unwrap();
    assert!(!texto.contains("PRIVATE KEY") && !texto.contains("identidade"), "a cópia leva a identidade");
}

#[tokio::test]
async fn segundo_telemovel_e_revogacao() {
    let (dir, l, pc, tel, codigo_recuperacao) = montar("revogacao").await;
    let c = pc.cliente(&l);
    let antiga = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let antiga = antiga["chave_publica"].as_str().unwrap().to_string();

    // O segundo telemóvel: antes do convite nem liga; o primeiro aprova o registo.
    let tel2 = Telemovel::novo("tablet");
    assert!(tel2.aparelho.cliente(&l).pedir("GET", "/estado", None).await.is_err());
    let id2 = registar_telemovel(&l, &pc, &tel2, Aprovador::Telemovel(&tel)).await;
    // Ficou com cópia da passkey que já existia, e das novas.
    entrar_e_conferir(&l, &pc, &tel2, "exemplo.pt", &antiga).await;
    let nova = registar_passkey(&l, &pc, &tel2, "novo.pt", "ana").await;
    let nova = nova["chave_publica"].as_str().unwrap().to_string();
    entrar_e_conferir(&l, &pc, &tel, "novo.pt", &nova).await;

    // Revogar o segundo, com aprovação do primeiro: deixa de ligar e as chaves mudam.
    let mestra_antes = Ficheiro::ler(&dir).unwrap().mestra;
    let r = pedir_ok(&c, "POST", &format!("/aparelhos/{id2}/revogar"), None).await;
    let (codigo, _) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200);
    assert!(tel2.aparelho.cliente(&l).pedir("GET", "/estado", None).await.is_err());
    let f = Ficheiro::ler(&dir).unwrap();
    assert_ne!(f.mestra, mestra_antes);
    assert!(f.passkeys.iter().all(|p| p.copias.len() == 2));
    assert_eq!(f.copias_mestra.len(), 2);
    entrar_e_conferir(&l, &pc, &tel, "exemplo.pt", &antiga).await;
    entrar_e_conferir(&l, &pc, &tel, "novo.pt", &nova).await;

    // Perdidos os telemóveis, um novo entra só com o papel e fica com as passkeys todas.
    let tel4 = Telemovel::novo("quarto");
    let (estado, r) = tel4.recuperar(&l, &codigo_recuperacao, None).await;
    assert_eq!(estado, 200, "{r}");
    entrar_e_conferir(&l, &pc, &tel4, "exemplo.pt", &antiga).await;
    entrar_e_conferir(&l, &pc, &tel4, "novo.pt", &nova).await;

    // Um terceiro, registado e revogado com o código.
    let tel3 = Telemovel::novo("terceiro");
    let id3 = registar_telemovel(&l, &pc, &tel3, Aprovador::Codigo(&codigo_recuperacao)).await;
    entrar_e_conferir(&l, &pc, &tel3, "novo.pt", &nova).await;
    let r = pedir_ok(&c, "POST", &format!("/aparelhos/{id3}/revogar"), None).await;
    pedir_ok(
        &c,
        "POST",
        &format!("/pedidos/{}/aprovar-codigo", r["pedido"].as_str().unwrap()),
        Some(json!({ "codigo": codigo_recuperacao })),
    )
    .await;
    assert!(tel3.aparelho.cliente(&l).pedir("GET", "/estado", None).await.is_err());
    entrar_e_conferir(&l, &pc, &tel, "novo.pt", &nova).await;

    // Ninguém se revoga a si próprio.
    let tc = tel.aparelho.cliente(&l);
    let id1 = tel.aparelho.id(&l).await;
    let (codigo, r) = tc.pedir("POST", &format!("/aparelhos/{id1}/revogar"), None).await.unwrap();
    assert_eq!(codigo, 403, "{r}");

    // O último telemóvel não sai: com dois pedidos feitos enquanto havia dois, o segundo falha.
    let id4 = tel4.aparelho.id(&l).await;
    let a = pedir_ok(&c, "POST", &format!("/aparelhos/{id4}/revogar"), None).await;
    let b = pedir_ok(&c, "POST", &format!("/aparelhos/{id1}/revogar"), None).await;
    let (codigo, _) = tel.aprovar(&l, a["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200);
    let (codigo, r) = tel.aprovar(&l, b["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 403, "{r}");
    let (codigo, r) = c.pedir("POST", &format!("/aparelhos/{id1}/revogar"), None).await.unwrap();
    assert_eq!(codigo, 403, "{r}");
    entrar_e_conferir(&l, &pc, &tel, "novo.pt", &nova).await;
}

#[tokio::test]
async fn lista_adulterada_nao_abre() {
    let (dir, l, pc, tel, _) = montar("adulterada").await;
    registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    drop(l);
    // Alguém com o cartão muda o site da passkey na lista em claro.
    let mut f = Ficheiro::ler(&dir).unwrap();
    f.passkeys[0].rp_id = "banco.pt".into();
    f.gravar(&dir).unwrap();
    let l = arrancar(&dir).await;
    let c = pc.cliente(&l);
    let (id, _) = pedir_entrada(&l, &pc, "banco.pt").await;
    let (codigo, _) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 403);
    let r = resultado(&c, &id).await;
    assert_eq!(r["situacao"], "falhou", "{r}");
}

/// Um aviso guardado: os tokens e o aviso.
type Guardado = (Vec<String>, String);

/// Guarda os avisos em vez de os mandar.
#[derive(Clone, Default)]
struct Captura(Arc<Mutex<Vec<Guardado>>>);

impl Avisador for Captura {
    fn avisar(&self, tokens: Vec<String>, aviso: Aviso) {
        self.0.lock().unwrap().push((tokens, format!("{aviso:?}")));
    }
}

#[tokio::test]
async fn tokens_dos_avisos() {
    let (dir, l, pc, tel, _) = montar("avisos").await;
    drop(l);
    let captura = Captura::default();
    let l = arrancar_com(&dir, Some(Box::new(captura.clone()))).await;
    let tc = tel.aparelho.cliente(&l);
    pedir_ok(&tc, "POST", "/aparelhos/aviso", Some(json!({ "token": "token-A" }))).await;
    // Só os telemóveis dão token.
    let (codigo, _) = pc
        .cliente(&l)
        .pedir("POST", "/aparelhos/aviso", Some(json!({ "token": "token-pc" })))
        .await
        .unwrap();
    assert_eq!(codigo, 403);

    registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let avisos = captura.0.lock().unwrap().clone();
    assert_eq!(avisos.last().unwrap().0, vec!["token-A".to_string()]);
    assert!(avisos.last().unwrap().1.starts_with("Pedido("));
    drop(l);

    // Depois de um arranque o token continua lá.
    let captura = Captura::default();
    let l = arrancar_com(&dir, Some(Box::new(captura.clone()))).await;
    pedir_entrada(&l, &pc, "exemplo.pt").await;
    assert_eq!(captura.0.lock().unwrap().last().unwrap().0, vec!["token-A".to_string()]);

    // A entrada aprovada não avisa o telemóvel que a aprovou: só um telemóvel, nenhum aviso.
    let entradas = |c: &Captura| c.0.lock().unwrap().iter().filter(|(_, a)| a.starts_with("Entrada(")).cloned().collect::<Vec<_>>();
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    assert!(entradas(&captura).is_empty());
    // Com um segundo telemóvel, é esse o avisado.
    let tel2 = Telemovel::novo("tablet");
    registar_telemovel(&l, &pc, &tel2, Aprovador::Telemovel(&tel)).await;
    pedir_ok(&tel2.aparelho.cliente(&l), "POST", "/aparelhos/aviso", Some(json!({ "token": "token-B" }))).await;
    let (id, _) = pedir_entrada(&l, &pc, "exemplo.pt").await;
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(entradas(&captura).last().unwrap().0, vec!["token-B".to_string()]);
}

#[tokio::test]
async fn apagar_passkey_sem_avisar_quem_pede() {
    let (dir, l, pc, tel, _) = montar("apagar").await;
    drop(l);
    let captura = Captura::default();
    let l = arrancar_com(&dir, Some(Box::new(captura.clone()))).await;
    let tc = tel.aparelho.cliente(&l);
    pedir_ok(&tc, "POST", "/aparelhos/aviso", Some(json!({ "token": "token-A" }))).await;
    let r = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let id_credencial = r["id_credencial"].as_str().unwrap().to_string();
    assert_eq!(captura.0.lock().unwrap().last().unwrap().0, vec!["token-A".to_string()]);

    // O próprio telemóvel pede para apagar: o aviso não lhe chega a ele.
    let p = pedir_ok(&tc, "POST", "/pedidos/apagar", Some(json!({ "id_credencial": id_credencial }))).await;
    let id = p["pedido"].as_str().unwrap();
    assert!(captura.0.lock().unwrap().last().unwrap().0.is_empty());
    let visto = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(visto["tipo"], "apagar-passkey");
    assert_eq!(visto["nome"], "ana");
    assert_eq!(pedir_ok(&tc, "POST", &format!("/pedidos/{id}/desafio"), Some(json!({}))).await["desafio"], Value::Null);
    let (codigo, a) = tel.aprovar(&l, id).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(resultado(&tc, id).await["situacao"], "aprovado");
    assert_eq!(pedir_ok(&pc.cliente(&l), "GET", "/passkeys", None).await, json!([]));

    // Outra vez: já não existe.
    let (codigo, r) = pc
        .cliente(&l)
        .pedir("POST", "/pedidos/apagar", Some(json!({ "id_credencial": id_credencial })))
        .await
        .unwrap();
    assert_eq!(codigo, 404, "{r}");
}

#[tokio::test]
async fn autorizar_um_comando() {
    let (_dir, l, pc, tel, _) = montar("autorizar").await;
    let c = pc.cliente(&l);
    let corpo = json!({ "servico": "sudo", "utilizador": "ana", "comando": "sudo systemctl restart x" });
    let p = pedir_ok(&c, "POST", "/pedidos/autorizar", Some(corpo)).await;
    let id = p["pedido"].as_str().unwrap();
    let visto = pedir_ok(&tel.aparelho.cliente(&l), "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(visto["tipo"], "autorizar");
    assert_eq!(visto["comando"], "sudo systemctl restart x");
    let (codigo, a) = tel.aprovar(&l, id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, id).await;
    assert_eq!(r["situacao"], "aprovado");
    // O resultado leva a assinatura do telemóvel, que quem pediu confere com a chave de aprovação
    // que fixou (a lista de aparelhos dá-a).
    let aparelhos = pedir_ok(&c, "GET", "/aparelhos", None).await;
    let chave = aparelhos
        .as_array()
        .unwrap()
        .iter()
        .find_map(|a| a["chave_aprovacao"].as_str())
        .unwrap()
        .to_string();
    assert_eq!(chave, tel.chave_aprovacao());
    let operacao = ferrolho_servico::servico::Operacao::Autorizar {
        servico: "sudo".into(),
        utilizador: "ana".into(),
        comando: "sudo systemctl restart x".into(),
    };
    let mensagem = ferrolho_servico::servico::mensagem_aprovacao(id, &operacao, None);
    ferrolho_servico::servico::verificar(&chave, &mensagem, r["resultado"]["assinatura"].as_str().unwrap()).unwrap();

    // Recusado: quem pediu vê-o.
    let p = pedir_ok(&c, "POST", "/pedidos/autorizar", Some(json!({ "servico": "sudo", "utilizador": "ana", "comando": "sudo rm x" }))).await;
    let id = p["pedido"].as_str().unwrap();
    pedir_ok(&tel.aparelho.cliente(&l), "POST", &format!("/pedidos/{id}/recusar"), None).await;
    assert_eq!(resultado(&c, id).await["situacao"], "recusado");

    // Sem linhas a mais na mensagem assinada.
    let (codigo, r) = c
        .pedir("POST", "/pedidos/autorizar", Some(json!({ "servico": "sudo", "utilizador": "ana", "comando": "a\nb" })))
        .await
        .unwrap();
    assert_eq!(codigo, 400, "{r}");
    // Nem caracteres que mudam o sentido do texto; as letras acentuadas passam.
    let (codigo, _) = c
        .pedir("POST", "/pedidos/autorizar", Some(json!({ "servico": "sudo", "utilizador": "ana", "comando": "sudo ls \u{202e}hs.x" })))
        .await
        .unwrap();
    assert_eq!(codigo, 400);
    pedir_ok(&c, "POST", "/pedidos/autorizar", Some(json!({ "servico": "kde", "utilizador": "ana", "comando": "desbloquear o ecrã" }))).await;
}

#[tokio::test]
async fn entrada_com_contexto() {
    let (_dir, l, pc, tel, _) = montar("contexto").await;
    registar_passkey(&l, &pc, &tel, "ssh:github.com", "ana").await;
    let c = pc.cliente(&l);
    let tc = tel.aparelho.cliente(&l);
    let contexto = json!(["git push origin main", "ssh git@github.com \"git-receive-pack 'x/y.git'\""]);
    let entrar = |cdh: String, contexto: &Value| json!({ "rp_id": "ssh:github.com", "client_data_hash": cdh, "contexto": contexto });

    // Linhas com caracteres invisíveis, vazias ou a mais: recusado.
    for mau in [json!(["a\u{202e}b"]), json!(["a\nb"]), json!(["", "x"]), json!(["1", "2", "3", "4", "5"])] {
        let (codigo, _) = c.pedir("POST", "/pedidos/entrar", Some(entrar(resumo("x"), &mau))).await.unwrap();
        assert_eq!(codigo, 400, "{mau}");
    }

    // O telemóvel vê o contexto; uma assinatura sem ele (a app de antes) não aprova.
    let r = pedir_ok(&c, "POST", "/pedidos/entrar", Some(entrar(resumo("a"), &contexto))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(p["contexto"], contexto);
    let mut sem = p.clone();
    sem.as_object_mut().unwrap().remove("contexto");
    let mut corpo = tel.corpo_aprovacao(&l, &p, false).await;
    corpo["assinatura"] = json!(tel.assinar(&Telemovel::mensagem(&sem, p["contas"][0]["id_credencial"].as_str())));
    let (codigo, _) = tc.pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(corpo)).await.unwrap();
    assert_eq!(codigo, 403);
    pedir_ok(&tc, "POST", &format!("/pedidos/{id}/recusar"), None).await;

    // Com o contexto na assinatura, aprova.
    let r = pedir_ok(&c, "POST", "/pedidos/entrar", Some(entrar(resumo("b"), &contexto))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(resultado(&c, &id).await["situacao"], "aprovado");
}

/// Pede a palavra-passe de `endereco`, aprovada por `tel`, e devolve-a aberta com a chave
/// temporária do PC (o que a extensão do browser vai fazer).
async fn preencher(l: &Ligado, pc: &Aparelho, tel: &Telemovel, endereco: &str) -> (String, Value) {
    let c = pc.cliente(l);
    let (temporaria, publica) = cripto::par_novo();
    let r = pedir_ok(&c, "POST", "/pedidos/preencher", Some(json!({ "endereco": endereco, "chave": publica }))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let (codigo, a) = tel.aprovar(l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, &id).await;
    assert_eq!(r["situacao"], "aprovado", "{r}");
    let entrega: cripto::Selado = serde_json::from_value(r["resultado"]["entrega"].clone()).unwrap();
    let aberto = cripto::abrir_selado(&temporaria, &entrega, &rotulo_preenchimento(&publica)).unwrap();
    (String::from_utf8(aberto.to_vec()).unwrap(), r["resultado"].clone())
}

#[tokio::test]
async fn palavras_passe() {
    let (_dir, l, pc, tel, _) = montar("palavras-passe").await;
    let c = pc.cliente(&l);
    let tc = tel.aparelho.cliente(&l);

    // Guardar: os endereços passam a site, e a mesma conta repetida fica com a última.
    let r = pedir_ok(
        &c,
        "POST",
        "/pedidos/guardar-palavras-passe",
        Some(json!({ "entradas": [
            { "endereco": "https://github.com/login", "utilizador": "ana", "segredo": "antiga" },
            { "endereco": "https://www.Exemplo.pt:443/entrar?x=1", "utilizador": "eu@exemplo.pt", "segredo": "s3gr3do do exemplo" },
            { "endereco": "https://github.com", "utilizador": "ana", "segredo": "nova ç" },
        ]})),
    )
    .await;
    let id = r["pedido"].as_str().unwrap().to_string();
    // O telemóvel vê os sites e as contas, nunca as palavras-passe.
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(
        p["entradas"],
        json!([
            { "site": "https://github.com", "utilizador": "ana" },
            { "site": "https://www.exemplo.pt", "utilizador": "eu@exemplo.pt" },
        ])
    );
    assert!(!p.to_string().contains("nova") && !p.to_string().contains("s3gr3do"));
    // A origem do pedido continua a ser o aparelho que o fez.
    assert_eq!(p["origem_nome"], "pc");
    assert_ne!(p["origem"], "https://github.com");
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(resultado(&c, &id).await["situacao"], "aprovado");

    // Endereços que não são sites: recusados.
    for mau in ["ftp://x.pt", "http://exemplo.pt", "https://", "github.com", "https://a b.pt"] {
        let (codigo, _) = c
            .pedir("POST", "/pedidos/guardar-palavras-passe", Some(json!({ "entradas": [{ "endereco": mau, "utilizador": "u", "segredo": "s" }] })))
            .await
            .unwrap();
        assert_eq!(codigo, 400, "{mau}");
    }

    // Só os telemóveis listam, e a lista não leva as palavras-passe.
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    assert_eq!(lista.as_array().unwrap().len(), 2);
    assert!(!lista.to_string().contains("nova"));
    let (codigo, _) = c.pedir("GET", "/palavras-passe", None).await.unwrap();
    assert_eq!(codigo, 403);

    // Sem conta para o site, falha logo, sem pedido.
    let (_, publica) = cripto::par_novo();
    let (codigo, r) = c
        .pedir("POST", "/pedidos/preencher", Some(json!({ "endereco": "https://github.com.mau.pt", "chave": publica })))
        .await
        .unwrap();
    assert_eq!((codigo, r["erro"].as_str()), (404, Some("sem-credenciais")));
    // Num subdomínio e sem o www, serve; a palavra-passe só abre com a chave temporária.
    let (segredo, r) = preencher(&l, &pc, &tel, "https://gist.github.com/x").await;
    assert_eq!((segredo.as_str(), r["utilizador"].as_str()), ("nova ç", Some("ana")));
    assert_eq!(preencher(&l, &pc, &tel, "https://exemplo.pt/").await.0, "s3gr3do do exemplo");

    // O gesto de entrar: muda-se sem aprovação, pelo site (como no preenchimento) e pela conta,
    // volta no preenchimento, fica com a palavra-passe guardada de novo sem ele, e esquece-se.
    let gesto = json!({ "botao": { "id": "submit", "nome": "", "texto": "Entrar", "rotulo": "" } });
    let mudar = |endereco: &str, utilizador: Value, gesto: Value| {
        json!({ "endereco": endereco, "utilizador": utilizador, "gesto": gesto })
    };
    let r = pedir_ok(&c, "POST", "/palavras-passe/gesto", Some(mudar("https://gist.github.com/login", json!("ana"), gesto.clone()))).await;
    assert_eq!(r["mudadas"], 1);
    let r = pedir_ok(&c, "POST", "/palavras-passe/gesto", Some(mudar("https://github.com", json!("outra"), gesto.clone()))).await;
    assert_eq!(r["mudadas"], 0);
    assert_eq!(preencher(&l, &pc, &tel, "https://github.com").await.1["gesto"], gesto);
    assert!(preencher(&l, &pc, &tel, "https://exemplo.pt").await.1["gesto"].is_null());
    for mau in [
        json!({}),
        json!({ "enter": true, "botao": { "texto": "Entrar" } }),
        json!({ "botao": {} }),
        json!({ "botao": { "texto": "x".repeat(201) } }),
    ] {
        let (codigo, _) = c
            .pedir("POST", "/palavras-passe/gesto", Some(mudar("https://github.com", Value::Null, mau.clone())))
            .await
            .unwrap();
        assert_eq!(codigo, 400, "{mau}");
    }
    let guardar = |gesto: Value| {
        json!({ "entradas": [{ "endereco": "https://github.com", "utilizador": "ana", "segredo": "nova ç", "gesto": gesto }] })
    };
    let r = pedir_ok(&c, "POST", "/pedidos/guardar-palavras-passe", Some(guardar(Value::Null))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(preencher(&l, &pc, &tel, "https://github.com").await.1["gesto"], gesto);
    let r = pedir_ok(&c, "POST", "/palavras-passe/gesto", Some(mudar("https://github.com", Value::Null, Value::Null))).await;
    assert_eq!(r["mudadas"], 1);
    assert!(preencher(&l, &pc, &tel, "https://github.com").await.1["gesto"].is_null());
    let r = pedir_ok(&c, "POST", "/pedidos/guardar-palavras-passe", Some(guardar(json!({ "enter": true })))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    let (segredo, r) = preencher(&l, &pc, &tel, "https://github.com").await;
    assert_eq!((segredo.as_str(), &r["gesto"]), ("nova ç", &json!({ "enter": true })));

    // Com contexto (o comando que recebe a palavra-passe): o telemóvel vê-o e assina-o com o resto.
    let (temporaria, publica) = cripto::par_novo();
    let corpo = json!({ "endereco": "https://github.com", "chave": publica, "contexto": ["gh pr list"] });
    let r = pedir_ok(&c, "POST", "/pedidos/preencher", Some(corpo)).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(p["contexto"], json!(["gh pr list"]));
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, &id).await;
    let entrega: cripto::Selado = serde_json::from_value(r["resultado"]["entrega"].clone()).unwrap();
    let aberto = cripto::abrir_selado(&temporaria, &entrega, &rotulo_preenchimento(&publica)).unwrap();
    assert_eq!(aberto.as_slice(), "nova ç".as_bytes());
    let (_, publica) = cripto::par_novo();
    for mau in [json!([""]), json!(["a", "b", "c", "d", "e"]), json!(["x\u{200b}y"])] {
        let corpo = json!({ "endereco": "https://github.com", "chave": publica, "contexto": mau });
        let (codigo, _) = c.pedir("POST", "/pedidos/preencher", Some(corpo)).await.unwrap();
        assert_eq!(codigo, 400, "{mau}");
    }

    // OTP: o telemóvel junta-o à entrada, abrindo a mesma cópia que o preencher abre; cada
    // preenchimento traz o código desse momento, selado, e o segredo não sai do serviço.
    let github_id = |l: &Value| -> Value {
        l.as_array().unwrap().iter().find(|p| p["site"] == "https://github.com").unwrap()["id"].clone()
    };
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    let id_github = github_id(&lista);
    assert!(lista.as_array().unwrap().iter().all(|p| p["otp"].is_null()));
    for mau in ["otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "nao e base32!"] {
        let corpo = json!({ "palavra_passe": id_github, "otp": mau });
        let (codigo, _) = tc.pedir("POST", "/pedidos/guardar-otp", Some(corpo)).await.unwrap();
        assert_eq!(codigo, 400, "{mau}");
    }
    let uri = "otpauth://totp/GitHub:ana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub";
    let r = pedir_ok(&tc, "POST", "/pedidos/guardar-otp", Some(json!({ "palavra_passe": id_github, "otp": uri }))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert!(!p.to_string().contains("GEZDGNBV"), "o segredo apareceu no pedido: {p}");
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    assert!(lista.as_array().unwrap().iter().any(|p| p["site"] == "https://github.com" && p["otp"] == true));
    let otp = ler_otp(uri).unwrap();
    let codigo_atual = async |tel: &Telemovel| -> (String, String, String) {
        let (temporaria, publica) = cripto::par_novo();
        let antes = codigo_otp(&otp, ferrolho_servico::agora());
        let r = pedir_ok(&c, "POST", "/pedidos/preencher", Some(json!({ "endereco": "https://github.com", "chave": publica }))).await;
        let id = r["pedido"].as_str().unwrap().to_string();
        let (codigo, a) = tel.aprovar(&l, &id).await;
        assert_eq!(codigo, 200, "{a}");
        let r = resultado(&c, &id).await;
        let selado: cripto::Selado = serde_json::from_value(r["resultado"]["codigo"].clone()).unwrap();
        let aberto = cripto::abrir_selado(&temporaria, &selado, &rotulo_codigo_otp(&publica)).unwrap();
        let depois = codigo_otp(&otp, ferrolho_servico::agora());
        (String::from_utf8(aberto.to_vec()).unwrap(), antes, depois)
    };
    let (codigo, antes, depois) = codigo_atual(&tel).await;
    assert!(codigo == antes || codigo == depois, "{codigo} não é {antes} nem {depois}");

    // Ver só o código: o deste período e o do seguinte, sem a palavra-passe.
    let (temporaria, publica) = cripto::par_novo();
    let corpo = json!({ "palavra_passe": id_github, "chave": publica });
    let r = pedir_ok(&tc, "POST", "/pedidos/ver-otp", Some(corpo)).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&tc, &id).await["resultado"].clone();
    assert!(r["entrega"].is_null(), "a palavra-passe veio: {r}");
    let inicio = r["inicio"].as_u64().unwrap();
    assert_eq!((inicio % 30, r["periodo"].as_u64()), (0, Some(30)));
    for (n, t) in [inicio, inicio + 30].into_iter().enumerate() {
        let selado: cripto::Selado = serde_json::from_value(r["codigos"][n].clone()).unwrap();
        let aberto = cripto::abrir_selado(&temporaria, &selado, &rotulo_codigo_otp(&publica)).unwrap();
        assert_eq!(String::from_utf8(aberto.to_vec()).unwrap(), codigo_otp(&otp, t));
    }

    // Do PC, pelo site (como no preenchimento, num subdomínio serve) e, com várias contas com OTP,
    // pela conta: o PC não vê a lista das palavras-passe, e o erro não diz quais são.
    let ver_do_site = async |corpo: Value| -> (u16, Value) {
        let (codigo, r) = c.pedir("POST", "/pedidos/ver-otp", Some(corpo)).await.unwrap();
        (codigo, r)
    };
    let (temporaria, publica) = cripto::par_novo();
    let (codigo, r) = ver_do_site(json!({ "endereco": "https://gist.github.com/x", "chave": publica })).await;
    assert_eq!(codigo, 200, "{r}");
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(p["site"], "https://github.com");
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let r = resultado(&c, &id).await["resultado"].clone();
    assert!(r["entrega"].is_null(), "a palavra-passe veio: {r}");
    let selado: cripto::Selado = serde_json::from_value(r["codigos"][0].clone()).unwrap();
    let aberto = cripto::abrir_selado(&temporaria, &selado, &rotulo_codigo_otp(&publica)).unwrap();
    assert_eq!(String::from_utf8(aberto.to_vec()).unwrap(), codigo_otp(&otp, r["inicio"].as_u64().unwrap()));
    let (_, publica) = cripto::par_novo();
    for (corpo, esperado) in [
        (json!({ "endereco": "https://github.com", "conta": "outra" }), (404, "sem-credenciais")),
        (json!({ "endereco": "https://exemplo.pt" }), (404, "sem-credenciais")),
        (json!({ "endereco": "https://github.com", "palavra_passe": id_github }), (400, "invalido")),
        (json!({}), (400, "invalido")),
    ] {
        let mut corpo = corpo;
        corpo["chave"] = json!(publica);
        let (codigo, r) = ver_do_site(corpo.clone()).await;
        assert_eq!((codigo, r["erro"].as_str().unwrap_or_default()), esperado, "{corpo}");
    }
    let entradas = json!({ "entradas": [{ "endereco": "https://github.com", "utilizador": "bea", "segredo": "da bea" }] });
    let r = pedir_ok(&c, "POST", "/pedidos/guardar-palavras-passe", Some(entradas)).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    let id_bea = lista.as_array().unwrap().iter().find(|p| p["utilizador"] == "bea").unwrap()["id"].clone();
    let r = pedir_ok(&tc, "POST", "/pedidos/guardar-otp", Some(json!({ "palavra_passe": id_bea, "otp": uri }))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    let (codigo, r) = ver_do_site(json!({ "endereco": "https://github.com", "chave": publica })).await;
    assert_eq!((codigo, r["erro"].as_str()), (409, Some("varias-contas")));
    assert!(!r.to_string().contains("bea") && !r.to_string().contains("ana"), "{r}");
    let (codigo, r) = ver_do_site(json!({ "endereco": "https://github.com", "conta": "bea", "chave": publica })).await;
    assert_eq!(codigo, 200, "{r}");
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{}", r["pedido"].as_str().unwrap()), None).await;
    assert_eq!(p["palavra_passe"], id_bea);
    let r = pedir_ok(&c, "POST", "/pedidos/apagar-palavra-passe", Some(json!({ "id": id_bea }))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");

    // Um telemóvel novo fica com cópia; revogado, as chaves mudam e o outro continua a abrir.
    let tel2 = Telemovel::novo("tablet");
    let id2 = registar_telemovel(&l, &pc, &tel2, Aprovador::Telemovel(&tel)).await;
    assert_eq!(preencher(&l, &pc, &tel2, "https://github.com").await.0, "nova ç");
    let r = pedir_ok(&c, "POST", &format!("/aparelhos/{id2}/revogar"), None).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(preencher(&l, &pc, &tel, "https://github.com").await.0, "nova ç");
    // O OTP passou para as chaves novas.
    let (codigo, antes, depois) = codigo_atual(&tel).await;
    assert!(codigo == antes || codigo == depois, "{codigo} não é {antes} nem {depois}");

    // Guardar outra palavra-passe na entrada tira-lhe o OTP, e o telemóvel sabe-o antes de aprovar.
    let entradas = json!({ "entradas": [{ "endereco": "https://github.com", "utilizador": "ana", "segredo": "nova ç" }] });
    let r = pedir_ok(&c, "POST", "/pedidos/guardar-palavras-passe", Some(entradas)).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(p["entradas"][0]["perde_otp"], true);
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    assert!(lista.as_array().unwrap().iter().all(|p| p["otp"].is_null()));
    let (_, r) = preencher(&l, &pc, &tel, "https://github.com").await;
    assert!(r["codigo"].is_null());
    let corpo = json!({ "palavra_passe": github_id(&lista), "chave": cripto::par_novo().1 });
    let (codigo, _) = tc.pedir("POST", "/pedidos/ver-otp", Some(corpo)).await.unwrap();
    assert_eq!(codigo, 400);

    // Apagar.
    let github = lista.as_array().unwrap().iter().find(|p| p["site"] == "https://github.com").unwrap();
    let r = pedir_ok(&c, "POST", "/pedidos/apagar-palavra-passe", Some(json!({ "id": github["id"] }))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(pedir_ok(&tc, "GET", "/palavras-passe", None).await.as_array().unwrap().len(), 1);
    let (codigo, _) = c
        .pedir("POST", "/pedidos/preencher", Some(json!({ "endereco": "https://github.com", "chave": publica })))
        .await
        .unwrap();
    assert_eq!(codigo, 404);
}

#[tokio::test]
async fn mudar_conta() {
    let (_dir, l, pc, tel, _) = montar("mudar-conta").await;
    let c = pc.cliente(&l);
    let tc = tel.aparelho.cliente(&l);
    let entradas = json!({ "entradas": [
        { "endereco": "https://github.com", "utilizador": "ana", "segredo": "da ana" },
        { "endereco": "https://github.com", "utilizador": "bea", "segredo": "da bea" },
    ]});
    let r = pedir_ok(&c, "POST", "/pedidos/guardar-palavras-passe", Some(entradas)).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    let id_ana = lista.as_array().unwrap().iter().find(|p| p["utilizador"] == "ana").unwrap()["id"].clone();
    let uri = "otpauth://totp/GitHub:ana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub";
    let r = pedir_ok(&tc, "POST", "/pedidos/guardar-otp", Some(json!({ "palavra_passe": id_ana, "otp": uri }))).await;
    let (codigo, a) = tel.aprovar(&l, r["pedido"].as_str().unwrap()).await;
    assert_eq!(codigo, 200, "{a}");

    // Sem contas no site, sem conta nova ou com caracteres invisíveis: recusado logo.
    for (endereco, novo, esperado) in [
        ("https://exemplo.pt", "x", 404),
        ("https://github.com", "", 400),
        ("https://github.com", "a\u{200b}b", 400),
    ] {
        let (codigo, r) = c.pedir("POST", "/pedidos/mudar-conta", Some(json!({ "endereco": endereco, "novo": novo }))).await.unwrap();
        assert_eq!(codigo, esperado, "{endereco} {novo}: {r}");
    }

    // O telemóvel escolhe entre as contas do site (num subdomínio também) e abre a cópia da
    // escolhida; a palavra-passe e o OTP passam para a conta nova, cifrados de novo.
    let r = pedir_ok(&c, "POST", "/pedidos/mudar-conta", Some(json!({ "endereco": "https://gist.github.com/x", "novo": "ana.silva" }))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    let p = pedir_ok(&tc, "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!((p["tipo"].as_str(), p["site"].as_str(), p["novo"].as_str()), (Some("mudar-conta"), Some("https://gist.github.com"), Some("ana.silva")));
    assert_eq!(p["contas"].as_array().unwrap().len(), 2);
    assert_eq!(p["contas"][0]["utilizador"], "ana");
    let (codigo, a) = tel.aprovar(&l, &id).await;
    assert_eq!(codigo, 200, "{a}");
    assert_eq!(resultado(&c, &id).await["situacao"], "aprovado");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    let mudada = lista.as_array().unwrap().iter().find(|p| p["id"] == id_ana).unwrap();
    assert_eq!((mudada["utilizador"].as_str(), mudada["otp"].as_bool()), (Some("ana.silva"), Some(true)));
    let (segredo, r) = preencher(&l, &pc, &tel, "https://github.com").await;
    assert_eq!((segredo.as_str(), r["utilizador"].as_str()), ("da ana", Some("ana.silva")));
    assert!(!r["codigo"].is_null(), "o OTP perdeu-se: {r}");

    // Para o nome de outra conta do site: o telemóvel escolhe a primeira que ainda não se chama
    // assim, e a aprovação falha sem mudar nada.
    let r = pedir_ok(&c, "POST", "/pedidos/mudar-conta", Some(json!({ "endereco": "https://github.com", "novo": "bea" }))).await;
    let id = r["pedido"].as_str().unwrap().to_string();
    tel.aprovar(&l, &id).await;
    assert_ne!(resultado(&c, &id).await["situacao"], "aprovado");
    let lista = pedir_ok(&tc, "GET", "/palavras-passe", None).await;
    let mut contas: Vec<&str> = lista.as_array().unwrap().iter().map(|p| p["utilizador"].as_str().unwrap()).collect();
    contas.sort();
    assert_eq!(contas, ["ana.silva", "bea"]);
}

#[tokio::test]
async fn historico_selado_e_ver_no_pc() {
    let (dir, l, pc, tel, _) = montar("historico").await;
    tel.ativar_historico(&l).await;
    let r = registar_passkey(&l, &pc, &tel, "exemplo.pt", "ana").await;
    let passkey = r["id_credencial"].as_str().unwrap().to_string();
    registar_passkey(&l, &pc, &tel, "outro.pt", "ana").await;
    let c = pc.cliente(&l);
    let p = pedir_ok(&c, "POST", "/pedidos/autorizar", Some(json!({ "servico": "sudo", "utilizador": "ana", "comando": "sudo ls" }))).await;
    pedir_ok(&tel.aparelho.cliente(&l), "POST", &format!("/pedidos/{}/recusar", p["pedido"].as_str().unwrap()), None).await;

    // Só o telemóvel abre; no ficheiro não há sites nem comandos em claro.
    let h = tel.ler_historico(&l).await;
    assert_eq!(h.len(), 3, "{h:?}");
    assert_eq!(h[0]["operacao"]["rp_id"], "exemplo.pt");
    assert_eq!(h[0]["situacao"], "aprovado");
    assert_eq!(h[0]["decisor"], "telemovel");
    assert_eq!(h[2]["operacao"]["comando"], "sudo ls");
    assert_eq!(h[2]["situacao"], "recusado");
    let ficheiro = std::fs::read_to_string(dir.join(ferrolho_servico::ficheiro::NOME_HISTORICO)).unwrap();
    assert!(!ficheiro.contains("exemplo.pt") && !ficheiro.contains("sudo"), "histórico em claro");
    // Um PC não o pede diretamente.
    let (codigo, _) = c.pedir("GET", "/historico", None).await.unwrap();
    assert_eq!(codigo, 403);

    // O PC pede para ver o histórico de uma passkey, com uma chave temporária.
    let (temporaria, publica) = cripto::par_novo();
    let filtro = format!("passkey:{passkey}");
    let p = pedir_ok(&c, "POST", "/pedidos/historico", Some(json!({ "chave": publica, "filtro": filtro }))).await;
    let id = p["pedido"].as_str().unwrap().to_string();

    // O telemóvel abre o seu histórico, filtra, sela para a chave do PC e assina com o resumo.
    let escolhidas: Vec<Value> = tel
        .ler_historico(&l)
        .await
        .into_iter()
        .filter(|e| e["operacao"]["rp_id"] == "exemplo.pt")
        .collect();
    let entrega = cripto::selar(
        &de_b64(&publica).unwrap(),
        &ferrolho_servico::servico::rotulo_entrega(&id),
        &serde_json::to_vec(&escolhidas).unwrap(),
    )
    .unwrap();
    let visto = pedir_ok(&tel.aparelho.cliente(&l), "GET", &format!("/pedidos/{id}"), None).await;
    assert_eq!(visto["tipo"], "ver-historico");
    let resumo = cripto::resumo_selado(&entrega);
    let assinatura = tel.assinar(&Telemovel::mensagem_com(&visto, Some(&resumo)));
    // Sem a entrega não se aprova.
    let (codigo, _) = tel
        .aparelho
        .cliente(&l)
        .pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(json!({ "assinatura": assinatura })))
        .await
        .unwrap();
    assert_eq!(codigo, 400);
    let (codigo, a) = tel
        .aparelho
        .cliente(&l)
        .pedir("POST", &format!("/pedidos/{id}/aprovar"), Some(json!({ "assinatura": assinatura, "entrega": entrega })))
        .await
        .unwrap();
    assert_eq!(codigo, 200, "{a}");

    // O PC confere a assinatura com a chave de aprovação e abre com a temporária.
    let r = resultado(&c, &id).await;
    assert_eq!(r["situacao"], "aprovado");
    let recebida: cripto::Selado = serde_json::from_value(r["resultado"]["entrega"].clone()).unwrap();
    let operacao = ferrolho_servico::servico::Operacao::VerHistorico {
        chave: publica.clone(),
        filtro: Some(filtro.clone()),
        alvo: String::new(),
    };
    let mensagem = ferrolho_servico::servico::mensagem_aprovacao(&id, &operacao, Some(&cripto::resumo_selado(&recebida)));
    ferrolho_servico::servico::verificar(&tel.chave_aprovacao(), &mensagem, r["resultado"]["assinatura"].as_str().unwrap()).unwrap();
    let aberto: Vec<Value> = serde_json::from_slice(
        &cripto::abrir_selado(&temporaria, &recebida, &ferrolho_servico::servico::rotulo_entrega(&id)).unwrap(),
    )
    .unwrap();
    assert_eq!(aberto.len(), 1);
    assert_eq!(aberto[0]["operacao"]["rp_id"], "exemplo.pt");
    // Uma entrega trocada pelo caminho não confere com a assinatura.
    let falsa = cripto::selar(&de_b64(&publica).unwrap(), &ferrolho_servico::servico::rotulo_entrega(&id), b"[]").unwrap();
    let mensagem = ferrolho_servico::servico::mensagem_aprovacao(&id, &operacao, Some(&cripto::resumo_selado(&falsa)));
    assert!(ferrolho_servico::servico::verificar(&tel.chave_aprovacao(), &mensagem, r["resultado"]["assinatura"].as_str().unwrap()).is_err());
}
