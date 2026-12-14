//! O servidor COM do gestor e o registo no Windows, sobre o `win_webauthn` do Bitwarden.

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs,
    io::Write,
    mem::MaybeUninit,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use ciborium::Value;
use keyarchy_ctap::{Entrada, Registo, Transacao};
use keyarchy_servico::{Erro, autenticador, b64, de_b64, ficheiro::Identidade, tls};
use tokio::{runtime::Runtime, sync::watch};
use win_webauthn::{
    AuthenticatorInfo, CredentialId, CtapTransport, CtapVersion, PublicKeyCredentialParameters, UserId, Uuid,
    plugin::{
        Clsid, PluginAddAuthenticatorOptions, PluginAuthenticator, PluginCancelOperationRequest,
        PluginCredentialDetails, PluginError, PluginGetAssertionRequest, PluginLockStatus,
        PluginMakeCredentialRequest, PluginMakeCredentialResponse, WebAuthnPlugin,
    },
};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MessageBoxW,
};
use windows_core::{GUID, HSTRING};

/// O identificador COM do gestor: o mesmo do manifesto do pacote (`pacote/AppxManifest.xml`).
const CLSID: &str = "{d2985431-bcc7-4d22-b451-eb63e6160728}";
const NOME: &str = "Keyarchy";
/// O domínio do gestor, que o Windows exige no registo (para pedidos WebAuthn feitos pelo próprio
/// gestor, que o Passarchy não faz): sem ele, `NTE_INVALID_PARAMETER`.
const RP_ID: &str = "keyarchy.ferrao.org";
/// O ícone da app Android em SVG 1.1: a chave, argola à esquerda, haste e dois dentes.
const LOGO: &str = include_str!("../pacote/logo.svg");

const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;

pub fn main() {
    let plugin = std::env::args().any(|a| a == "-PluginActivated");
    let r = if plugin { servir() } else { instalar() };
    match r {
        Ok(texto) => {
            registar(&texto);
            if !plugin {
                mensagem(&texto, false);
            }
        }
        Err(e) => {
            registar(&format!("erro: {e}"));
            if !plugin {
                mensagem(&e, true);
            }
        }
    }
}

/// Serve os pedidos do Windows até o processo ser terminado.
fn servir() -> Result<String, String> {
    registar("arranque pelo Windows");
    let tempo = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let gestor = Gestor {
        servico: Arc::new(cliente()?),
        tempo,
        cancelar: Mutex::new(HashMap::new()),
    };
    let mut plugin = WebAuthnPlugin::new(clsid()?);
    plugin.register_server(gestor).map_err(|e| e.to_string())?;
    registar("à espera de pedidos");
    // O COM corre no seu fio; este só mantém o processo vivo, como no Bitwarden.
    loop {
        let mut m = MaybeUninit::uninit();
        // SAFETY: GetMessageW escreve a mensagem em `m` quando devolve mais do que 0.
        match unsafe { GetMessageW(m.as_mut_ptr(), None, 0, 0).0 } {
            0 => break,
            -1 => return Err(windows_core::Error::from_thread().to_string()),
            _ => unsafe {
                DispatchMessageW(m.assume_init_ref());
            },
        }
    }
    plugin.shutdown_server().map_err(|e| e.to_string())?;
    Ok("fim".into())
}

/// Regista o gestor no Windows (se ainda não estiver) e passa-lhe as passkeys do serviço.
fn instalar() -> Result<String, String> {
    let plugin = WebAuthnPlugin::new(clsid()?);
    if plugin.get_authenticator_state().is_err() {
        let aaguid: String = autenticador::AAGUID.iter().map(|b| format!("{b:02x}")).collect();
        let opcoes = PluginAddAuthenticatorOptions {
            authenticator_name: NOME.into(),
            clsid: clsid()?,
            rp_id: Some(RP_ID.into()),
            light_theme_logo_svg: Some(LOGO.into()),
            dark_theme_logo_svg: Some(LOGO.into()),
            authenticator_info: AuthenticatorInfo {
                // Como o exemplo da Microsoft e o Bitwarden.
                versions: HashSet::from([CtapVersion::Fido2_0, CtapVersion::Fido2_1]),
                aaguid: Uuid::try_from(aaguid.as_str()).map_err(|e| e.to_string())?,
                options: Some(["rk", "up", "uv"].map(String::from).into()),
                transports: Some(HashSet::from(["internal".to_string()])),
                algorithms: Some(vec![PublicKeyCredentialParameters {
                    alg: -7,
                    typ: "public-key".into(),
                }]),
            },
            supported_rp_ids: None,
        };
        WebAuthnPlugin::add_authenticator(&opcoes).map_err(|e| format!("registar no Windows: {e}"))?;
        registar("registado no Windows");
    }
    let tempo = Runtime::new().map_err(|e| e.to_string())?;
    let n = tempo.block_on(sincronizar(&plugin, &cliente()?))?;
    Ok(format!(
        "O Keyarchy está registado como gestor de passkeys, com {n} passkeys.\n\n\
         Se ainda não o fizeste, liga-o em Definições > Contas > Chaves de acesso > Opções avançadas."
    ))
}

/// Passa ao Windows a lista das passkeys do serviço, para o seletor as mostrar. Devolve quantas.
async fn sincronizar(plugin: &WebAuthnPlugin, servico: &tls::Cliente) -> Result<usize, String> {
    let (codigo, r) = servico.pedir("GET", "/passkeys", None).await.map_err(|e| e.to_string())?;
    if !(200..300).contains(&codigo) {
        return Err(format!("passkeys: {codigo} {r}"));
    }
    let texto = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let credenciais: Vec<PluginCredentialDetails> = r
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            // Sem o identificador do utilizador o Windows não a aceita; continua a servir pelo
            // pedido direto do site.
            let utilizador = de_b64(p["utilizador"].as_str()?).ok()?;
            Some(PluginCredentialDetails {
                credential_id: CredentialId::try_from(de_b64(p["id_credencial"].as_str()?).ok()?).ok()?,
                rp_id: texto(&p["rp_id"]),
                rp_friendly_name: Some(texto(&p["rp_id"])),
                user_id: UserId::try_from(utilizador).ok()?,
                user_name: texto(&p["nome"]),
                user_display_name: texto(&p["nome_visivel"]),
            })
        })
        .collect();
    let n = credenciais.len();
    plugin.sync_credentials(credenciais).map_err(|e| format!("passar as passkeys ao Windows: {e}"))?;
    Ok(n)
}

struct Gestor {
    servico: Arc<tls::Cliente>,
    tempo: Runtime,
    /// Os pedidos em curso, pelo id da transação do Windows, para os cancelar.
    cancelar: Mutex<HashMap<u128, watch::Sender<bool>>>,
}

impl Gestor {
    fn transacao(&self, id: GUID) -> Transacao {
        let (tx, rx) = watch::channel(false);
        self.cancelar.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_u128(), tx);
        Transacao {
            servico: self.servico.clone(),
            // O Windows não precisa de sinal de vida enquanto se espera pelo telemóvel.
            vivo: Box::new(|_| {}),
            cancelar: rx,
            // Só o getInfo da chave HID o anuncia; o do Windows vai no registo do gestor.
            maximo: 0,
        }
    }

    fn acabou(&self, id: GUID) {
        self.cancelar.lock().unwrap_or_else(|e| e.into_inner()).remove(&id.to_u128());
    }
}

impl PluginAuthenticator for Gestor {
    fn make_credential(&self, pedido: PluginMakeCredentialRequest) -> Result<Vec<u8>, Box<dyn Error>> {
        let rp = pedido.rp_information();
        let u = pedido.user_information();
        let (rp_id, rp_nome, nome, visivel) = (rp.id(), rp.name(), u.name(), u.display_name());
        registar(&format!("registo em {rp_id} ({nome})"));
        let es256 = pedido
            .pub_key_cred_params()
            .any(|p| p.alg() == -7 && p.credential_type().is_ok_and(|t| t == "public-key"));
        let excluir = pedido.exclude_credentials().filter_map(|c| c.credential_id().map(b64)).collect();
        let mut t = self.transacao(pedido.transaction_id);
        let r = self.tempo.block_on(t.registar_com(Registo {
            client_data_hash: pedido.client_data_hash(),
            rp_id: &rp_id,
            rp_nome: rp_nome.as_deref(),
            utilizador_id: u.id(),
            utilizador_nome: &nome,
            utilizador_visivel: &visivel,
            es256,
            excluir,
        }));
        self.acabou(pedido.transaction_id);
        let dados = r.map_err(erro_ctap)?;
        // A passkey nova passa a aparecer no seletor do Windows.
        let servico = self.servico.clone();
        self.tempo.spawn(async move {
            if let Ok(c) = clsid()
                && let Err(e) = sincronizar(&WebAuthnPlugin::new(c), &servico).await
            {
                registar(&e);
            }
        });
        // Também o objeto de atestação inteiro e o id da credencial: o Chrome monta-os a partir dos
        // dados do autenticador, mas a libfido2 (a do ssh-keygen do Windows) lê o objeto tal como vem
        // e falha sem ele.
        let resposta = PluginMakeCredentialResponse {
            format_type: "none".into(),
            attestation_statement: Some(vec![0xa0]),
            attestation_object: Some(autenticador::objeto_atestacao_none(&dados)),
            credential_id: autenticador::id_credencial_de(&dados),
            authenticator_data: dados,
            extensions: None,
            used_transport: CtapTransport::Internal,
            ep_att: false,
            large_blob_supported: false,
            resident_key: true,
            prf_enabled: false,
            unsigned_extension_outputs: None,
            hmac_secret: None,
            third_party_payment: false,
            transports: Some(vec![CtapTransport::Internal]),
            client_data_json: None,
            registration_response_json: None,
        };
        Ok(resposta.to_ctap_response()?)
    }

    fn get_assertion(&self, pedido: PluginGetAssertionRequest) -> Result<Vec<u8>, Box<dyn Error>> {
        let rp_id = pedido.rp_id().to_string();
        registar(&format!("entrada em {rp_id}"));
        let lista = pedido.allow_credentials().filter_map(|c| c.credential_id().map(b64)).collect();
        let presenca = pedido.authenticator_options().and_then(|o| o.user_presence()).unwrap_or(true);
        let mut t = self.transacao(pedido.transaction_id);
        let r = self.tempo.block_on(t.entrar_com(Entrada {
            rp_id: &rp_id,
            client_data_hash: pedido.client_data_hash(),
            lista,
            presenca,
        }));
        self.acabou(pedido.transaction_id);
        let a = r.map_err(erro_ctap)?;
        // O mapa CTAP2 do authenticatorGetAssertion, como o do Bitwarden: com numberOfCredentials.
        let n = |i: i64| Value::Integer(i.into());
        let mut m = vec![
            (
                n(1),
                Value::Map(vec![
                    ("id".into(), Value::Bytes(a.id_credencial)),
                    ("type".into(), "public-key".into()),
                ]),
            ),
            (n(2), Value::Bytes(a.dados)),
            (n(3), Value::Bytes(a.assinatura)),
        ];
        if let Some(u) = a.utilizador {
            m.push((n(4), Value::Map(vec![("id".into(), Value::Bytes(u))])));
        }
        m.push((n(5), n(1)));
        let mut cbor = Vec::new();
        ciborium::into_writer(&Value::Map(m), &mut cbor)?;
        Ok(cbor)
    }

    fn cancel_operation(&self, pedido: PluginCancelOperationRequest) -> Result<(), Box<dyn Error>> {
        let id = pedido.transaction_id();
        registar("o Windows cancelou o pedido");
        if let Some(tx) = self.cancelar.lock().unwrap_or_else(|e| e.into_inner()).get(&id.to_u128()) {
            let _ = tx.send(true);
        }
        Ok(())
    }

    /// As passkeys estão no serviço e cada uso é aprovado no telemóvel: aqui nada se tranca.
    fn lock_status(&self) -> Result<PluginLockStatus, Box<dyn Error>> {
        Ok(PluginLockStatus::PluginUnlocked)
    }
}

/// O erro CTAP como o Windows o entende: os dois que ele distingue, e o resto como falha.
fn erro_ctap(codigo: u8) -> Box<dyn Error> {
    registar(&format!("falhou: CTAP 0x{codigo:02x}"));
    match codigo {
        CTAP2_ERR_CREDENTIAL_EXCLUDED => Box::new(PluginError::ExcludedCredentialMatched),
        CTAP2_ERR_NO_CREDENTIALS => Box::new(PluginError::CredentialNotFound),
        _ => format!("CTAP 0x{codigo:02x}").into(),
    }
}

fn clsid() -> Result<Clsid, String> {
    Clsid::try_from(CLSID).map_err(|e| e.to_string())
}

fn pasta() -> Result<PathBuf, String> {
    dirs::config_dir()
        .map(|d| keyarchy_servico::pasta_config(&d))
        .ok_or_else(|| "sem pasta de configuração".into())
}

/// O cliente do serviço com a identidade deste PC, como o comando `keyarchy` a guardou.
fn cliente() -> Result<tls::Cliente, String> {
    let pasta = pasta()?;
    ler_cliente(&pasta).map_err(|e| format!("{}: {e} (corre primeiro o keyarchy registar)", pasta.display()))
}

fn ler_cliente(config: &Path) -> Result<tls::Cliente, Erro> {
    let identidade = Identidade {
        certificado: fs::read_to_string(config.join("pc/certificado.pem"))?,
        chave: fs::read_to_string(config.join("pc/chave.pem"))?,
    };
    let s: serde_json::Value = serde_json::from_str(&fs::read_to_string(config.join("servico.json"))?)
        .map_err(|e| Erro::Corrompido(e.to_string()))?;
    let texto = s["impressao"].as_str().unwrap_or_default();
    let invalida = || Erro::Invalido("impressão do serviço inválida".into());
    if texto.len() != 64 {
        return Err(invalida());
    }
    let mut impressao = [0u8; 32];
    for (i, b) in impressao.iter_mut().enumerate() {
        *b = u8::from_str_radix(texto.get(2 * i..2 * i + 2).ok_or_else(invalida)?, 16).map_err(|_| invalida())?;
    }
    tls::Cliente::novo(s["endereco"].as_str().unwrap_or_default(), &identidade, impressao)
}

/// Uma linha no registo do gestor, `%LOCALAPPDATA%\keyarchy\gestor.log` (dentro do pacote, o
/// Windows guarda-o na pasta privada do pacote).
fn registar(texto: &str) {
    let Some(dir) = dirs::data_local_dir().map(|d| d.join("keyarchy")) else {
        return;
    };
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(dir.join("gestor.log")) {
        let _ = writeln!(f, "{} {texto}", keyarchy_servico::agora());
    }
}

fn mensagem(texto: &str, erro: bool) {
    let icone = if erro { MB_ICONERROR } else { MB_ICONINFORMATION };
    // SAFETY: MessageBoxW com cadeias válidas até ao fim da chamada.
    unsafe {
        MessageBoxW(None, &HSTRING::from(texto), &HSTRING::from(NOME), MB_OK | icone);
    }
}
