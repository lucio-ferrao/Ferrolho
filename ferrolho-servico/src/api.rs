//! A API HTTP (JSON), sempre por TLS mútuo. Quem chama é a impressão do seu certificado.
//!
//! | Método e caminho | Quem | O quê |
//! |---|---|---|
//! | `GET /estado` | registados | hora do arranque, versão, quantos aparelhos e passkeys |
//! | `GET /aparelhos` | registados | a lista |
//! | `POST /aparelhos/convites` | registados | `{nome, tipo, impressao}`: o convidado pode ligar e pedir o registo |
//! | `GET /aparelhos/convites/{id}?espera_ms=` | quem convidou | o pedido de registo, quando o houver |
//! | `POST /aparelhos/registo` | convidado | `{chave_aprovacao?, chave_desbloqueio?, prova?}`: pede o registo |
//! | `GET /aparelhos/registo` | convidado | em que pé está o registo |
//! | `POST /aparelhos/{id}/revogar` | registados | pede a revogação |
//! | `POST /aparelhos/recuperar` | identidade de recuperação | `{nome, impressao, chave_aprovacao, chave_desbloqueio, prova, codigo}`: regista um telemóvel só com o papel |
//! | `POST /aparelhos/aviso` | telemóvel | `{token}`: o token do Firebase |
//! | `POST /aparelhos/historico` | telemóvel | `{chave, assinatura}`: a chave para a qual o histórico é selado |
//! | `GET /historico` | telemóvel | as entradas do histórico seladas para ele |
//! | `POST /pedidos/historico` | registados | `{chave, filtro?, prazo_ms?}`: ver o histórico, selado para `chave` |
//! | `GET /passkeys` | registados | as passkeys, sem chaves |
//! | `POST /pedidos/entrar` | registados | `{rp_id, client_data_hash, lista_permitida?, contexto?, prazo_ms?}` |
//! | `POST /pedidos/registar` | registados | `{rp_id, rp_nome?, utilizador, client_data_hash, excluir?, algoritmos?, prazo_ms?}` |
//! | `POST /pedidos/apagar` | registados | `{id_credencial, prazo_ms?}`: tirar uma passkey do serviço |
//! | `POST /pedidos/autorizar` | registados | `{servico, utilizador, comando, prazo_ms?}`: um comando a autorizar (o `sudo`) |
//! | `GET /palavras-passe` | telemóvel | os sites e as contas, sem as palavras-passe |
//! | `POST /pedidos/guardar-palavras-passe` | registados | `{entradas: [{endereco, utilizador, segredo}], prazo_ms?}` |
//! | `POST /pedidos/preencher` | registados | `{endereco, chave, alvo?, contexto?, prazo_ms?}`: a palavra-passe do site, selada para `chave` |
//! | `POST /pedidos/apagar-palavra-passe` | registados | `{id, prazo_ms?}` |
//! | `POST /pedidos/mudar-conta` | registados | `{endereco, novo, prazo_ms?}`: muda o nome de uma conta do site (o telemóvel escolhe qual) |
//! | `POST /pedidos/guardar-otp` | registados | `{palavra_passe, otp, prazo_ms?}`: junta um OTP (`otpauth://` ou chave base32) a uma palavra-passe |
//! | `POST /pedidos/ver-otp` | registados | `{palavra_passe, chave, prazo_ms?}`, ou `{endereco, conta?, chave, prazo_ms?}` (a do site com OTP; várias → 409 `varias-contas`): o código do OTP deste período e o do seguinte, sem a palavra-passe, selados para `chave` |
//! | `POST /palavras-passe/gesto` | registados | `{endereco, utilizador?, gesto?}`: o gesto de entrar das palavras-passe do site (sem aprovação: não é segredo) |
//! | `GET /pedidos` | telemóvel | os pendentes |
//! | `GET /pedidos/{id}` | registados | um pedido |
//! | `POST /pedidos/{id}/desafio` | telemóvel | `{id_credencial?}`: o desafio a responder ao aprovar |
//! | `POST /pedidos/{id}/aprovar` | telemóvel | `{id_credencial?, assinatura, desafio?, x?, entrega?}` |
//! | `POST /pedidos/{id}/aprovar-codigo` | registados | `{codigo}`: só registos e revogações de aparelhos |
//! | `POST /pedidos/{id}/recusar` | telemóvel | |
//! | `DELETE /pedidos/{id}` | quem pediu | cancela |
//! | `GET /pedidos/{id}/resultado?espera_ms=` | quem pediu | espera pelo fim |
//! | `GET /copia?depois_de=&espera_ms=` | registados | o ficheiro de estado |
//! | `GET /registos` | registados | as últimas linhas |

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use zeroize::Zeroizing;

use crate::{
    Erro, Servico,
    ficheiro::{Gesto, TipoAparelho},
    hex,
    servico::{Segredo, UtilizadorPedido},
    tls::Chamador,
};

/// O máximo que um pedido fica à espera numa só chamada.
const ESPERA_MAXIMA: Duration = Duration::from_secs(60);

impl IntoResponse for Erro {
    fn into_response(self) -> Response {
        let (codigo, nome) = match &self {
            Erro::ChaveErrada => (StatusCode::FORBIDDEN, "chave-errada"),
            Erro::Proibido(_) => (StatusCode::FORBIDDEN, "proibido"),
            Erro::Invalido(_) => (StatusCode::BAD_REQUEST, "invalido"),
            Erro::NaoEncontrado(_) => (StatusCode::NOT_FOUND, "nao-encontrado"),
            Erro::SemCredenciais => (StatusCode::NOT_FOUND, "sem-credenciais"),
            Erro::VariasContas => (StatusCode::CONFLICT, "varias-contas"),
            Erro::Excluida => (StatusCode::CONFLICT, "excluida"),
            Erro::Fechado(_) => (StatusCode::GONE, "fechado"),
            Erro::Corrompido(_) | Erro::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "interno"),
        };
        (codigo, Json(json!({ "erro": nome, "mensagem": self.to_string() }))).into_response()
    }
}

type Resultado = Result<Json<Value>, Erro>;

fn ok(v: impl serde::Serialize) -> Resultado {
    Ok(Json(serde_json::to_value(v).expect("serializar")))
}

fn quem(c: &Chamador) -> String {
    hex(&c.impressao)
}

fn espera(espera_ms: Option<u64>) -> Duration {
    espera_ms
        .map(Duration::from_millis)
        .unwrap_or(Duration::ZERO)
        .min(ESPERA_MAXIMA)
}

pub fn rotas(servico: Arc<Servico>) -> Router {
    Router::new()
        .route("/estado", get(estado))
        .route("/aparelhos", get(aparelhos))
        .route("/aparelhos/convites", post(convidar))
        .route("/aparelhos/convites/{id}", get(convite))
        .route("/aparelhos/registo", post(pedir_registo).get(estado_registo))
        .route("/aparelhos/{id}/revogar", post(revogar))
        .route("/aparelhos/aviso", post(aviso))
        .route("/aparelhos/historico", post(chave_historico))
        .route("/historico", get(historico))
        .route("/pedidos/historico", post(ver_historico))
        .route("/aparelhos/recuperar", post(recuperar))
        .route("/passkeys", get(passkeys))
        .route("/pedidos", get(pendentes))
        .route("/pedidos/entrar", post(entrar))
        .route("/pedidos/registar", post(registar))
        .route("/pedidos/apagar", post(apagar))
        .route("/pedidos/autorizar", post(autorizar))
        .route("/palavras-passe", get(palavras_passe))
        .route("/pedidos/guardar-palavras-passe", post(guardar_palavras_passe))
        .route("/pedidos/preencher", post(preencher))
        .route("/pedidos/apagar-palavra-passe", post(apagar_palavra_passe))
        .route("/pedidos/mudar-conta", post(mudar_conta))
        .route("/pedidos/guardar-otp", post(guardar_otp))
        .route("/pedidos/ver-otp", post(ver_otp))
        .route("/palavras-passe/gesto", post(mudar_gesto))
        .route("/pedidos/{id}", get(pedido).delete(cancelar))
        .route("/pedidos/{id}/desafio", post(desafio))
        .route("/pedidos/{id}/aprovar", post(aprovar))
        .route("/pedidos/{id}/aprovar-codigo", post(aprovar_codigo))
        .route("/pedidos/{id}/recusar", post(recusar))
        .route("/pedidos/{id}/resultado", get(resultado))
        .route("/copia", get(copia))
        .route("/registos", get(registos))
        .with_state(servico)
}

type S = State<Arc<Servico>>;
type C = Extension<Chamador>;

async fn estado(State(s): S, Extension(c): C) -> Resultado {
    s.aparelhos(&quem(&c)).await?;
    ok(s.estado().await)
}

async fn aparelhos(State(s): S, Extension(c): C) -> Resultado {
    ok(s.aparelhos(&quem(&c)).await?)
}

#[derive(Deserialize)]
struct Convite {
    nome: String,
    tipo: TipoAparelho,
    impressao: String,
}

async fn convidar(State(s): S, Extension(c): C, Json(r): Json<Convite>) -> Resultado {
    let id = s
        .convidar(&quem(&c), &r.nome, r.tipo, &r.impressao.to_lowercase())
        .await?;
    ok(json!({ "convite": id }))
}

#[derive(Deserialize)]
struct Espera {
    espera_ms: Option<u64>,
    depois_de: Option<u64>,
}

async fn convite(
    State(s): S,
    Extension(c): C,
    Path(id): Path<String>,
    Query(q): Query<Espera>,
) -> Resultado {
    let pedido = s.convite(&quem(&c), &id, espera(q.espera_ms)).await?;
    ok(json!({ "pedido": pedido }))
}

#[derive(Deserialize)]
struct Registo {
    chave_aprovacao: Option<String>,
    chave_desbloqueio: Option<String>,
    prova: Option<String>,
}

async fn pedir_registo(State(s): S, Extension(c): C, Json(r): Json<Registo>) -> Resultado {
    let pedido = s
        .pedir_registo_aparelho(
            &quem(&c),
            r.chave_aprovacao.as_deref(),
            r.chave_desbloqueio.as_deref(),
            r.prova.as_deref(),
        )
        .await?;
    ok(json!({ "pedido": pedido }))
}

async fn estado_registo(State(s): S, Extension(c): C) -> Resultado {
    ok(s.estado_registo(&quem(&c)).await?)
}

async fn revogar(State(s): S, Extension(c): C, Path(id): Path<String>) -> Resultado {
    let pedido = s.revogar(&quem(&c), &id).await?;
    ok(json!({ "pedido": pedido }))
}

#[derive(Deserialize)]
struct Recuperar {
    nome: String,
    impressao: String,
    chave_aprovacao: String,
    chave_desbloqueio: String,
    prova: String,
    codigo: String,
}

async fn recuperar(State(s): S, Extension(c): C, Json(r): Json<Recuperar>) -> Resultado {
    if !c.recuperacao {
        return Err(Erro::Proibido("só com a identidade de recuperação".into()));
    }
    ok(s
        .recuperar(
            &r.nome,
            &r.impressao.to_lowercase(),
            &r.chave_aprovacao,
            &r.chave_desbloqueio,
            &r.prova,
            &r.codigo,
        )
        .await?)
}

#[derive(Deserialize)]
struct Aviso {
    token: String,
}

async fn aviso(State(s): S, Extension(c): C, Json(r): Json<Aviso>) -> Resultado {
    s.guardar_aviso(&quem(&c), &r.token).await?;
    ok(json!({}))
}

async fn passkeys(State(s): S, Extension(c): C) -> Resultado {
    ok(s.passkeys(&quem(&c)).await?)
}

async fn pendentes(State(s): S, Extension(c): C) -> Resultado {
    ok(s.pendentes(&quem(&c)).await?)
}

#[derive(Deserialize)]
struct Entrar {
    rp_id: String,
    client_data_hash: String,
    lista_permitida: Option<Vec<String>>,
    #[serde(default)]
    contexto: Vec<String>,
    prazo_ms: Option<u64>,
}

async fn entrar(State(s): S, Extension(c): C, Json(r): Json<Entrar>) -> Resultado {
    let id = s
        .pedir_entrada(
            &quem(&c),
            &r.rp_id,
            &r.client_data_hash,
            r.lista_permitida.as_deref(),
            &r.contexto,
            r.prazo_ms,
        )
        .await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct UtilizadorJson {
    id: String,
    nome: String,
    nome_visivel: String,
}

#[derive(Deserialize)]
struct Registar {
    rp_id: String,
    rp_nome: Option<String>,
    utilizador: UtilizadorJson,
    client_data_hash: String,
    #[serde(default)]
    excluir: Vec<String>,
    #[serde(default)]
    algoritmos: Vec<i64>,
    prazo_ms: Option<u64>,
}

async fn registar(State(s): S, Extension(c): C, Json(r): Json<Registar>) -> Resultado {
    let id = s
        .pedir_registo(
            &quem(&c),
            &r.rp_id,
            r.rp_nome,
            UtilizadorPedido {
                id: r.utilizador.id,
                nome: r.utilizador.nome,
                nome_visivel: r.utilizador.nome_visivel,
            },
            &r.client_data_hash,
            &r.excluir,
            &r.algoritmos,
            r.prazo_ms,
        )
        .await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct Apagar {
    id_credencial: String,
    prazo_ms: Option<u64>,
}

async fn apagar(State(s): S, Extension(c): C, Json(r): Json<Apagar>) -> Resultado {
    let id = s.pedir_apagar(&quem(&c), &r.id_credencial, r.prazo_ms).await?;
    ok(json!({ "pedido": id }))
}

async fn palavras_passe(State(s): S, Extension(c): C) -> Resultado {
    ok(s.palavras_passe(&quem(&c)).await?)
}

#[derive(Deserialize)]
struct EntradaGuardar {
    endereco: String,
    #[serde(default)]
    utilizador: String,
    segredo: String,
    #[serde(default)]
    gesto: Option<Gesto>,
}

#[derive(Deserialize)]
struct GuardarPalavrasPasse {
    entradas: Vec<EntradaGuardar>,
    prazo_ms: Option<u64>,
}

async fn guardar_palavras_passe(State(s): S, Extension(c): C, Json(r): Json<GuardarPalavrasPasse>) -> Resultado {
    let itens = r
        .entradas
        .into_iter()
        .map(|e| (e.endereco, e.utilizador, Segredo(Zeroizing::new(e.segredo)), e.gesto))
        .collect();
    let id = s.pedir_guardar_palavras_passe(&quem(&c), itens, r.prazo_ms).await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct Preencher {
    endereco: String,
    chave: String,
    alvo: Option<String>,
    #[serde(default)]
    contexto: Vec<String>,
    prazo_ms: Option<u64>,
}

async fn preencher(State(s): S, Extension(c): C, Json(r): Json<Preencher>) -> Resultado {
    let id = s
        .pedir_preenchimento(&quem(&c), &r.endereco, &r.chave, r.alvo.as_deref(), &r.contexto, r.prazo_ms)
        .await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct MudarGesto {
    endereco: String,
    utilizador: Option<String>,
    gesto: Option<Gesto>,
}

async fn mudar_gesto(State(s): S, Extension(c): C, Json(r): Json<MudarGesto>) -> Resultado {
    let mudadas = s.mudar_gesto(&quem(&c), &r.endereco, r.utilizador.as_deref(), r.gesto).await?;
    ok(json!({ "mudadas": mudadas }))
}

#[derive(Deserialize)]
struct GuardarOtp {
    palavra_passe: String,
    otp: String,
    prazo_ms: Option<u64>,
}

async fn guardar_otp(State(s): S, Extension(c): C, Json(r): Json<GuardarOtp>) -> Resultado {
    let id = s
        .pedir_guardar_otp(&quem(&c), &r.palavra_passe, Segredo(Zeroizing::new(r.otp)), r.prazo_ms)
        .await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct VerOtp {
    palavra_passe: Option<String>,
    endereco: Option<String>,
    conta: Option<String>,
    chave: String,
    prazo_ms: Option<u64>,
}

async fn ver_otp(State(s): S, Extension(c): C, Json(r): Json<VerOtp>) -> Resultado {
    let id = match (&r.palavra_passe, &r.endereco) {
        (Some(id), None) => s.pedir_ver_otp(&quem(&c), id, &r.chave, r.prazo_ms).await?,
        (None, Some(endereco)) => {
            s.pedir_ver_otp_do_site(&quem(&c), endereco, r.conta.as_deref(), &r.chave, r.prazo_ms).await?
        }
        _ => return Err(Erro::Invalido("diz a palavra-passe ou o endereço".into())),
    };
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct MudarConta {
    endereco: String,
    novo: String,
    prazo_ms: Option<u64>,
}

async fn mudar_conta(State(s): S, Extension(c): C, Json(r): Json<MudarConta>) -> Resultado {
    let id = s.pedir_mudar_conta(&quem(&c), &r.endereco, &r.novo, r.prazo_ms).await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct ApagarPalavraPasse {
    id: String,
    prazo_ms: Option<u64>,
}

async fn apagar_palavra_passe(State(s): S, Extension(c): C, Json(r): Json<ApagarPalavraPasse>) -> Resultado {
    let id = s.pedir_apagar_palavra_passe(&quem(&c), &r.id, r.prazo_ms).await?;
    ok(json!({ "pedido": id }))
}

#[derive(Deserialize)]
struct Autorizar {
    servico: String,
    utilizador: String,
    comando: String,
    prazo_ms: Option<u64>,
}

async fn autorizar(State(s): S, Extension(c): C, Json(r): Json<Autorizar>) -> Resultado {
    let id = s
        .pedir_autorizacao(&quem(&c), &r.servico, &r.utilizador, &r.comando, r.prazo_ms)
        .await?;
    ok(json!({ "pedido": id }))
}

async fn pedido(State(s): S, Extension(c): C, Path(id): Path<String>) -> Resultado {
    ok(s.pedido(&quem(&c), &id).await?)
}

#[derive(Deserialize)]
struct Desafio {
    id_credencial: Option<String>,
}

async fn desafio(
    State(s): S,
    Extension(c): C,
    Path(id): Path<String>,
    Json(r): Json<Desafio>,
) -> Resultado {
    Ok(Json(s.desafio(&quem(&c), &id, r.id_credencial.as_deref()).await?))
}

#[derive(Deserialize)]
struct Aprovar {
    id_credencial: Option<String>,
    assinatura: String,
    desafio: Option<String>,
    x: Option<String>,
    entrega: Option<crate::cripto::Selado>,
}

#[derive(Deserialize)]
struct ChaveHistorico {
    chave: String,
    assinatura: String,
}

async fn chave_historico(State(s): S, Extension(c): C, Json(r): Json<ChaveHistorico>) -> Resultado {
    s.registar_chave_historico(&quem(&c), &r.chave, &r.assinatura).await?;
    ok(json!({}))
}

async fn historico(State(s): S, Extension(c): C) -> Resultado {
    ok(s.historico(&quem(&c)).await?)
}

#[derive(Deserialize)]
struct VerHistorico {
    chave: String,
    filtro: Option<String>,
    prazo_ms: Option<u64>,
}

async fn ver_historico(State(s): S, Extension(c): C, Json(r): Json<VerHistorico>) -> Resultado {
    let id = s.pedir_historico(&quem(&c), &r.chave, r.filtro.as_deref(), r.prazo_ms).await?;
    ok(json!({ "pedido": id }))
}

async fn aprovar(
    State(s): S,
    Extension(c): C,
    Path(id): Path<String>,
    Json(r): Json<Aprovar>,
) -> Resultado {
    s.aprovar(
        &quem(&c),
        &id,
        r.id_credencial.as_deref(),
        &r.assinatura,
        r.desafio.as_deref(),
        r.x.as_deref(),
        r.entrega,
    )
    .await?;
    ok(json!({}))
}

#[derive(Deserialize)]
struct Codigo {
    codigo: String,
}

async fn aprovar_codigo(
    State(s): S,
    Extension(c): C,
    Path(id): Path<String>,
    Json(r): Json<Codigo>,
) -> Resultado {
    s.aprovar_com_codigo(&quem(&c), &id, &r.codigo).await?;
    ok(json!({}))
}

async fn recusar(State(s): S, Extension(c): C, Path(id): Path<String>) -> Resultado {
    s.recusar(&quem(&c), &id).await?;
    ok(json!({}))
}

async fn cancelar(State(s): S, Extension(c): C, Path(id): Path<String>) -> Resultado {
    s.cancelar(&quem(&c), &id).await?;
    ok(json!({}))
}

async fn resultado(
    State(s): S,
    Extension(c): C,
    Path(id): Path<String>,
    Query(q): Query<Espera>,
) -> Resultado {
    ok(s.resultado(&quem(&c), &id, espera(q.espera_ms)).await?)
}

async fn copia(State(s): S, Extension(c): C, Query(q): Query<Espera>) -> Resultado {
    ok(s.copia(&quem(&c), q.depois_de, espera(q.espera_ms)).await?)
}

async fn registos(State(s): S, Extension(c): C) -> Resultado {
    ok(s.registos(&quem(&c)).await?)
}
