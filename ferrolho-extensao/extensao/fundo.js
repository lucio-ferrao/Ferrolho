// O fundo da extensão (service worker no Chrome, script de eventos no Firefox): fala com o
// programa nativo (org.ferrao.passarchy, que é o `ferrolho`), guarda em memória de sessão (nunca
// no disco) a palavra-passe submetida até se guardar pelo botão da janelinha (o 1 no ícone diz que
// a há), e muda o nome de uma conta guardada, aprovado no telemóvel. A memória de sessão não é
// legível pelas páginas. O gesto de entrar (o botão em que se carregou à
// mão, ou o Enter) fica no serviço, com a palavra-passe: aprende-se e esquece-se sem aprovação.
// O código do OTP que vem com a palavra-passe fica aqui 30 s, para a página seguinte do site; na
// página só do código, pede-se só o código.

// O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
const api = globalThis.browser ?? globalThis.chrome;
const NATIVO = "org.ferrao.passarchy";
// O tempo do botão de guardar a palavra-passe submetida, e o da conta de um primeiro passo e da palavra-passe preenchida.
const PRAZO = 5 * 60 * 1000;
const LEMBRAR = 10 * 60 * 1000;
const PRAZO_OTP = 30 * 1000;

const sessao = api.storage.session;
const origem = (url) => {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.hostname === "localhost" || u.hostname === "127.0.0.1" ? u.origin : null;
  } catch {
    return null;
  }
};
const semEsquema = (o) => o.replace(/^https:\/\//, "");

async function resumo(texto) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(texto));
  return btoa(String.fromCharCode(...new Uint8Array(h)));
}

async function nativo(m) {
  try {
    return await api.runtime.sendNativeMessage(NATIVO, m);
  } catch (e) {
    return { erro: `sem ligação ao ferrolho: ${e.message}` };
  }
}

function explicar(erro) {
  return (
    {
      "sem-conta": "não há palavra-passe guardada para este site",
      recusado: "recusado no telemóvel",
      expirou: "ninguém aprovou a tempo",
      "sem-otp": "não há código OTP guardado para este site",
    }[erro] || erro
  );
}

/** O que a janelinha mostra por último, e o sinal no ícone. */
async function estado(texto, sinal) {
  await sessao.set({ ultimo: texto });
  await api.action.setBadgeText({ text: sinal });
}

// Com `so: "conta"` (o botão da conta) o código do OTP não fica para a página seguinte.
async function preencher(site, url, so) {
  await estado(`A pedir a palavra-passe de ${semEsquema(site)}: aprova no telemóvel…`, "…");
  const r = await nativo({ acao: "preencher", endereco: url });
  if (r.erro) {
    await estado(`Não preenchido: ${explicar(r.erro)}.`, r.erro === "sem-conta" ? "" : "!");
    return { erro: r.erro };
  }
  await estado(`Preenchido em ${semEsquema(site)}${r.codigo ? ", com o código OTP" : ""}.`, "");
  if (r.codigo && so !== "conta") {
    const { otps = {} } = await sessao.get("otps");
    otps[site] = { codigo: r.codigo, ate: Date.now() + PRAZO_OTP };
    await sessao.set({ otps });
  }
  // A que se acabou de preencher não se oferece para guardar.
  const { preenchidas = {} } = await sessao.get("preenchidas");
  preenchidas[site] = { resumo: await resumo(r.palavra_passe), quando: Date.now(), utilizador: r.utilizador };
  await sessao.set({ preenchidas });
  return r;
}

// Só o código do OTP, para a página que só tem o campo dele: o telemóvel não entrega a palavra-passe.
// Com várias contas com OTP no site, vai a que se preencheu ou se escreveu há pouco; sem nenhuma, o
// preencher de sempre, em que o telemóvel escolhe a conta (e só se usa o código).
async function codigo(site, url) {
  const { preenchidas = {}, contas = {} } = await sessao.get(["preenchidas", "contas"]);
  const recente = (x) => x && Date.now() - x.quando < LEMBRAR;
  const conta = recente(preenchidas[site]) ? preenchidas[site].utilizador : recente(contas[site]) ? contas[site].valor : null;
  await estado(`A pedir o código OTP de ${semEsquema(site)}: aprova no telemóvel…`, "…");
  const r = await nativo({ acao: "otp", endereco: url, conta: conta || null });
  if (r.erro === "varias-contas") {
    const p = await preencher(site, url);
    return p.erro ? p : p.codigo ? { codigo: p.codigo } : { erro: "sem-otp" };
  }
  const erro = r.erro === "sem-conta" ? "sem-otp" : r.erro;
  await estado(erro ? `Sem código OTP: ${explicar(erro)}.` : `Código OTP preenchido em ${semEsquema(site)}.`, erro ? "!" : "");
  return erro ? { erro } : r;
}

// O código do OTP deste site, se ainda estiver no prazo.
async function codigoOtp(site) {
  const { otps = {} } = await sessao.get("otps");
  const o = otps[site];
  return o && Date.now() < o.ate ? o : null;
}

async function otpUsado(site) {
  const { otps = {} } = await sessao.get("otps");
  delete otps[site];
  await sessao.set({ otps });
}

// Sem conta, o gesto de todas as contas do site.
function gesto(site, utilizador, g) {
  return nativo({ acao: "gesto", endereco: site, utilizador: utilizador ?? null, gesto: g });
}

async function falhou(site) {
  const { preenchidas = {} } = await sessao.get("preenchidas");
  await gesto(site, preenchidas[site]?.utilizador, null);
  await estado(`Não entrou em ${semEsquema(site)}: a palavra-passe saiu do campo, e da próxima vez só se preenche.`, "");
}

async function submetida(site, m) {
  const { preenchidas = {}, contas = {} } = await sessao.get(["preenchidas", "contas"]);
  const vista = contas[site] && Date.now() - contas[site].quando < LEMBRAR ? contas[site].valor : "";
  const utilizador = m.utilizador || vista;
  // O gesto aprendido vai já para a palavra-passe guardada deste site e conta; se ela for nova,
  // vai também com ela, se se guardar.
  if (m.gesto) gesto(site, utilizador, m.gesto);
  const p = preenchidas[site];
  if (p && Date.now() - p.quando < LEMBRAR && p.resumo === (await resumo(m.palavra_passe))) return;
  await sessao.set({
    pendente: { site, utilizador, palavra_passe: m.palavra_passe, gesto: m.gesto || null, quando: Date.now() },
  });
  await api.action.setBadgeText({ text: "1" });
  api.alarms.create("esquecer", { when: Date.now() + PRAZO });
}

// O nome da conta: o telemóvel escolhe qual das do site muda (se houver várias) e aprova.
async function mudarConta(site, url, novo) {
  await estado(`A mudar uma conta de ${semEsquema(site)} para ${novo}: aprova no telemóvel…`, "…");
  const r = await nativo({ acao: "mudar-conta", endereco: url, novo });
  await estado(r.erro ? `Conta não mudada: ${explicar(r.erro)}.` : `Conta de ${semEsquema(site)} mudada para ${novo}.`, r.erro ? "!" : "");
}

async function contaVista(site, utilizador) {
  const { contas = {} } = await sessao.get("contas");
  contas[site] = { valor: utilizador, quando: Date.now() };
  await sessao.set({ contas });
}

async function guardar() {
  const { pendente } = await sessao.get("pendente");
  await esquecer();
  if (!pendente || Date.now() - pendente.quando > PRAZO) return;
  const onde = `${semEsquema(pendente.site)} (${pendente.utilizador || "sem conta"})`;
  await estado(`A guardar ${onde}: aprova no telemóvel…`, "…");
  const r = await nativo({
    acao: "guardar",
    endereco: pendente.site,
    utilizador: pendente.utilizador,
    palavra_passe: pendente.palavra_passe,
    gesto: pendente.gesto,
  });
  await estado(r.erro ? `Não ficou guardada: ${explicar(r.erro)}.` : `Guardada: ${onde}.`, r.erro ? "!" : "");
}

async function esquecer() {
  await sessao.remove("pendente");
  await api.action.setBadgeText({ text: "" });
  api.alarms.clear("esquecer");
}

api.runtime.onMessage.addListener((m, sender, responder) => {
  // A janelinha da própria extensão.
  if (sender.url && sender.url.startsWith(api.runtime.getURL(""))) {
    if (m.tipo === "guardar") guardar();
    return;
  }
  const site = origem(sender.url);
  if (!site || !sender.tab) return;
  if (m.tipo === "preencher") {
    preencher(site, sender.url, m.so).then(responder);
    return true;
  }
  if (m.tipo === "codigo") {
    codigo(site, sender.url).then(responder);
    return true;
  }
  if (m.tipo === "otp") {
    codigoOtp(site).then(responder);
    return true;
  }
  if (m.tipo === "otp-usado") otpUsado(site);
  if (m.tipo === "submetida" && m.palavra_passe) submetida(site, m);
  if (m.tipo === "mudar-conta" && m.novo) mudarConta(site, sender.url, m.novo);
  if (m.tipo === "falhou") falhou(site);
  if (m.tipo === "conta" && m.utilizador) contaVista(site, m.utilizador);
});

// Os atalhos do browser (os que a pessoa carrega): pedem o preenchimento à página.
const COMANDOS = { preencher: undefined, "preencher-conta": "conta", "preencher-codigo": "codigo" };
api.commands.onCommand.addListener((comando, tab) => {
  if (comando in COMANDOS && tab) api.tabs.sendMessage(tab.id, { tipo: "atalho", que: COMANDOS[comando] }).catch(() => {});
});

api.alarms.onAlarm.addListener((a) => {
  if (a.name === "esquecer") esquecer();
});
