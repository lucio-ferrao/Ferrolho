// O fundo da extensão (service worker no Chrome, script de eventos no Firefox): fala com o
// programa nativo (org.ferrao.passarchy, que é o `keyarchy`), guarda em memória de sessão (nunca
// no disco) a palavra-passe submetida até se decidir na janelinha, e abre-a para perguntar. A
// memória de sessão não é legível pelas páginas.

// O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
const api = globalThis.browser ?? globalThis.chrome;
const NATIVO = "org.ferrao.passarchy";
// O tempo da pergunta de guardar, e o da conta de um primeiro passo e da palavra-passe preenchida.
const PRAZO = 5 * 60 * 1000;
const LEMBRAR = 10 * 60 * 1000;

const sessao = api.storage.session;
// Os gestos de entrar aprendidos por site (o botão em que se carregou à mão, ou o Enter). Não são
// segredo e ficam no disco do browser, para servirem depois de o reiniciar.
const local = api.storage.local;
async function lerGesto(site) {
  const { gestos = {} } = await local.get("gestos");
  return gestos[site] || null;
}
async function aprender(site, gesto) {
  const { gestos = {} } = await local.get("gestos");
  if (gesto) gestos[site] = gesto;
  else if (site in gestos) delete gestos[site];
  else return false;
  await local.set({ gestos });
  return true;
}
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
    return { erro: `sem ligação ao keyarchy: ${e.message}` };
  }
}

function explicar(erro) {
  return (
    {
      "sem-conta": "não há palavra-passe guardada para este site",
      recusado: "recusado no telemóvel",
      expirou: "ninguém aprovou a tempo",
    }[erro] || erro
  );
}

/** O que a janelinha mostra quando não há pergunta, e o sinal no ícone. */
async function estado(texto, sinal) {
  await sessao.set({ ultimo: texto });
  await api.action.setBadgeText({ text: sinal });
}

async function preencher(site, url) {
  await estado(`A pedir a palavra-passe de ${semEsquema(site)}: aprova no telemóvel…`, "…");
  const r = await nativo({ acao: "preencher", endereco: url });
  if (r.erro) {
    await estado(`Não preenchido: ${explicar(r.erro)}.`, r.erro === "sem-conta" ? "" : "!");
    return { erro: r.erro };
  }
  await estado(`Preenchido em ${semEsquema(site)}.`, "");
  // A que se acabou de preencher não se oferece para guardar.
  const { preenchidas = {} } = await sessao.get("preenchidas");
  preenchidas[site] = { resumo: await resumo(r.palavra_passe), quando: Date.now() };
  await sessao.set({ preenchidas });
  return { ...r, gesto: await lerGesto(site) };
}

async function falhou(site) {
  await aprender(site, null);
  await estado(`Não entrou em ${semEsquema(site)}: a palavra-passe saiu do campo, e da próxima vez só se preenche.`, "");
}

async function submetida(site, m, tab) {
  const { preenchidas = {}, contas = {} } = await sessao.get(["preenchidas", "contas"]);
  const p = preenchidas[site];
  if (p && Date.now() - p.quando < LEMBRAR && p.resumo === (await resumo(m.palavra_passe))) return;
  const vista = contas[site] && Date.now() - contas[site].quando < LEMBRAR ? contas[site].valor : "";
  await sessao.set({
    pendente: { site, utilizador: m.utilizador || vista, palavra_passe: m.palavra_passe, quando: Date.now() },
  });
  await api.action.setBadgeText({ text: "1" });
  api.alarms.create("esquecer", { when: Date.now() + PRAZO });
  // Se o Chrome não a deixar abrir sozinha, fica o 1 no ícone.
  api.action.openPopup({ windowId: tab.windowId }).catch(() => {});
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
    if (m.tipo === "esquecer") esquecer();
    return;
  }
  const site = origem(sender.url);
  if (!site || !sender.tab) return;
  if (m.tipo === "preencher") {
    preencher(site, sender.url).then(responder);
    return true;
  }
  if (m.tipo === "submetida" && m.palavra_passe) {
    if (m.gesto) aprender(site, m.gesto);
    submetida(site, m, sender.tab);
  }
  if (m.tipo === "falhou") falhou(site);
  if (m.tipo === "esquecer-gesto") aprender(site, null);
  if (m.tipo === "conta" && m.utilizador) contaVista(site, m.utilizador);
});

// O atalho do browser (o que a pessoa carrega): pede o preenchimento à página.
api.commands.onCommand.addListener((comando, tab) => {
  if (comando === "preencher" && tab) api.tabs.sendMessage(tab.id, { tipo: "atalho" }).catch(() => {});
});

api.alarms.onAlarm.addListener((a) => {
  if (a.name === "esquecer") esquecer();
});
