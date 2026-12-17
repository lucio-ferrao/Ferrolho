// A janelinha da extensão: os botões de entrar, de preencher a conta ou o código e de guardar a
// conta, o de guardar a palavra-passe submetida quando a há, e o que se passou por último. Fica
// fora da página: o site não a vê nem lhe carrega.
// O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
const api = globalThis.browser ?? globalThis.chrome;
const PRAZO = 5 * 60 * 1000;
const sessao = api.storage.session;
const $ = (id) => document.getElementById(id);

async function mostrar() {
  const { pendente, ultimo } = await sessao.get(["pendente", "ultimo"]);
  const guardar = pendente && Date.now() - pendente.quando < PRAZO;
  $("guardar").hidden = !guardar;
  $("pendente").hidden = !guardar;
  if (guardar) {
    $("pendente").textContent = `${pendente.site.replace(/^https:\/\//, "")} · ${pendente.utilizador || "sem conta"}`;
  }
  $("ultimo").textContent = ultimo || "";
  $("ultimo").hidden = !ultimo;
}

$("guardar").addEventListener("click", () => api.runtime.sendMessage({ tipo: "guardar" }));
// Os pedidos à página do separador aberto, como os atalhos: entrar (Alt+Shift+P), preencher a
// conta ou o código, e guardar como conta o que está no campo dela. Só os frames com onde o fazer
// respondem.
for (const [botao, que] of [
  ["entrar", undefined],
  ["preencher-conta", "conta"],
  ["preencher-codigo", "codigo"],
  ["guardar-conta", "guardar-conta"],
]) {
  $(botao).addEventListener("click", async () => {
    const [aba] = await api.tabs.query({ active: true, currentWindow: true });
    const r = aba && (await api.tabs.sendMessage(aba.id, { tipo: "atalho", que }).catch(() => undefined));
    $("sem-campo").hidden = Boolean(r);
  });
}
// O estado muda enquanto se espera pelo telemóvel.
sessao.onChanged.addListener(mostrar);
mostrar();
