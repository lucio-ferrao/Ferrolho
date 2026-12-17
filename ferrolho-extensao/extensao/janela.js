// A janelinha da extensão: pergunta se se guarda a palavra-passe submetida, ou mostra o que se
// passou por último. Fica fora da página: o site não a vê nem lhe carrega.
// O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
const api = globalThis.browser ?? globalThis.chrome;
const PRAZO = 5 * 60 * 1000;
const sessao = api.storage.session;
const $ = (id) => document.getElementById(id);

async function mostrar() {
  const { pendente, ultimo } = await sessao.get(["pendente", "ultimo"]);
  const perguntar = pendente && Date.now() - pendente.quando < PRAZO;
  $("pergunta").hidden = !perguntar;
  $("estado").hidden = perguntar;
  if (perguntar) {
    $("site").textContent = pendente.site.replace(/^https:\/\//, "");
    $("conta").textContent = pendente.utilizador ? `conta ${pendente.utilizador}` : "sem conta";
  } else {
    $("ultimo").textContent = ultimo || "";
    $("ultimo").hidden = !ultimo;
  }
}

$("guardar").addEventListener("click", () => {
  api.runtime.sendMessage({ tipo: "guardar" });
  $("pergunta").hidden = true;
});
// Preencher pelo rato, ao separador aberto: a conta, a palavra-passe (o mesmo pedido que o
// Alt+Shift+P) ou o código. Só os frames com onde o pôr respondem.
for (const [botao, que] of [["preencher-conta", "conta"], ["preencher", "palavra-passe"], ["preencher-codigo", "codigo"]]) {
  $(botao).addEventListener("click", async () => {
    const [aba] = await api.tabs.query({ active: true, currentWindow: true });
    const r = aba && (await api.tabs.sendMessage(aba.id, { tipo: "atalho", que }).catch(() => undefined));
    $("sem-campo").hidden = Boolean(r);
  });
}
// O gesto de entrar aprendido neste site: o pedido vai pela página, porque é o browser que diz ao
// fundo de que site vem.
$("esquecer-botao").addEventListener("click", async () => {
  const [aba] = await api.tabs.query({ active: true, currentWindow: true });
  if (aba) await api.tabs.sendMessage(aba.id, { tipo: "esquecer-gesto" }).catch(() => {});
  $("esquecido").hidden = false;
});
$("agora-nao").addEventListener("click", () => {
  api.runtime.sendMessage({ tipo: "esquecer" });
  window.close();
});
// O estado muda enquanto se espera pelo telemóvel.
sessao.onChanged.addListener(mostrar);
mostrar();
