// O lado da página, em cada frame: preenche a palavra-passe quando se pede (Alt+Shift+P, na página
// ou pelo atalho do browser) e repara nas que se submetem, para o fundo as oferecer para guardar.
// Não submete: carregar no botão logo a seguir apanhava páginas que ainda não tinham registado os
// valores (ficavam em branco); o cursor fica na palavra-passe, e o Enter entra.
// O site de cada pedido é o que o browser diz ao fundo (sender.url), nunca o que a página afirma.
(() => {
  // O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
  const api = globalThis.browser ?? globalThis.chrome;
  const atalho = (e) => e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === "KeyP";

  const visivel = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden";
  };
  const senhas = () => [...document.querySelectorAll('input[type="password"]')].filter(visivel);
  const deTexto = (i) => ["text", "email", "tel"].includes(i.type);

  // O campo da conta: o marcado como tal, ou o último campo de texto antes da palavra-passe.
  function campoConta(senha) {
    const raiz = senha.form || document;
    const campos = [...raiz.querySelectorAll("input")].filter((i) => deTexto(i) && visivel(i));
    const marcado = campos.find((i) => /username|email/.test(i.autocomplete));
    if (marcado) return marcado;
    const antes = campos.filter((i) => i.compareDocumentPosition(senha) & Node.DOCUMENT_POSITION_FOLLOWING);
    return antes[antes.length - 1] || null;
  }

  // Como se fosse escrito: o setter do próprio input e os eventos que React e companhia ouvem.
  function escrever(campo, valor) {
    const definir = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    campo.focus();
    definir.call(campo, valor);
    campo.dispatchEvent(new Event("input", { bubbles: true }));
    campo.dispatchEvent(new Event("change", { bubbles: true }));
  }

  let aPreencher = false;
  async function preencher() {
    if (aPreencher || !senhas().length) return;
    aPreencher = true;
    try {
      // O fundo pede ao Passarchy; o telemóvel escolhe a conta e aprova.
      const r = await api.runtime.sendMessage({ tipo: "preencher" });
      if (!r || r.erro) return;
      const s = senhas();
      const senha = s.find((x) => x === document.activeElement) || s[0];
      if (!senha) return;
      const conta = campoConta(senha);
      if (conta && r.utilizador) escrever(conta, r.utilizador);
      escrever(senha, r.palavra_passe);
      senha.focus();
    } finally {
      aPreencher = false;
    }
  }

  document.addEventListener(
    "keydown",
    (e) => {
      if (!atalho(e)) return;
      e.preventDefault();
      e.stopPropagation();
      preencher();
    },
    true,
  );
  // O atalho do browser e o botão da janelinha: responde só quem tem onde preencher.
  api.runtime.onMessage.addListener((m, _remetente, responder) => {
    if (m.tipo !== "atalho" || !senhas().length) return;
    preencher();
    responder(true);
  });

  // Ao submeter: a palavra-passe escrita (num registo ou numa mudança, a nova) vai ao fundo, que
  // pergunta se se guarda; sem palavra-passe, é o primeiro passo de uma entrada em dois, e vai a
  // conta.
  let enviada = null;
  function reparar(alvo) {
    const s = senhas().filter((x) => x.value);
    if (!s.length) {
      const c = [...document.querySelectorAll("input")].find(
        (i) => deTexto(i) && visivel(i) && i.value && (/username|email/.test(i.autocomplete) || i.type === "email"),
      );
      if (c) api.runtime.sendMessage({ tipo: "conta", utilizador: c.value });
      return;
    }
    // Um clique só conta num botão do formulário da palavra-passe.
    if (alvo && s[0].form && !s[0].form.contains(alvo)) return;
    const novas = s.filter((x) => x.autocomplete === "new-password");
    const senha = novas.length ? novas[novas.length - 1] : s[s.length - 1];
    if (senha.value === enviada) return;
    enviada = senha.value;
    const conta = campoConta(s[0]);
    api.runtime.sendMessage({ tipo: "submetida", utilizador: conta ? conta.value : "", palavra_passe: senha.value });
  }
  document.addEventListener("submit", () => reparar(null), true);
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement) reparar(null);
    },
    true,
  );
  document.addEventListener(
    "click",
    (e) => {
      const botao = e.target instanceof Element && e.target.closest('button, input[type="submit"], [role="button"]');
      if (botao) reparar(botao);
    },
    true,
  );
})();
