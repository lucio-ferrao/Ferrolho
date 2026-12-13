// O lado da página, em cada frame: preenche a palavra-passe quando se pede (Alt+Shift+P, na página
// ou pelo atalho do browser) e repara nas que se submetem, para o fundo as oferecer para guardar.
// Depois de preencher, entra como se entrou da última vez à mão neste site: carrega no mesmo botão,
// ou faz o que o Enter faz. Sem gesto aprendido, ou sem um botão igual, só preenche, e o cursor
// fica na palavra-passe.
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

  // O gesto de entrar: o botão em que se carregou, descrito do mais firme para o mais fraco, nunca
  // pela posição na página. Um id com números compridos ou dois pontos é gerado e muda.
  const BOTOES = 'button, input[type="submit"], input[type="image"], [role="button"]';
  const textoDe = (b) => (b.innerText || b.value || "").trim().replace(/\s+/g, " ").slice(0, 80);
  const naSenha = (el) => el.type === "password" || Boolean(el.form && el.form.querySelector('input[type="password"]'));
  function descrever(botao) {
    const id = botao.id && !/\d{3,}|:/.test(botao.id) ? botao.id : "";
    const nome = botao.getAttribute("name") || "";
    const rotulo = botao.getAttribute("aria-label") || "";
    return { botao: { id, nome, texto: textoDe(botao), rotulo } };
  }

  // O botão aprendido, no formulário da palavra-passe: o primeiro critério que aparece decide, e
  // dois botões iguais é não saber.
  function encontrar(senha, g) {
    const botoes = [...(senha.form || document).querySelectorAll(BOTOES)].filter(visivel);
    const criterios = [
      g.id && ((b) => b.id === g.id),
      g.nome && ((b) => b.getAttribute("name") === g.nome),
      g.texto && ((b) => textoDe(b) === g.texto),
      g.rotulo && ((b) => b.getAttribute("aria-label") === g.rotulo),
    ].filter(Boolean);
    for (const c of criterios) {
      const r = botoes.filter(c);
      if (r.length) return r.length === 1 ? r[0] : null;
    }
    return null;
  }

  // O que o browser faz com o Enter num formulário: carrega no primeiro botão de submissão, ou, sem
  // ele, submete o formulário.
  function enterEm(form) {
    const b = form.querySelector('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]');
    return b ? () => b.click() : () => form.requestSubmit();
  }

  // O travão da entrada automática: um formulário GET com palavra-passe que nenhum tratador do site
  // cancelou ia submeter-se nativo e pôr a palavra-passe no endereço.
  let travarAte = 0;
  window.addEventListener("submit", (e) => {
    const f = e.target;
    if (Date.now() > travarAte || e.defaultPrevented || !(f instanceof HTMLFormElement)) return;
    if (f.method === "get" && f.querySelector('input[type="password"]')) e.preventDefault();
  });

  // Espera que a página registe os valores, repete o gesto e, se 5 s depois a palavra-passe
  // continuar à vista no mesmo campo, a entrada falhou: apaga-a e o fundo esquece o gesto.
  const esperar = (ms) => new Promise((p) => setTimeout(p, ms));
  async function entrar(senha, valor, gesto) {
    await esperar(300);
    if (!senha.isConnected || senha.value !== valor) return;
    let carregar = null;
    if (gesto.botao) {
      const b = encontrar(senha, gesto.botao);
      if (b) carregar = () => b.click();
    } else if (gesto.enter && senha.form) {
      carregar = enterEm(senha.form);
    }
    if (!carregar) return;
    travarAte = Date.now() + 2000;
    carregar();
    await esperar(5000);
    if (senha.isConnected && visivel(senha) && senha.value === valor) {
      escrever(senha, "");
      api.runtime.sendMessage({ tipo: "falhou" });
    }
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
      if (r.gesto) entrar(senha, r.palavra_passe, r.gesto);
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
  // O esquecer da janelinha passa por aqui para o fundo saber de que site é (sender.url): da página,
  // e dos frames com palavra-passe.
  api.runtime.onMessage.addListener((m, _remetente, responder) => {
    if (m.tipo === "esquecer-gesto") {
      if (window === window.top || senhas().length) api.runtime.sendMessage({ tipo: "esquecer-gesto" });
      return;
    }
    if (m.tipo !== "atalho" || !senhas().length) return;
    preencher();
    responder(true);
  });

  // Ao submeter: a palavra-passe escrita (num registo ou numa mudança, a nova) vai ao fundo, que
  // pergunta se se guarda; sem palavra-passe, é o primeiro passo de uma entrada em dois, e vai a
  // conta. Com ela vai o gesto que a submeteu, se foi a pessoa (isTrusted): é o que se aprende para
  // repetir; os cliques da própria extensão nunca o são.
  let enviada = null;
  function reparar(alvo, gesto = null) {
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
    api.runtime.sendMessage({
      tipo: "submetida",
      utilizador: conta ? conta.value : "",
      palavra_passe: senha.value,
      gesto,
    });
  }
  document.addEventListener("submit", () => reparar(null), true);
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
      reparar(null, e.isTrusted && naSenha(e.target) ? { enter: true } : null);
    },
    true,
  );
  document.addEventListener(
    "click",
    (e) => {
      const botao = e.target instanceof Element && e.target.closest(BOTOES);
      if (botao) reparar(botao, e.isTrusted ? descrever(botao) : null);
    },
    true,
  );
})();
