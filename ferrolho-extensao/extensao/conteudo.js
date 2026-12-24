// O lado da página, em cada frame: entra quando se pede (Alt+Shift+P, na página ou pelo atalho do
// browser, ou o botão «Entrar» da janelinha), preenche só a conta (Alt+Shift+C) ou só o código
// (Alt+Shift+O), guarda como nome da conta o que está no campo dela («Guardar conta», aprovado no
// telemóvel), e repara nas palavras-passe que se submetem, para o fundo as oferecer para guardar.
// Depois de preencher, entra como se entrou da última vez à mão neste site: carrega no mesmo botão,
// ou faz o que o Enter faz. Sem gesto aprendido, ou sem um botão igual, só preenche, e o cursor
// fica na palavra-passe. O segredo pode estar num campo de palavra-passe ou num teclado virtual
// numérico (o PIN dos bancos), que se lê e preenche pelos algarismos dos botões. Se a entrada tiver
// OTP, o código vem com a palavra-passe e vai para o campo do código: o desta página, ou o da página
// seguinte do site, até 30 s depois. Numa página só com o campo do código, Alt+Shift+P pede só o
// código, sem a palavra-passe, e numa só com o campo da conta, só a conta. Os da conta e do código
// preenchem o campo com o cursor ou o que reconhecem.
// O site de cada pedido é o que o browser diz ao fundo (sender.url), nunca o que a página afirma.
(() => {
  // O Chrome dá `chrome`, o Firefox dá `browser`; os dois com promessas.
  const api = globalThis.browser ?? globalThis.chrome;
  // Os atalhos na página, pela tecla: o que preenchem.
  const ATALHOS = { KeyC: "conta", KeyP: null, KeyO: "codigo" };
  const atalho = (e) => e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code in ATALHOS;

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
  const BOTOES = 'button, input[type="submit"], input[type="button"], input[type="image"], [role="button"]';
  const textoDe = (b) => (b.innerText || b.value || "").trim().replace(/\s+/g, " ").slice(0, 80);
  const naSenha = (el) => el.type === "password" || Boolean(el.form && el.form.querySelector('input[type="password"]'));
  function descrever(botao) {
    const id = botao.id && !/\d{3,}|:/.test(botao.id) ? botao.id : "";
    const nome = botao.getAttribute("name") || "";
    const rotulo = botao.getAttribute("aria-label") || "";
    return { botao: { id, nome, texto: textoDe(botao), rotulo } };
  }

  // O botão aprendido, no formulário do segredo: o primeiro critério que aparece decide, e dois
  // botões iguais é não saber.
  function encontrar(raiz, g) {
    const botoes = [...raiz.querySelectorAll(BOTOES)].filter(visivel);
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

  // O que o browser faz com o Enter num campo: a tecla chega primeiro à página (há páginas que entram
  // por ela, como a do Yeastar, num <body onkeydown>) e, se ela não a cancelar, carrega no primeiro
  // botão de submissão ou, sem ele, submete o formulário, mas só se tiver um único campo de texto.
  const BLOQUEIAM = /^(text|search|url|tel|email|password|date|month|week|time|datetime-local|number)$/;
  function enterEm(form, campo) {
    const b = form.querySelector('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]');
    return () => {
      const tecla = (tipo) => {
        const e = new KeyboardEvent(tipo, { key: "Enter", code: "Enter", bubbles: true, cancelable: true });
        for (const k of ["keyCode", "which"]) Object.defineProperty(e, k, { value: 13 });
        return campo.dispatchEvent(e);
      };
      if (!tecla("keydown")) return;
      tecla("keypress");
      tecla("keyup");
      if (b) b.click();
      else if ([...form.elements].filter((i) => i instanceof HTMLInputElement && BLOQUEIAM.test(i.type)).length === 1)
        form.requestSubmit();
    };
  }

  // O travão da entrada automática: um formulário GET com palavra-passe que nenhum tratador do site
  // cancelou ia submeter-se nativo e pôr a palavra-passe no endereço.
  let travarAte = 0;
  window.addEventListener("submit", (e) => {
    const f = e.target;
    if (Date.now() > travarAte || e.defaultPrevented || !(f instanceof HTMLFormElement)) return;
    if (f.method === "get" && f.querySelector('input[type="password"]')) e.preventDefault();
  });

  // Teclado virtual numérico: num formulário sem palavra-passe, dez botões visíveis com um só
  // algarismo cada, de 0 a 9 uma vez cada (os bancos baralham-nos). O PIN é a sequência dos
  // algarismos em que se carregou, e preenche-se carregando nos botões pelo algarismo, nunca pela
  // posição. Com os algarismos escondidos (modo de privacidade) deixa de ser um teclado que se leia.
  const LIMPAR = /limpar|apagar|corrigir|clear/i;
  const SAIR = /voltar|cancelar|sair|back|cancel/i;
  const nomesDe = (b) => [textoDe(b), b.id, b.getAttribute("name"), b.getAttribute("aria-label")].join(" ");
  function teclados() {
    const res = [];
    for (const form of document.forms) {
      if (form.querySelector('input[type="password"]')) continue;
      const teclas = [...form.querySelectorAll(BOTOES)].filter((b) => visivel(b) && /^\d$/.test(textoDe(b)));
      if (teclas.length === 10 && new Set(teclas.map(textoDe)).size === 10) res.push({ form, teclas });
    }
    return res;
  }
  const tecladoDe = (el) => teclados().find((t) => t.form.contains(el));
  const contaDoTeclado = (form) =>
    [...form.querySelectorAll("input")].find((i) => (deTexto(i) || i.type === "number") && visivel(i)) || null;

  // O sítio do segredo, para a entrada automática: se ficou lá, se continua à vista e como se apaga.
  function alvoCampo(senha, valor) {
    return {
      raiz: senha.form || document,
      form: senha.form,
      campo: senha,
      ficou: () => senha.isConnected && senha.value === valor,
      aVista: () => senha.isConnected && visivel(senha) && senha.value === valor,
      apagar: () => escrever(senha, ""),
    };
  }
  function alvoTeclado(t) {
    return {
      raiz: t.form,
      form: null,
      ficou: () => t.form.isConnected,
      aVista: () => teclados().some((x) => x.form === t.form),
      apagar: () => {
        const limpar = [...t.form.querySelectorAll(BOTOES)].find((b) => visivel(b) && LIMPAR.test(nomesDe(b)));
        if (limpar) limpar.click();
      },
    };
  }

  // Espera que a página registe os valores, repete o gesto e, se 5 s depois o segredo continuar à
  // vista, a entrada falhou: apaga-o e o fundo esquece o gesto. Num teclado só há o gesto do botão:
  // o «Enter» dele seria a primeira tecla. Um botão de entrar desligado (há páginas que só o ligam
  // depois de aceitarem o segredo) espera-se até 3 s; se continuar desligado, a pessoa continua.
  const esperar = (ms) => new Promise((p) => setTimeout(p, ms));
  async function entrar(alvo, gesto) {
    await esperar(300);
    if (!alvo.ficou()) return;
    let carregar = null;
    if (gesto.botao) {
      let b = encontrar(alvo.raiz, gesto.botao);
      for (let i = 0; b && b.disabled && i < 15; i++) {
        await esperar(200);
        b = encontrar(alvo.raiz, gesto.botao);
      }
      if (b && !b.disabled) carregar = () => b.click();
    } else if (gesto.enter && alvo.form) {
      carregar = enterEm(alvo.form, alvo.campo);
    }
    if (!carregar) return;
    travarAte = Date.now() + 2000;
    carregar();
    await esperar(5000);
    if (alvo.aVista()) {
      alvo.apagar();
      api.runtime.sendMessage({ tipo: "falhou" });
    }
  }

  // A conta no campo de texto do formulário e o PIN tecla a tecla, procurando cada algarismo de novo
  // (há teclados que se baralham a cada tecla). Cada tecla leva mousedown, mouseup e click: há
  // teclados que leem o algarismo no mouseup (o do Novo Banco) e outros no clique. Sem a tecla de um
  // algarismo, para aí.
  async function preencherTeclado(t, r) {
    const conta = contaDoTeclado(t.form);
    if (conta && r.utilizador) escrever(conta, r.utilizador);
    for (const algarismo of r.palavra_passe) {
      const atual = teclados().find((x) => x.form === t.form);
      const tecla = atual && atual.teclas.find((b) => textoDe(b) === algarismo);
      if (!tecla) return;
      for (const tipo of ["mousedown", "mouseup"]) {
        tecla.dispatchEvent(new MouseEvent(tipo, { bubbles: true, cancelable: true, view: window }));
      }
      tecla.click();
      await esperar(150);
    }
    if (r.gesto) entrar(alvoTeclado(t), r.gesto);
  }

  // O campo do código do OTP: o marcado como tal, ou o único campo curto de texto ou de algarismos
  // com nome de código, no campo ou no formulário dele (o WHMCS só tem `name="key"` num
  // `frmTwoFactorChallenge`). Um código que se lê no ecrã (captcha) ou uma morada não são OTP.
  const OTP = /otp|2fa|mfa|totp|one.?time|token|c[oó]digo|code|verifica|two.?factor|challenge|dois.?fatores/i;
  const NAO_OTP = /captcha|postal|zip|promo|cup[aã]o|coupon|country|pa[ií]s/i;
  function campoOtp() {
    const campos = [...document.querySelectorAll("input")].filter(
      (i) =>
        ["text", "tel", "number"].includes(i.type) &&
        visivel(i) &&
        !i.disabled &&
        !i.readOnly &&
        !/username|email/.test(i.autocomplete),
    );
    const marcado = campos.find((i) => i.autocomplete === "one-time-code");
    if (marcado) return marcado;
    const nomes = (i) =>
      [
        i.name,
        i.id,
        i.placeholder,
        i.getAttribute("aria-label"),
        ...[...(i.labels || [])].map((l) => l.textContent),
        i.form && i.form.id,
        i.form && i.form.getAttribute("name"),
        i.form && i.form.getAttribute("action"),
      ].join(" ");
    const r = campos.filter(
      (i) => (i.maxLength < 0 || (i.maxLength >= 6 && i.maxLength <= 10)) && OTP.test(nomes(i)) && !NAO_OTP.test(nomes(i)),
    );
    return r.length === 1 ? r[0] : null;
  }

  // O campo com o cursor, se for de escrever: o botão da janelinha não o tira à página.
  function focado(tipos) {
    const a = document.activeElement;
    return a instanceof HTMLInputElement && tipos.includes(a.type) && visivel(a) && !a.disabled && !a.readOnly ? a : null;
  }

  // Para os botões da janelinha. A conta: o campo com o cursor, o da conta junto da palavra-passe,
  // ou, sem ela (o primeiro passo de uma entrada em dois), o marcado como conta, o de email ou o
  // único campo de texto. O código: o campo com o cursor, ou o que se reconhece como do OTP.
  function campoSoConta() {
    const f = focado(["text", "email", "tel"]);
    if (f) return f;
    const s = senhas();
    if (s.length) return campoConta(s[0]);
    const campos = [...document.querySelectorAll("input")].filter((i) => deTexto(i) && visivel(i) && !i.disabled && !i.readOnly);
    return (
      campos.find((i) => /username|email/.test(i.autocomplete)) ||
      campos.find((i) => i.type === "email") ||
      (campos.length === 1 ? campos[0] : null)
    );
  }
  const campoCodigo = () => focado(["text", "tel", "number"]) || campoOtp();

  // Preenche o código no campo do OTP, se o houver e estiver vazio; devolve se o fez.
  function porOtp(codigo, campo = campoOtp()) {
    if (!campo || campo.value) return false;
    escrever(campo, codigo);
    campo.focus();
    api.runtime.sendMessage({ tipo: "otp-usado" });
    return true;
  }

  // Espera pelo campo do OTP até `ate`: numa página que muda sem se recarregar, aparece depois.
  function vigiarOtp(codigo, ate) {
    if (porOtp(codigo)) return;
    const vigia = setInterval(() => {
      if (porOtp(codigo) || Date.now() > ate) clearInterval(vigia);
    }, 250);
  }

  // Ao abrir a página: o código que ficou da palavra-passe preenchida na anterior.
  api.runtime
    .sendMessage({ tipo: "otp" })
    .then((o) => o && vigiarOtp(o.codigo, o.ate))
    .catch(() => {});

  let aPreencher = false;
  const temSegredo = () => senhas().length > 0 || teclados().length > 0 || Boolean(campoOtp());
  async function umaVez(f) {
    if (aPreencher) return;
    aPreencher = true;
    try {
      await f();
    } finally {
      aPreencher = false;
    }
  }

  // Só a conta: o telemóvel aprova o preencher de sempre e escolhe a conta; a palavra-passe não se usa.
  async function preencherConta(campo) {
    const r = await api.runtime.sendMessage({ tipo: "preencher", so: "conta" });
    if (r && !r.erro && r.utilizador) escrever(campo, r.utilizador);
  }

  // Só o código, no campo dado, mesmo que já tenha alguma coisa.
  async function preencherCodigo(campo) {
    const r = await api.runtime.sendMessage({ tipo: "codigo" });
    if (!r || !r.codigo) return;
    escrever(campo, "");
    porOtp(r.codigo, campo);
  }

  async function preencher() {
    if (aPreencher || !temSegredo()) return;
    aPreencher = true;
    try {
      // Só o campo do código: a página do OTP, depois da palavra-passe. Pede-se só o código.
      if (!senhas().length && !teclados().length) {
        const r = await api.runtime.sendMessage({ tipo: "codigo" });
        if (r && r.codigo) porOtp(r.codigo);
        return;
      }
      // O fundo pede ao Ferrolho; o telemóvel escolhe a conta e aprova.
      const r = await api.runtime.sendMessage({ tipo: "preencher" });
      if (!r || r.erro) return;
      // O código do OTP, depois da conta e do segredo (um campo da conta pode chamar-se «código»):
      // nesta página, antes de o gesto entrar, ou na que aparecer a seguir.
      const otp = () => r.codigo && vigiarOtp(r.codigo, Date.now() + 30 * 1000);
      const teclado = senhas().length ? null : teclados()[0];
      if (teclado) {
        await preencherTeclado(teclado, r);
        otp();
        return;
      }
      const s = senhas();
      const senha = s.find((x) => x === document.activeElement) || s[0];
      if (!senha) return;
      const conta = campoConta(senha);
      if (conta && r.utilizador) escrever(conta, r.utilizador);
      escrever(senha, r.palavra_passe);
      senha.focus();
      otp();
      if (r.gesto) entrar(alvoCampo(senha, r.palavra_passe), r.gesto);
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
      pedir(ATALHOS[e.code]);
    },
    true,
  );

  // Só a conta, só o código, guardar a conta escrita ou, sem `que`, entrar com tudo o que se sabe:
  // o segredo (e o código e o gesto) onde o houver, senão a conta. Devolve se havia onde o fazer.
  function pedir(que) {
    if (que === "guardar-conta") {
      const campo = campoSoConta();
      const novo = campo && campo.value.trim();
      if (!novo) return false;
      api.runtime.sendMessage({ tipo: "mudar-conta", novo });
      return true;
    }
    if (!que && temSegredo()) {
      preencher();
      return true;
    }
    const campo = que === "codigo" ? campoCodigo() : campoSoConta();
    if (!campo) return false;
    umaVez(() => (que === "codigo" ? preencherCodigo(campo) : preencherConta(campo)));
    return true;
  }

  // Os atalhos do browser e os botões da janelinha: responde só quem tem onde preencher.
  api.runtime.onMessage.addListener((m, _remetente, responder) => {
    if (m.tipo === "atalho" && pedir(m.que)) responder(true);
  });

  // Ao submeter: a palavra-passe escrita (num registo ou numa mudança, a nova) vai ao fundo, que
  // a mostra para se guardar; sem palavra-passe, é o primeiro passo de uma entrada em dois, e vai a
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
  // O PIN de cada teclado, só das teclas em que a pessoa carregou, com a conta desse momento. Fica
  // guardado pelo formulário, e não pelo teclado: há páginas que o escondem ao fim do PIN e mostram o
  // botão de entrar noutro sítio (o Novo Banco). Lê-se no mouseup, antes da página (que pode mudar
  // as teclas), e no clique só se não houve mouseup. O «Limpar» recomeça-o e o «Voltar» deita-o fora;
  // submete-se com outro botão do formulário (é o gesto que se aprende), com o submit, ou, se a
  // página o submeter sozinha (form.submit() não avisa ninguém), ao sair dela.
  const digitado = new Map();
  const formDe = (el) => el.form || el.closest("form");
  let premida = null;
  function juntar(form, tecla) {
    const antes = digitado.get(form) || { pin: "", conta: "" };
    const conta = contaDoTeclado(form);
    digitado.set(form, { pin: antes.pin + textoDe(tecla), conta: conta && conta.value ? conta.value : antes.conta });
  }
  function submeterTeclado(form, gesto) {
    const d = digitado.get(form);
    if (!d || !d.pin) return;
    digitado.delete(form);
    api.runtime.sendMessage({ tipo: "submetida", utilizador: d.conta, palavra_passe: d.pin, gesto });
  }
  // Um botão no formulário de um teclado (à vista, ou com um PIN começado): devolve se tratou dele.
  function noTeclado(botao, pessoa, clique) {
    const t = tecladoDe(botao);
    const form = t ? t.form : formDe(botao);
    if (!t && !(form && digitado.has(form))) return false;
    if (t && t.teclas.includes(botao)) {
      const lida = premida && premida.tecla === botao && Date.now() - premida.quando < 1000;
      if (pessoa && (!clique || !lida)) juntar(form, botao);
      if (pessoa && !clique) premida = { tecla: botao, quando: Date.now() };
      return true;
    }
    // Uma tecla com o teclado já escondido (o clique da última, no Novo Banco) não submete nada.
    if (/^\d$/.test(textoDe(botao))) return true;
    if (LIMPAR.test(nomesDe(botao)) || SAIR.test(nomesDe(botao))) {
      if (pessoa) digitado.delete(form);
      return true;
    }
    if (clique) submeterTeclado(form, pessoa ? descrever(botao) : null);
    return true;
  }
  window.addEventListener("pagehide", () => {
    for (const form of [...digitado.keys()]) submeterTeclado(form, null);
  });
  document.addEventListener(
    "mouseup",
    (e) => {
      const botao = e.isTrusted && e.target instanceof Element && e.target.closest(BOTOES);
      if (botao) noTeclado(botao, true, false);
    },
    true,
  );

  document.addEventListener(
    "submit",
    (e) => {
      const form = e.target;
      const t = form instanceof HTMLFormElement && teclados().find((x) => x.form === form);
      if (!t && !digitado.has(form)) return reparar(null);
      if (!t || !t.teclas.includes(e.submitter)) submeterTeclado(form, null);
    },
    true,
  );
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
      if (botao && !noTeclado(botao, e.isTrusted, true)) reparar(botao, e.isTrusted ? descrever(botao) : null);
    },
    true,
  );
})();
