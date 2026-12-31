package org.ferrao.passarchy

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.view.View
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.widget.LinearLayout
import android.widget.ScrollView
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/**
 * O ecrã principal. Registado: a procura, os pedidos pendentes, os códigos OTP e as contas por site
 * (passkeys e palavras-passe juntas), cada uma com a sua ficha; os aparelhos e o avançado em ecrãs
 * próprios. Tudo isto atrás do dedo, pedido cada vez que a app vem para a frente. Antes disso: a
 * ligação ao serviço e o registo.
 */
class Principal : Activity() {
    private lateinit var ligacao: Ligacao
    private lateinit var coluna: LinearLayout

    /** Registado, o conteúdo só aparece depois do dedo; volta a trancar quando a app sai da frente. */
    private var trancada = true

    /** Ao vir para a frente, o pedido do dedo abre sozinho uma vez; depois, pelo botão. */
    private var pedirDedoAoMostrar = true

    /** Uma ligação ou um QR que chegou com a app trancada: só se trata depois do dedo. */
    private var pendente: Uri? = null

    /** O leitor de QR é desta app: tapá-la com ele não a tranca. */
    private var aLerQr = false
    /** A palavra-passe a que vai o OTP do QR que se está a ler (sem ela, o QR é do Ferrolho). */
    private var otpPara: JSONObject? = null

    override fun onCreate(estado: Bundle?) {
        super.onCreate(estado)
        ligacao = Ligacao(this)
        coluna = ecra()
        val faltam = listOf(Manifest.permission.POST_NOTIFICATIONS, Manifest.permission.ACCESS_LOCAL_NETWORK)
            .filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (faltam.isNotEmpty()) requestPermissions(faltam.toTypedArray(), 1)
        tratar(intent)
    }

    override fun onRequestPermissionsResult(pedido: Int, permissoes: Array<String>, resultados: IntArray) {
        super.onRequestPermissionsResult(pedido, permissoes, resultados)
        mostrar()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        tratar(intent)
    }

    override fun onResume() {
        super.onResume()
        mostrar()
    }

    override fun onStop() {
        super.onStop()
        if (aLerQr) return
        trancada = true
        pedirDedoAoMostrar = true
        // Trancada, volta-se a começar pelo início.
        fixarVista(Vista.Inicio)
    }

    /** Trancada: só o título e o botão, se o pedido do dedo se fechar sem o dedo. */
    /**
     * Trancada: os pedidos pendentes veem-se sem o dedo (aprovar continua a pedi-lo); o resto
     * (passkeys, aparelhos, histórico) fica atrás do botão Desbloquear. Sem pedidos à espera, o
     * pedido do dedo abre sozinho uma vez.
     */
    private fun mostrarTrancada() {
        val pendentes = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        coluna.addView(pendentes)
        coluna.botao("Desbloquear", Estilo.PRINCIPAL) { desbloquear() }
        val abrirSozinho = pedirDedoAoMostrar
        pedirDedoAoMostrar = false
        emFundo({ ligacao.pedir("GET", "/pedidos") }) { r ->
            val lista = r.getOrNull()?.takeIf { it.ok }?.json as? JSONArray ?: JSONArray()
            if (!trancada) return@emFundo
            mostrarPendentes(pendentes, lista)
            if (abrirSozinho && lista.length() == 0) desbloquear()
        }
    }

    private fun desbloquear() = pedirDedo(
        "Ferrolho",
        "Desbloquear",
        null,
        {
            trancada = false
            mostrar()
            pendente?.let {
                pendente = null
                tratarUri(it)
            }
        },
        { if (it != CANCELADO) aviso(it) },
    )

    private fun tratar(intent: Intent?) {
        val uri = intent?.data?.takeIf { it.scheme == "passarchy" } ?: return
        // Tratada uma vez: ao recriar a atividade não volta a aparecer.
        intent.data = null
        if (ligacao.registado && trancada) pendente = uri else tratarUri(uri)
    }

    /** Uma ligação passarchy:// (de fora ou de um QR), com a app já destrancada. */
    private fun tratarUri(uri: Uri) {
        when (uri.host) {
            "ligar" -> confirmarLigacao(uri)
            "recuperar" -> Recuperacao.de(uri)?.let { confirmarRecuperacao(it) } ?: aviso("Papel de recuperação inválido.")
            else -> aviso("Ligação do Ferrolho desconhecida.")
        }
    }

    /** `passarchy://ligar?endereco=…&impressao=…` */
    private fun confirmarLigacao(uri: Uri) {
        val endereco = uri.getQueryParameter("endereco")
        val impressao = uri.getQueryParameter("impressao")?.lowercase()
        if (endereco.isNullOrBlank() || impressao == null || !Regex("[0-9a-f]{64}").matches(impressao)) {
            aviso("Ligação inválida.")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Ligar a este serviço?")
            .setMessage("$endereco\n\nImpressão:\n$impressao")
            .setPositiveButton("Ligar") { _, _ ->
                if (impressao != ligacao.impressaoServidor) {
                    ligacao.registado = false
                    ligacao.tokenEnviado = null
                }
                ligacao.endereco = endereco
                ligacao.impressaoServidor = impressao
                recreate()
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    /** O leitor de QR da própria app: a ligação ao serviço ou o papel de recuperação. */
    private fun lerQr() {
        aLerQr = true
        IntentIntegrator(this)
            .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            .setPrompt("Aponta para o QR da ligação ou do papel de recuperação")
            .setBeepEnabled(false)
            .setOrientationLocked(false)
            .initiateScan()
    }

    @Deprecated("O IntentIntegrator do ZXing responde por aqui.")
    override fun onActivityResult(pedido: Int, resultado: Int, dados: Intent?) {
        val lido = IntentIntegrator.parseActivityResult(pedido, resultado, dados)
        if (lido == null) {
            super.onActivityResult(pedido, resultado, dados)
            return
        }
        aLerQr = false
        otpPara?.let { pp ->
            otpPara = null
            lido.contents?.let { guardarOtp(pp, it) }
            return
        }
        val uri = Uri.parse(lido.contents ?: return)
        when {
            uri.scheme != "passarchy" -> aviso("Este código QR não é do Ferrolho.")
            ligacao.registado && trancada -> pendente = uri
            else -> tratarUri(uri)
        }
    }

    private fun confirmarRecuperacao(r: Recuperacao) {
        AlertDialog.Builder(this)
            .setTitle("Registar este telemóvel com o papel de recuperação?")
            .setMessage("${r.endereco}\n\nImpressão do serviço:\n${r.impressao}")
            .setPositiveButton("Registar") { _, _ -> recuperar(r) }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    /**
     * Regista este telemóvel só com o papel: o dedo assina a prova com a chave de aprovação e a app
     * liga-se ao serviço com a identidade derivada do código, que o serviço aceita sem convite.
     */
    private fun recuperar(r: Recuperacao) {
        val assinatura = try {
            Chaves.assinatura()
        } catch (e: Exception) {
            aviso(e.message)
            return
        }
        pedirDedo(
            "Registar este telemóvel",
            "Com o papel de recuperação",
            android.hardware.biometrics.BiometricPrompt.CryptoObject(assinatura),
            { resultado ->
                val s = resultado.cryptoObject!!.signature!!
                val impressao = Chaves.impressao()
                val desbloqueio = Chaves.desbloqueioSec1()
                s.update(Pedidos.mensagemRegisto(impressao, desbloqueio))
                val corpo = JSONObject()
                    .put("nome", Build.MODEL)
                    .put("impressao", impressao)
                    .put("chave_aprovacao", Chaves.aprovacaoSec1())
                    .put("chave_desbloqueio", desbloqueio)
                    .put("prova", b64(s.sign()))
                    .put("codigo", r.codigo)
                emFundo({
                    val (certificado, chave) = r.identidade()
                    Cliente(r.endereco, r.impressao, certificado, chave).pedir("POST", "/aparelhos/recuperar", corpo)
                }) { feito ->
                    val resposta = feito.getOrElse {
                        aviso(it.message)
                        return@emFundo
                    }
                    if (resposta.ok) {
                        ligacao.endereco = r.endereco
                        ligacao.impressaoServidor = r.impressao
                        ligacao.registado = true
                        ligacao.tokenEnviado = null
                        ligacao = Ligacao(this)
                        aviso("Telemóvel registado com o papel de recuperação.")
                    } else {
                        aviso(resposta.erro)
                    }
                    mostrar()
                }
            },
            { aviso(it) },
        )
    }

    private fun colarLigacao() {
        val texto = getSystemService(ClipboardManager::class.java).primaryClip
            ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
        if (texto == null || !texto.startsWith("passarchy://")) {
            aviso("Copia primeiro a ligação que o PC mostra (passarchy://ligar?…).")
            return
        }
        confirmarLigacao(Uri.parse(texto))
    }

    private fun mostrar() {
        coluna.removeAllViews()
        coluna.titulo("Ferrolho")
        if (ligacao.registado && trancada) return mostrarTrancada()
        if (!Chaves.existem()) {
            coluna.texto("A criar as chaves deste telemóvel…")
            emFundo({ Chaves.criar() }) { r ->
                r.exceptionOrNull()?.let { aviso("Não consegui criar as chaves: ${it.message}") }
                mostrar()
            }
            return
        }
        val invalidada = try {
            Chaves.assinatura()
            false
        } catch (_: KeyPermanentlyInvalidatedException) {
            true
        }
        if (invalidada) {
            coluna.texto(
                "As impressões digitais deste telemóvel mudaram e as chaves deixaram de funcionar. " +
                    "Para voltar a aprovar, é preciso registá-lo outra vez, como um aparelho novo " +
                    "(e revogar o antigo no PC).",
            )
            coluna.botao("Começar de novo") {
                Chaves.apagar()
                ligacao.registado = false
                ligacao.tokenEnviado = null
                mostrar()
            }
            return
        }

        if (ligacao.pronta) return mostrarPainel()

        coluna.seccao("Este telemóvel")
        val impressao = Chaves.impressao()
        coluna.texto(impressao, mono = true)
        coluna.botao("Partilhar a impressão") { partilharImpressao(impressao) }

        coluna.seccao("Serviço")
        if (!ligacao.configurada) {
            coluna.texto(
                "Lê o QR da ligação (no PC, `ferrolho ligacao`) ou o do papel de recuperação, " +
                    "ou cola a ligação passarchy://…",
            )
            coluna.botao("Ler código QR") { lerQr() }
            coluna.botao("Colar ligação") { colarLigacao() }
            return
        }
        coluna.texto(ligacao.endereco!!)
        coluna.texto(ligacao.impressaoServidor!!, mono = true)
        val estado = coluna.texto("A ver o estado…")
        val corpo = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        coluna.addView(corpo)
        coluna.botao("Atualizar") { mostrar() }
        coluna.botao("Ler código QR") { lerQr() }
        coluna.botao("Mudar de serviço") { colarLigacao() }
        mostrarRegisto(estado, corpo)
    }

    private fun partilharImpressao(impressao: String) {
        startActivity(
            Intent.createChooser(
                Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, impressao),
                "Impressão deste telemóvel",
            ),
        )
    }

    private fun semLigacao(e: Throwable): String =
        if (!ligacao.registado && (e is javax.net.ssl.SSLException || e is java.net.SocketException)) {
            "O serviço recusou a ligação (${e.message}). Se ainda não convidaste este telemóvel: no PC, " +
                "ferrolho convidar --nome <nome> --tipo telemovel --impressao <a impressão acima> " +
                "(com --codigo, se for o primeiro), e depois Atualizar."
        } else {
            "Sem ligação ao serviço: ${e.message}"
        }

    /** Ainda não registado: pedir o registo e acompanhar a aprovação. */
    private fun mostrarRegisto(estado: android.widget.TextView, corpo: LinearLayout) {
        emFundo({ ligacao.pedir("GET", "/aparelhos/registo") }) { r ->
            val resposta = r.getOrElse {
                estado.text = semLigacao(it)
                return@emFundo
            }
            if (!resposta.ok) {
                estado.text = resposta.erro
                return@emFundo
            }
            when (val situacao = resposta.objeto.optString("situacao")) {
                "registado" -> {
                    ligacao.registado = true
                    mostrar()
                }
                "convidado" -> {
                    estado.text = "Convidado. Pede o registo; depois aprova-o outro telemóvel, ou o código de recuperação no PC."
                    corpo.botao("Pedir o registo") { pedirRegisto() }
                }
                "pendente" -> estado.text =
                    "Registo pedido. À espera da aprovação noutro telemóvel, ou com o código no PC."
                else -> {
                    estado.text = "O pedido de registo ficou $situacao."
                    corpo.botao("Pedir o registo outra vez") { pedirRegisto() }
                }
            }
        }
    }

    private class Painel(
        val estado: JSONObject,
        val pedidos: JSONArray,
        val passkeys: List<JSONObject>,
        val palavras: List<JSONObject>,
        val aparelhos: List<JSONObject>,
    )

    /** O que se vê depois do dedo: o início, a ficha de uma conta, os aparelhos ou o avançado. */
    private sealed interface Vista {
        data object Inicio : Vista
        data object Aparelhos : Vista
        data object Avancado : Vista
        data class Passkey(val id: String) : Vista
        data class PalavraPasse(val id: String) : Vista
    }

    private var painel: Painel? = null
    private var vista: Vista = Vista.Inicio
    private var procura = ""

    /** O voltar do sistema, fora do início: regressa a ele. */
    private val voltarAoInicio = OnBackInvokedCallback { irPara(Vista.Inicio) }
    private var voltarRegistado = false

    private fun fixarVista(v: Vista) {
        vista = v
        val fora = v != Vista.Inicio
        if (fora == voltarRegistado) return
        if (fora) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, voltarAoInicio)
        } else {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(voltarAoInicio)
        }
        voltarRegistado = fora
    }

    private fun irPara(v: Vista) {
        fixarVista(v)
        desenhar()
        (coluna.parent as? ScrollView)?.scrollTo(0, 0)
    }

    /** Registado: vai buscar tudo ao serviço de uma vez e mostra-o; atualiza a cada regresso. */
    private fun mostrarPainel() {
        val estado = coluna.texto("A ligar ao serviço…", secundario = true)
        emFundo({
            fun obter(caminho: String): Any? {
                val r = ligacao.pedir("GET", caminho)
                if (!r.ok) throw IllegalStateException(r.erro)
                return r.json
            }
            fun lista(caminho: String): List<JSONObject> {
                val a = obter(caminho) as JSONArray
                return (0 until a.length()).map { a.getJSONObject(it) }
            }
            Painel(
                obter("/estado") as JSONObject,
                obter("/pedidos") as JSONArray,
                lista("/passkeys"),
                lista("/palavras-passe"),
                lista("/aparelhos"),
            )
        }) { r ->
            painel = r.getOrElse {
                estado.text = "Sem ligação ao serviço: ${it.message}"
                coluna.botao("Tentar de novo", Estilo.PRINCIPAL) { mostrar() }
                // Sem o serviço, o avançado continua à mão: é lá que se muda de serviço.
                coluna.botao("Avançado") { irPara(Vista.Avancado) }
                return@emFundo
            }
            enviarTokenFirebase()
            desenhar()
        }
    }

    /** Desenha a vista atual com o que veio do serviço; uma conta que já não existe volta ao início. */
    private fun desenhar() {
        if (ligacao.registado && trancada) return mostrar()
        coluna.removeAllViews()
        val v = vista
        if (v == Vista.Avancado) return desenharAvancado()
        val p = painel ?: return mostrar()
        when (v) {
            Vista.Aparelhos -> return desenharAparelhos(p)
            is Vista.Passkey -> p.passkeys.find { it.campo("id_credencial") == v.id }?.let { return fichaPasskey(it) }
            is Vista.PalavraPasse -> p.palavras.find { it.campo("id") == v.id }?.let { return fichaPalavraPasse(it) }
            else -> {}
        }
        if (v != Vista.Inicio) return irPara(Vista.Inicio)
        desenharInicio(p)
    }

    /** O topo dos ecrãs de dentro: o voltar e o título. */
    private fun topo(titulo: String) {
        coluna.botaoCurto("‹ Voltar") { irPara(Vista.Inicio) }
        coluna.titulo(titulo)
    }

    /**
     * O início: a procura, os pedidos pendentes, os códigos OTP e as contas (passkeys e
     * palavras-passe juntas, por site); os aparelhos e o avançado no fim, nos seus botões.
     */
    private fun desenharInicio(p: Painel) {
        coluna.titulo("Ferrolho")
        val n = p.passkeys.size
        val np = p.palavras.size
        coluna.texto(
            "Ligado · $n ${if (n == 1) "passkey" else "passkeys"} · $np ${if (np == 1) "palavra-passe" else "palavras-passe"}",
            secundario = true,
        )
        val listas = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        coluna.campoProcura("Procurar site ou conta…", procura) {
            procura = it
            desenharContas(listas, p)
        }
        mostrarPendentes(coluna, p.pedidos)
        coluna.addView(listas)
        desenharContas(listas, p)
        coluna.fila().apply {
            setPadding(0, dp(24), 0, 0)
            botao("Aparelhos") { irPara(Vista.Aparelhos) }
            botao("Histórico") {
                verHistorico("últimos 20 pedidos") { it.sortedByDescending { e -> e.optLong("fechado") }.take(20) }
            }
            botao("Avançado") { irPara(Vista.Avancado) }
        }
    }

    private fun mostrarPendentes(corpo: LinearLayout, pedidos: JSONArray) {
        if (pedidos.length() == 0) return
        corpo.seccao("Pedidos pendentes")
        for (i in 0 until pedidos.length()) {
            mostrarPedido(corpo.cartao(), ligacao, pedidos.getJSONObject(i)) {
                aviso(it)
                mostrar()
            }
        }
    }

    /** Uma conta da lista: uma passkey ou uma palavra-passe, com o site como se mostra. */
    private class Conta(val site: String, val nome: String, val passkey: JSONObject?, val palavra: JSONObject?) {
        val otp get() = palavra?.optBoolean("otp") == true
    }

    private fun desenharContas(listas: LinearLayout, p: Painel) {
        listas.removeAllViews()
        val q = procura.trim().lowercase()
        val todas = (
            p.passkeys.map { Conta(it.campo("rp_id").orEmpty(), Pedidos.nomeConta(it), it, null) } +
                p.palavras.map { Conta(Pedidos.site(it.optString("site")), Pedidos.contaPalavraPasse(it), null, it) }
            ).filter { q.isEmpty() || q in it.site.lowercase() || q in it.nome.lowercase() }
        val comOtp = todas.filter { it.otp }.sortedWith(compareBy({ it.site }, { it.nome.lowercase() }))
        if (comOtp.isNotEmpty()) {
            listas.seccao("Códigos OTP")
            for (c in comOtp) listas.linhaComBotao("${c.site} · ${c.nome}", "Ver código") { verOtp(c.palavra!!) }
        }
        listas.seccao("Contas")
        if (todas.isEmpty()) {
            listas.texto(if (q.isEmpty()) "Ainda não há contas." else "Nenhuma conta com «${procura.trim()}».", secundario = true)
            return
        }
        for ((site, doSite) in todas.groupBy { it.site }.toSortedMap()) {
            listas.subtitulo(site)
            for (c in doSite.sortedWith(compareBy({ it.palavra != null }, { it.nome.lowercase() }))) {
                val tipo = when {
                    c.passkey != null -> "passkey"
                    c.otp -> "palavra-passe · OTP"
                    else -> "palavra-passe"
                }
                listas.linhaBotao(c.nome, tipo) {
                    irPara(
                        if (c.passkey != null) {
                            Vista.Passkey(c.passkey.getString("id_credencial"))
                        } else {
                            Vista.PalavraPasse(c.palavra!!.getString("id"))
                        },
                    )
                }
            }
        }
    }

    private fun fichaPasskey(p: JSONObject) {
        val id = p.getString("id_credencial")
        val nome = Pedidos.nomeConta(p)
        topo(nome)
        coluna.texto(p.campo("rp_id").orEmpty())
        val linhas = listOfNotNull(
            p.campo("nome_visivel")?.takeIf { it != nome }?.let { "Nome visível: $it" },
            "Passkey criada a ${data(p.optLong("criada"))}",
        )
        coluna.texto(linhas.joinToString("\n"), secundario = true)
        coluna.botao("Histórico") {
            verHistorico("$nome em ${p.campo("rp_id").orEmpty()}") { Historico.filtrar(it, "passkey:$id", p) }
        }
        coluna.botao("Apagar", Estilo.PERIGO) { apagar(p) }
    }

    /** Apagar uma passkey: o pedido aprova-se logo aqui, com o dedo. */
    private fun apagar(passkey: JSONObject) {
        val corpo = JSONObject().put("id_credencial", passkey.getString("id_credencial"))
        decidirAqui({ ligacao.pedir("POST", "/pedidos/apagar", corpo) }) {
            AlertDialog.Builder(this)
                .setTitle("Passkey apagada")
                .setMessage(
                    "A passkey saiu do serviço, mas o site continua a mostrá-la até a tirares nas " +
                        "definições de segurança da conta.",
                )
                .setPositiveButton("OK", null)
                .show()
            mostrar()
        }
    }

    private fun fichaPalavraPasse(pp: JSONObject) {
        val otp = pp.optBoolean("otp")
        topo(Pedidos.contaPalavraPasse(pp))
        coluna.texto(Pedidos.site(pp.optString("site")))
        val linhas = listOf(
            "Palavra-passe guardada a ${data(pp.optLong("criada"))}",
            "Alterada a ${data(pp.optLong("alterada"))}",
            if (otp) "Com código OTP" else "Sem código OTP",
        )
        coluna.texto(linhas.joinToString("\n"), secundario = true)
        if (otp) coluna.botao("Ver código OTP", Estilo.PRINCIPAL) { verOtp(pp) }
        coluna.botao("Copiar palavra-passe", if (otp) Estilo.TONAL else Estilo.PRINCIPAL) {
            abrirPalavraPasse(pp) {
                copiar(it, "palavra-passe")
                aviso("Palavra-passe copiada.")
            }
        }
        coluna.botao("Mostrar palavra-passe") { abrirPalavraPasse(pp) { mostrarPalavraPasse(pp, it) } }
        coluna.botao(if (otp) "Substituir OTP" else "Adicionar OTP") { pedirOtp(pp) }
        coluna.botao("Apagar", Estilo.PERIGO) { apagarPalavraPasse(pp) }
    }

    /**
     * O OTP (TOTP) de uma palavra-passe: o QR que o site mostra ao ligar a autenticação em dois
     * passos, ou o `otpauth://…` (ou a chave) copiado, por exemplo do Bitwarden. O segredo vai para
     * o serviço, que o cifra com a chave da entrada depois de o dedo a abrir.
     */
    private fun pedirOtp(pp: JSONObject) {
        val caixa = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
        }
        lateinit var d: AlertDialog
        caixa.botao("Ler QR", Estilo.PRINCIPAL) {
            d.dismiss()
            otpPara = pp
            aLerQr = true
            IntentIntegrator(this)
                .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setPrompt("Aponta para o QR da autenticação em dois passos")
                .setBeepEnabled(false)
                .setOrientationLocked(false)
                .initiateScan()
        }
        caixa.botao("Colar") {
            d.dismiss()
            val copiado = getSystemService(ClipboardManager::class.java).primaryClip
                ?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)
                ?.coerceToText(this)
                ?.toString()
                ?.trim()
            if (copiado.isNullOrEmpty()) aviso("Não há nada copiado.") else guardarOtp(pp, copiado, colado = true)
        }
        d = AlertDialog.Builder(this)
            .setTitle("Código OTP de ${Pedidos.site(pp.optString("site"))}")
            .setView(caixa)
            .setNegativeButton("Cancelar", null)
            .create()
        d.show()
    }

    /** Guarda o OTP; o que veio colado sai da área de transferência depois de guardado (é o segredo). */
    private fun guardarOtp(pp: JSONObject, otp: String, colado: Boolean = false) {
        val corpo = JSONObject().put("palavra_passe", pp.getString("id")).put("otp", otp)
        decidirAqui({ ligacao.pedir("POST", "/pedidos/guardar-otp", corpo) }) {
            if (colado) getSystemService(ClipboardManager::class.java).clearPrimaryClip()
            aviso("Código OTP guardado.")
            mostrar()
        }
    }

    /**
     * O código do OTP, sem a palavra-passe: o serviço manda o deste período e o do seguinte, selados
     * para uma chave temporária deste ecrã, que se esquece logo a seguir.
     */
    private fun verOtp(pp: JSONObject) {
        val par = Selagem.parNovo()
        val chave = b64(Chaves.sec1(par.public as java.security.interfaces.ECPublicKey))
        val corpo = JSONObject().put("palavra_passe", pp.getString("id")).put("chave", chave)
        decidirAqui({ ligacao.pedir("POST", "/pedidos/ver-otp", corpo) }) { id ->
            emFundo({
                val r = ligacao.pedir("GET", "/pedidos/$id/resultado?espera_ms=10000")
                if (!r.ok) throw IllegalStateException(r.erro)
                val res = r.objeto.optJSONObject("resultado")
                    ?: throw IllegalStateException("o serviço não entregou o código")
                val selados = res.getJSONArray("codigos")
                val codigos = (0 until selados.length()).map {
                    String(Selagem.abrirCom(par.private, selados.getJSONObject(it), Pedidos.rotuloCodigoOtp(chave)))
                }
                Triple(codigos, res.getLong("inicio"), res.getLong("periodo"))
            }) { r ->
                val (codigos, inicio, periodo) = r.getOrElse { return@emFundo aviso(it.message) }
                mostrarOtp(pp, codigos, inicio, periodo)
            }
        }
    }

    /**
     * O código atual, com os segundos que lhe faltam; nos últimos 10 s também o seguinte, que passa a
     * atual quando chegar a vez dele. Depois dos dois, pede-se outro (com o dedo).
     */
    private fun mostrarOtp(pp: JSONObject, codigos: List<String>, inicio: Long, periodo: Long) {
        val cores = Cores(this)
        val caixa = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(8))
        }
        val codigo = android.widget.TextView(this).apply {
            typeface = android.graphics.Typeface.MONOSPACE
            textSize = 40f
            setTextColor(cores.texto)
            setPadding(0, dp(8), 0, dp(4))
        }
        caixa.addView(codigo)
        val falta = caixa.texto(secundario = true)
        val seguinte = caixa.texto(mono = true, secundario = true)
        var atual: String? = null
        lateinit var d: AlertDialog
        val botoes = caixa.fila()
        val copiarBotao = botoes.botao("Copiar", Estilo.PRINCIPAL) {
            atual?.let {
                copiar(it, "código OTP")
                aviso("Código copiado.")
            }
        }
        botoes.botao("Fechar") { d.dismiss() }
        val outro = caixa.botao("Pedir outro código", Estilo.PRINCIPAL) {
            d.dismiss()
            verOtp(pp)
        }
        val agrupar = { c: String -> "${c.take(c.length / 2)} ${c.drop(c.length / 2)}" }
        val relogio = android.os.Handler(android.os.Looper.getMainLooper())
        val tique = object : Runnable {
            override fun run() {
                val agora = System.currentTimeMillis() / 1000
                val n = ((agora - inicio) / periodo).toInt().coerceAtLeast(0)
                val vivo = n in codigos.indices
                atual = codigos.getOrNull(n)
                codigo.text = atual?.let(agrupar) ?: "Expirou"
                copiarBotao.visibility = if (vivo) View.VISIBLE else View.GONE
                outro.visibility = if (vivo) View.GONE else View.VISIBLE
                if (!vivo) {
                    falta.text = ""
                    seguinte.text = ""
                    return
                }
                val resta = inicio + (n + 1) * periodo - agora
                falta.text = "Válido mais $resta s"
                val prox = codigos.getOrNull(n + 1)
                seguinte.text = if (prox != null && resta <= 10) "A seguir: ${agrupar(prox)}" else ""
                relogio.postDelayed(this, 1000)
            }
        }
        d = AlertDialog.Builder(this)
            .setTitle("${Pedidos.contaPalavraPasse(pp)} em ${Pedidos.site(pp.optString("site"))}")
            .setView(caixa)
            .create()
        d.setOnDismissListener { relogio.removeCallbacksAndMessages(null) }
        // Fora das capturas de ecrã e da vista das apps recentes.
        d.window?.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
        )
        tique.run()
        d.show()
    }

    /**
     * Abre uma palavra-passe: é um preenchimento como o do browser, pedido e aprovado aqui com o
     * dedo, entregue a uma chave temporária deste ecrã, que se esquece logo a seguir.
     */
    private fun abrirPalavraPasse(pp: JSONObject, depois: (String) -> Unit) {
        val par = Selagem.parNovo()
        val chave = b64(Chaves.sec1(par.public as java.security.interfaces.ECPublicKey))
        val corpo = JSONObject()
            .put("endereco", pp.getString("site"))
            .put("chave", chave)
            .put("alvo", pp.getString("id"))
        decidirAqui({ ligacao.pedir("POST", "/pedidos/preencher", corpo) }, conta = pp.getString("id")) { id ->
            emFundo({
                val r = ligacao.pedir("GET", "/pedidos/$id/resultado?espera_ms=10000")
                if (!r.ok) throw IllegalStateException(r.erro)
                val entrega = r.objeto.optJSONObject("resultado")?.optJSONObject("entrega")
                    ?: throw IllegalStateException("o serviço não entregou a palavra-passe")
                String(Selagem.abrirCom(par.private, entrega, Pedidos.rotuloPreenchimento(chave)))
            }) { r -> depois(r.getOrElse { return@emFundo aviso(it.message) }) }
        }
    }

    private fun mostrarPalavraPasse(pp: JSONObject, segredo: String) {
        val texto = android.widget.TextView(this).apply {
            text = segredo
            typeface = android.graphics.Typeface.MONOSPACE
            textSize = 20f
            setTextIsSelectable(true)
            setPadding(dp(24), dp(16), dp(24), dp(8))
        }
        val d = AlertDialog.Builder(this)
            .setTitle("${Pedidos.contaPalavraPasse(pp)} em ${Pedidos.site(pp.optString("site"))}")
            .setView(texto)
            .setPositiveButton("Fechar", null)
            .setNeutralButton("Copiar") { _, _ -> copiar(segredo, "palavra-passe") }
            .create()
        // Fora das capturas de ecrã e da vista das apps recentes.
        d.window?.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
        )
        d.show()
    }

    /** Copia como conteúdo sensível: o Android não o mostra na pré-visualização. */
    private fun copiar(segredo: String, rotulo: String) {
        val clip = android.content.ClipData.newPlainText(rotulo, segredo)
        clip.description.extras = android.os.PersistableBundle().apply {
            putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
    }

    /** Apagar uma palavra-passe: o pedido aprova-se logo aqui, com o dedo. */
    private fun apagarPalavraPasse(pp: JSONObject) {
        val corpo = JSONObject().put("id", pp.getString("id"))
        decidirAqui({ ligacao.pedir("POST", "/pedidos/apagar-palavra-passe", corpo) }) {
            aviso("Palavra-passe apagada.")
            mostrar()
        }
    }

    /** Os aparelhos registados; cada um abre os pormenores e, se se puder, deixa revogá-lo. */
    private fun desenharAparelhos(p: Painel) {
        topo("Aparelhos")
        val telemoveis = p.aparelhos.count { it.optString("tipo") == "telemovel" }
        val este = Chaves.impressao()
        for (a in p.aparelhos) {
            val telemovel = a.optString("tipo") == "telemovel"
            val proprio = a.campo("impressao") == este
            val sobre = "${if (proprio) "Este telemóvel" else if (telemovel) "Telemóvel" else "PC"} · " +
                "registado ${ha(a.optLong("registado"))}"
            coluna.linhaBotao(a.campo("nome") ?: "sem nome", sobre) {
                pormenoresAparelho(a, proprio, revogavel = !proprio && !(telemovel && telemoveis == 1))
            }
        }
    }

    /**
     * Os pormenores de um aparelho. Revoga-se daqui qualquer um menos este telemóvel e o último
     * telemóvel: sem telemóveis, só o papel de recuperação volta a registar um.
     */
    private fun pormenoresAparelho(a: JSONObject, proprio: Boolean, revogavel: Boolean) {
        val tipo = if (a.optString("tipo") == "telemovel") "Telemóvel" else "PC"
        val linhas = listOfNotNull(
            if (proprio) "$tipo · este" else tipo,
            "Registado a ${data(a.optLong("registado"))}",
            a.campo("impressao")?.let { "Impressão ${it.take(16)}…" },
            if (!revogavel && !proprio) "É o último telemóvel: não se pode revogar." else null,
        )
        val nome = a.campo("nome") ?: "sem nome"
        val id = a.getString("id")
        val dialogo = AlertDialog.Builder(this)
            .setTitle(nome)
            .setMessage(linhas.joinToString("\n"))
            .setPositiveButton("Fechar", null)
            .setNeutralButton("Histórico") { _, _ ->
                verHistorico("pedidos do $nome") { Historico.filtrar(it, "aparelho:$id", null) }
            }
        if (revogavel) dialogo.setNegativeButton("Revogar") { _, _ -> revogar(a.getString("id")) }
        dialogo.show()
    }

    /** Revogar um aparelho: o pedido aprova-se logo aqui, com o dedo; as chaves mudam todas. */
    private fun revogar(aparelho: String) {
        decidirAqui({ ligacao.pedir("POST", "/aparelhos/$aparelho/revogar", JSONObject()) }) {
            aviso("Aparelho revogado.")
            mostrar()
        }
    }

    /**
     * Cria um pedido com `criar` e aprova-o logo neste telemóvel ([aprovarPedido]). Se não chegar a
     * ser aprovado, cancela-se no serviço, para não ficar pendente nos outros telemóveis.
     */
    /**
     * Cria um pedido deste telemóvel e aprova-o logo aqui, com o dedo (na `conta`, se for de
     * escolher); `aprovado` recebe o id do pedido.
     */
    private fun decidirAqui(criar: () -> Resposta, conta: String? = null, aprovado: (String) -> Unit) {
        emFundo({
            val r = criar()
            if (!r.ok) throw IllegalStateException(r.erro)
            val id = r.objeto.getString("pedido")
            val p = ligacao.pedir("GET", "/pedidos/$id")
            if (!p.ok) {
                ligacao.pedir("DELETE", "/pedidos/$id")
                throw IllegalStateException(p.erro)
            }
            p.objeto
        }) { r ->
            val p = r.getOrElse { return@emFundo aviso(it.message) }
            aprovarPedido(ligacao, p, conta, { aprovado(p.getString("id")) }) { erro ->
                aviso(erro)
                emFundo({ ligacao.pedir("DELETE", "/pedidos/${p.getString("id")}") }) { mostrar() }
            }
        }
    }

    /**
     * O histórico deste telemóvel, filtrado por `filtrar`. Pede o dedo uma vez: sem a chave de
     * histórico registada, é o pedido do dedo do registo, que também a abre durante 30 s.
     */
    private fun verHistorico(titulo: String, filtrar: (List<JSONObject>) -> List<JSONObject>) {
        fun abrir(primeira: Boolean) {
            emFundo({ filtrar(Historico.ler(ligacao)).sortedByDescending { it.optLong("fechado") } }) { r ->
                val entradas = r.getOrElse { return@emFundo aviso(it.message) }
                mostrarHistorico(titulo, entradas, primeira)
            }
        }
        val falhou = { erro: String -> if (erro != CANCELADO) aviso(erro) }
        if (ligacao.historicoRegistado) {
            pedirDedo("Ver o histórico", titulo, null, { abrir(primeira = false) }, falhou)
        } else {
            registarHistorico(ligacao, depois = { abrir(primeira = true) }, falhou = falhou)
        }
    }

    private fun mostrarHistorico(titulo: String, entradas: List<JSONObject>, primeira: Boolean) {
        val caixa = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), dp(8))
        }
        if (primeira) {
            caixa.texto(
                "O histórico deste telemóvel começa agora: os pedidos anteriores não ficaram guardados para ele.",
                secundario = true,
            )
        } else if (entradas.isEmpty()) {
            caixa.texto("Nada no histórico.", secundario = true)
        }
        for (e in entradas) {
            val (principal, secundario) = Historico.descrever(e)
            caixa.linha(principal, secundario)
        }
        AlertDialog.Builder(this)
            .setTitle("Histórico: $titulo")
            .setView(ScrollView(this).apply { addView(caixa) })
            .setPositiveButton("Fechar", null)
            .show()
    }

    /** O avançado: as impressões, ler um QR e mudar de serviço. */
    private fun desenharAvancado() {
        topo("Avançado")
        val c = coluna.cartao()
        c.subtitulo("Este telemóvel")
        val impressao = Chaves.impressao()
        c.texto(impressao, mono = true)
        c.botao("Partilhar a impressão") { partilharImpressao(impressao) }
        c.subtitulo("Serviço")
        c.texto(ligacao.endereco.orEmpty())
        c.texto(ligacao.impressaoServidor.orEmpty(), mono = true)
        c.botao("Ler código QR") { lerQr() }
        c.botao("Mudar de serviço") { colarLigacao() }
    }

    private fun data(segundos: Long): String =
        DateFormat.getDateInstance(DateFormat.LONG, Locale.forLanguageTag("pt-PT")).format(Date(segundos * 1000))

    private fun ha(segundos: Long): String {
        val d = System.currentTimeMillis() / 1000 - segundos
        return when {
            d < 60 -> "há menos de um minuto"
            d < 3600 -> "há ${d / 60} min"
            d < 86_400 -> "há ${d / 3600} h"
            d < 2 * 86_400 -> "há 1 dia"
            else -> "há ${d / 86_400} dias"
        }
    }

    /** Pede o registo: a chave de aprovação assina a prova, com o dedo. */
    private fun pedirRegisto() {
        val assinatura = try {
            Chaves.assinatura()
        } catch (e: Exception) {
            aviso(e.message)
            return
        }
        pedirDedo(
            "Pedir o registo deste telemóvel",
            "Prova ao serviço que este telemóvel tem a chave de aprovação",
            BiometricPrompt.CryptoObject(assinatura),
            { resultado ->
                val s = resultado.cryptoObject!!.signature!!
                val desbloqueio = Chaves.desbloqueioSec1()
                s.update(Pedidos.mensagemRegisto(Chaves.impressao(), desbloqueio))
                val corpo = JSONObject()
                    .put("chave_aprovacao", Chaves.aprovacaoSec1())
                    .put("chave_desbloqueio", desbloqueio)
                    .put("prova", b64(s.sign()))
                emFundo({ ligacao.pedir("POST", "/aparelhos/registo", corpo) }) { r ->
                    val resposta = r.getOrElse {
                        aviso(it.message)
                        return@emFundo
                    }
                    aviso(if (resposta.ok) "Registo pedido." else resposta.erro)
                    mostrar()
                }
            },
            { aviso(it) },
        )
    }

    private fun enviarTokenFirebase() {
        if (FirebaseApp.getApps(this).isEmpty()) return
        FirebaseMessaging.getInstance().token.addOnSuccessListener { token ->
            emFundo({ ligacao.enviarToken(token) }) {}
        }
    }
}
