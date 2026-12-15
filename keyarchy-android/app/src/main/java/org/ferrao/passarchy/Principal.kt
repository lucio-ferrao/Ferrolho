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
 * O ecrã principal. Registado: o estado da ligação, os pedidos pendentes, as passkeys por site, os
 * aparelhos e, fechado, o avançado (impressões, ler QR, mudar de serviço); tudo isto atrás do dedo,
 * pedido cada vez que a app vem para a frente. Antes disso: a ligação ao serviço e o registo.
 */
class Principal : Activity() {
    private lateinit var ligacao: Ligacao
    private lateinit var coluna: LinearLayout
    private var avancadoAberto = false

    /** Registado, o conteúdo só aparece depois do dedo; volta a trancar quando a app sai da frente. */
    private var trancada = true

    /** Ao vir para a frente, o pedido do dedo abre sozinho uma vez; depois, pelo botão. */
    private var pedirDedoAoMostrar = true

    /** Uma ligação ou um QR que chegou com a app trancada: só se trata depois do dedo. */
    private var pendente: Uri? = null

    /** O leitor de QR é desta app: tapá-la com ele não a tranca. */
    private var aLerQr = false
    /** A palavra-passe a que vai o OTP do QR que se está a ler (sem ela, o QR é do Keyarchy). */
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
        "Keyarchy",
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
            else -> aviso("Ligação do Keyarchy desconhecida.")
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
            uri.scheme != "passarchy" -> aviso("Este código QR não é do Keyarchy.")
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
        coluna.titulo("Keyarchy")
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
                "Lê o QR da ligação (no PC, `keyarchy ligacao`) ou o do papel de recuperação, " +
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
                "keyarchy convidar --nome <nome> --tipo telemovel --impressao <a impressão acima> " +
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
        val passkeys: JSONArray,
        val palavras: JSONArray,
        val aparelhos: JSONArray,
    )

    /** Registado: vai buscar tudo ao serviço de uma vez e mostra-o; atualiza a cada regresso. */
    private fun mostrarPainel() {
        val estado = coluna.texto("A ligar ao serviço…", secundario = true)
        val corpo = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        coluna.addView(corpo)
        mostrarAvancado()
        emFundo({
            fun obter(caminho: String): Any? {
                val r = ligacao.pedir("GET", caminho)
                if (!r.ok) throw IllegalStateException(r.erro)
                return r.json
            }
            Painel(
                obter("/estado") as JSONObject,
                obter("/pedidos") as JSONArray,
                obter("/passkeys") as JSONArray,
                obter("/palavras-passe") as JSONArray,
                obter("/aparelhos") as JSONArray,
            )
        }) { r ->
            val painel = r.getOrElse {
                estado.text = "Sem ligação ao serviço: ${it.message}"
                return@emFundo
            }
            val n = painel.estado.optInt("passkeys")
            val np = painel.palavras.length()
            estado.text = "Ligado · $n ${if (n == 1) "passkey" else "passkeys"} · " +
                "$np ${if (np == 1) "palavra-passe" else "palavras-passe"}"
            enviarTokenFirebase()
            mostrarPendentes(corpo, painel.pedidos)
            mostrarPasskeys(corpo, painel.passkeys)
            mostrarPalavrasPasse(corpo, painel.palavras)
            mostrarAparelhos(corpo, painel.aparelhos)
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

    /** As passkeys por site; tocar numa mostra os pormenores e deixa apagá-la. */
    private fun mostrarPasskeys(corpo: LinearLayout, passkeys: JSONArray) {
        corpo.seccao("Passkeys")
        if (passkeys.length() == 0) {
            corpo.cartao().texto("Ainda não há passkeys.", secundario = true)
            return
        }
        val porSite = (0 until passkeys.length())
            .map { passkeys.getJSONObject(it) }
            .groupBy { it.campo("rp_id").orEmpty() }
            .toSortedMap()
        for ((site, contas) in porSite) {
            val c = corpo.cartao()
            c.subtitulo(site)
            for (p in contas.sortedBy { Pedidos.nomeConta(it).lowercase() }) {
                c.linha(Pedidos.nomeConta(p), "criada a ${data(p.optLong("criada"))}") { pormenores(p) }
            }
        }
    }

    private fun pormenores(p: JSONObject) {
        val linhas = listOfNotNull(
            "Site: ${p.campo("rp_id").orEmpty()}",
            p.campo("nome")?.let { "Conta: $it" },
            p.campo("nome_visivel")?.let { "Nome visível: $it" },
            "Criada a ${data(p.optLong("criada"))}",
        )
        val id = p.getString("id_credencial")
        AlertDialog.Builder(this)
            .setTitle(Pedidos.nomeConta(p))
            .setMessage(linhas.joinToString("\n"))
            .setPositiveButton("Fechar", null)
            .setNeutralButton("Histórico") { _, _ ->
                verHistorico("${Pedidos.nomeConta(p)} em ${p.campo("rp_id").orEmpty()}") {
                    Historico.filtrar(it, "passkey:$id", p)
                }
            }
            .setNegativeButton("Apagar") { _, _ -> apagar(p) }
            .show()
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

    /**
     * As palavras-passe: são muitas depois de uma importação, por isso aqui só o número; tocar abre
     * a lista por site, e tocar numa conta mostra os pormenores.
     */
    private fun mostrarPalavrasPasse(corpo: LinearLayout, palavras: JSONArray) {
        corpo.seccao("Palavras-passe")
        if (palavras.length() == 0) {
            corpo.cartao().texto("Ainda não há palavras-passe. Importa-as no PC com keyarchy importar.", secundario = true)
            return
        }
        val n = palavras.length()
        corpo.cartao().linha("$n ${if (n == 1) "palavra-passe" else "palavras-passe"}", "ver por site") {
            listaPalavrasPasse(palavras)
        }
    }

    private fun listaPalavrasPasse(palavras: JSONArray) {
        val caixa = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        var dialogo: AlertDialog? = null
        val porSite = (0 until palavras.length())
            .map { palavras.getJSONObject(it) }
            .groupBy { Pedidos.site(it.optString("site")) }
            .toSortedMap()
        for ((site, contas) in porSite) {
            caixa.subtitulo(site)
            for (pp in contas.sortedBy { Pedidos.contaPalavraPasse(it).lowercase() }) {
                val otp = if (pp.optBoolean("otp")) " · com OTP" else ""
                caixa.linha(Pedidos.contaPalavraPasse(pp), "alterada a ${data(pp.optLong("alterada"))}$otp") {
                    dialogo?.dismiss()
                    pormenoresPalavraPasse(pp)
                }
            }
        }
        dialogo = AlertDialog.Builder(this)
            .setTitle("Palavras-passe")
            .setView(ScrollView(this).apply { addView(caixa) })
            .setPositiveButton("Fechar", null)
            .show()
    }

    private fun pormenoresPalavraPasse(pp: JSONObject) {
        val linhas = listOf(
            "Site: ${pp.optString("site")}",
            "Conta: ${Pedidos.contaPalavraPasse(pp)}",
            "Guardada a ${data(pp.optLong("criada"))}",
            "Alterada a ${data(pp.optLong("alterada"))}",
        )
        val caixa = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        caixa.texto(linhas.joinToString("\n"))
        var dialogo: AlertDialog? = null
        val otp = if (pp.optBoolean("otp")) "guardado · tocar para o substituir" else "ler o QR ou colar a chave"
        caixa.linha("Código OTP", otp) {
            dialogo?.dismiss()
            pedirOtp(pp)
        }
        dialogo = AlertDialog.Builder(this)
            .setTitle(Pedidos.contaPalavraPasse(pp))
            .setView(caixa)
            .setPositiveButton("Mostrar") { _, _ -> verPalavraPasse(pp) }
            .setNeutralButton("Fechar", null)
            .setNegativeButton("Apagar") { _, _ -> apagarPalavraPasse(pp) }
            .show()
    }

    /**
     * O OTP (TOTP) de uma palavra-passe: o QR que o site mostra no PC ao ligar a autenticação em
     * dois passos, ou a chave em texto (`otpauth://…` ou base32). O segredo vai para o serviço, que
     * o cifra com a chave da entrada depois de o dedo a abrir.
     */
    private fun pedirOtp(pp: JSONObject) {
        val campo = android.widget.EditText(this).apply {
            hint = "chave ou otpauth://…"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            typeface = android.graphics.Typeface.MONOSPACE
        }
        val caixa = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
            addView(campo)
        }
        val d = AlertDialog.Builder(this)
            .setTitle("Código OTP de ${Pedidos.site(pp.optString("site"))}")
            .setView(caixa)
            .setPositiveButton("Guardar") { _, _ ->
                val texto = campo.text.toString().trim()
                if (texto.isNotEmpty()) guardarOtp(pp, texto)
            }
            .setNeutralButton("Ler QR") { _, _ ->
                otpPara = pp
                aLerQr = true
                IntentIntegrator(this)
                    .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                    .setPrompt("Aponta para o QR da autenticação em dois passos")
                    .setBeepEnabled(false)
                    .setOrientationLocked(false)
                    .initiateScan()
            }
            .setNegativeButton("Cancelar", null)
            .create()
        d.window?.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
        )
        d.show()
    }

    private fun guardarOtp(pp: JSONObject, otp: String) {
        val corpo = JSONObject().put("palavra_passe", pp.getString("id")).put("otp", otp)
        decidirAqui({ ligacao.pedir("POST", "/pedidos/guardar-otp", corpo) }) {
            aviso("Código OTP guardado.")
            mostrar()
        }
    }

    /**
     * Mostra uma palavra-passe: é um preenchimento como o do browser, pedido e aprovado aqui com o
     * dedo, entregue a uma chave temporária deste ecrã, que se esquece logo a seguir.
     */
    private fun verPalavraPasse(pp: JSONObject) {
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
            }) { r ->
                val segredo = r.getOrElse { return@emFundo aviso(it.message) }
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
                    .setNeutralButton("Copiar") { _, _ -> copiar(segredo) }
                    .create()
                // Fora das capturas de ecrã e da vista das apps recentes.
                d.window?.setFlags(
                    android.view.WindowManager.LayoutParams.FLAG_SECURE,
                    android.view.WindowManager.LayoutParams.FLAG_SECURE,
                )
                d.show()
            }
        }
    }

    /** Copia como conteúdo sensível: o Android não o mostra na pré-visualização. */
    private fun copiar(segredo: String) {
        val clip = android.content.ClipData.newPlainText("palavra-passe", segredo)
        clip.description.extras = android.os.PersistableBundle().apply {
            putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        getSystemService(android.content.ClipboardManager::class.java).setPrimaryClip(clip)
    }

    /** Apagar uma palavra-passe: o pedido aprova-se logo aqui, com o dedo. */
    private fun apagarPalavraPasse(pp: JSONObject) {
        val corpo = JSONObject().put("id", pp.getString("id"))
        decidirAqui({ ligacao.pedir("POST", "/pedidos/apagar-palavra-passe", corpo) }) {
            aviso("Palavra-passe apagada.")
            mostrar()
        }
    }

    /** Os aparelhos registados; tocar num mostra os pormenores e, se se puder, deixa revogá-lo. */
    private fun mostrarAparelhos(corpo: LinearLayout, aparelhos: JSONArray) {
        corpo.seccao("Aparelhos")
        val c = corpo.cartao()
        val lista = (0 until aparelhos.length()).map { aparelhos.getJSONObject(it) }
        val telemoveis = lista.count { it.optString("tipo") == "telemovel" }
        val este = Chaves.impressao()
        for (a in lista) {
            val telemovel = a.optString("tipo") == "telemovel"
            val proprio = a.campo("impressao") == este
            val sobre = "${if (proprio) "Este telemóvel" else if (telemovel) "Telemóvel" else "PC"} · " +
                "registado ${ha(a.optLong("registado"))}"
            c.linha(a.campo("nome") ?: "sem nome", sobre) {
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

    /** O avançado, fechado até se tocar: as impressões, ler um QR e mudar de serviço. */
    private fun mostrarAvancado() {
        val cabeca = coluna.seccao("")
        val conteudo = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        coluna.addView(conteudo)
        fun aplicar() {
            cabeca.text = if (avancadoAberto) "Avançado ▾" else "Avançado ▸"
            conteudo.visibility = if (avancadoAberto) View.VISIBLE else View.GONE
        }
        cabeca.setOnClickListener {
            avancadoAberto = !avancadoAberto
            aplicar()
        }
        aplicar()
        val c = conteudo.cartao()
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
