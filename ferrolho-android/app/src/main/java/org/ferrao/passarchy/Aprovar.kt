package org.ferrao.passarchy

import android.app.Activity
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import kotlin.math.roundToInt

/**
 * Um pedido aberto pela notificação. Em cima, de onde vem e o X que o recusa; o que se aprova, em
 * letra grande, fica logo acima do botão Aprovar, que está em cima do sensor da impressão digital:
 * o dedo já lá está quando aparece o pedido do dedo.
 */
class Aprovar : Activity() {
    companion object {
        const val EXTRA_ID = "id"

        /**
         * O centro do sensor da impressão digital, debaixo do ecrã e ao meio na largura, a partir do
         * topo: dos limites que o SystemUI do Pixel 8 Pro dá (udfpsBounds 557,2146-787,2376 a 3 px por
         * dp), os mesmos que o Ferrolho usa. O botão é mais alto do que o sensor (77 dp), para o cobrir.
         */
        private const val SENSOR_CENTRO_DP = 2261 / 3f
        private const val BOTAO_ALTURA_DP = 84
        private const val BOTAO_LARGURA_DP = 280
        private const val MARGEM_DP = 24
    }

    private lateinit var ligacao: Ligacao
    private lateinit var cores: Cores
    private lateinit var raiz: FrameLayout
    private lateinit var topo: LinearLayout
    private lateinit var origem: TextView
    private lateinit var fechar: TextView
    private lateinit var rolar: ScrollView
    private lateinit var coluna: LinearLayout
    private lateinit var aprovar: TextView
    /** Até onde vai o topo (a origem e o X), com a barra de estado. */
    private var alturaTopo = 0
    /** A conta escolhida numa entrada ou num preenchimento. */
    private var conta: String? = null
    /** O pedido cujo pedido do dedo já abriu sozinho: não volta a abrir ao recarregar. */
    private var jaPedido: String? = null

    override fun onCreate(estado: Bundle?) {
        super.onCreate(estado)
        ligacao = Ligacao(this)
        cores = Cores(this)
        origem = TextView(this).apply {
            textSize = 16f
            setTextColor(cores.secundario)
            includeFontPadding = false
        }
        fechar = TextView(this).apply {
            text = "✕"
            textSize = 22f
            gravity = Gravity.CENTER
            includeFontPadding = false
            setTextColor(cores.texto)
            contentDescription = "Recusar"
            background = RippleDrawable(ColorStateList.valueOf(cores.tonal), null, GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(0xFFFFFFFF.toInt())
            })
        }
        topo = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(origem, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            // O X fica com a margem de toque para fora: o desenho alinha com a margem do texto.
            addView(fechar, LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginEnd = -dp(12) })
        }
        // O que se aprova encosta-se ao fundo, junto do botão; se não couber, rola.
        coluna = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.BOTTOM
        }
        rolar = ScrollView(this).apply {
            isFillViewport = true
            addView(coluna, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        }
        aprovar = TextView(this).apply {
            text = "Aprovar"
            textSize = 22f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            gravity = Gravity.CENTER
            includeFontPadding = false
            setTextColor(cores.sobreDestaque)
            val forma = GradientDrawable().apply {
                cornerRadius = dp(BOTAO_ALTURA_DP) / 2f
                setColor(cores.destaque)
            }
            background = RippleDrawable(ColorStateList.valueOf(0x40FFFFFF), forma, null)
            elevation = dp(6).toFloat()
            isClickable = true
            visibility = View.GONE
        }
        raiz = FrameLayout(this).apply {
            setBackgroundColor(cores.fundo)
            addView(topo, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP))
            addView(rolar, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(
                aprovar,
                FrameLayout.LayoutParams(dp(BOTAO_LARGURA_DP), dp(BOTAO_ALTURA_DP), Gravity.TOP or Gravity.CENTER_HORIZONTAL),
            )
        }
        raiz.setOnApplyWindowInsetsListener { _, insets ->
            val barras = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            topo.setPadding(barras.left + dp(MARGEM_DP), barras.top + dp(8), barras.right + dp(MARGEM_DP), 0)
            alturaTopo = barras.top + dp(8 + 48 + 16)
            colocar()
            WindowInsets.CONSUMED
        }
        setContentView(raiz)
        carregar(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        carregar(intent)
    }

    /**
     * Põe o centro do botão Aprovar no centro do sensor e o texto entre o topo e o botão. Fora do
     * Pixel 8 Pro fica no mesmo sítio, que é para baixo, onde o polegar chega.
     */
    private fun colocar() = raiz.post {
        val naRaiz = IntArray(2).also { raiz.getLocationOnScreen(it) }[1]
        val botaoTopo = (SENSOR_CENTRO_DP * resources.displayMetrics.density - naRaiz - dp(BOTAO_ALTURA_DP) / 2f).roundToInt()
        (aprovar.layoutParams as FrameLayout.LayoutParams).topMargin = botaoTopo
        aprovar.requestLayout()
        (rolar.layoutParams as FrameLayout.LayoutParams).apply {
            topMargin = alturaTopo
            bottomMargin = raiz.height - botaoTopo + dp(32)
        }
        rolar.requestLayout()
        coluna.setPadding(dp(MARGEM_DP), 0, dp(MARGEM_DP), 0)
    }

    private fun carregar(intent: Intent) {
        val id = intent.getStringExtra(EXTRA_ID) ?: return finish()
        coluna.removeAllViews()
        origem.text = ""
        aprovar.visibility = View.GONE
        fechar.setOnClickListener { finish() }
        linha("A carregar o pedido…", 18f, cores.secundario)
        emFundo({ ligacao.pedir("GET", "/pedidos/$id") }) { r ->
            coluna.removeAllViews()
            val resposta = r.getOrElse {
                linha("Sem ligação ao serviço", 28f, cores.texto, negrito = true)
                linha(it.message ?: "", 16f, cores.secundario)
                return@emFundo
            }
            if (!resposta.ok) {
                linha(resposta.erro, 22f, cores.texto)
                return@emFundo
            }
            mostrar(id, resposta.objeto)
        }
    }

    private fun mostrar(id: String, p: JSONObject) {
        val partes = Pedidos.partes(p)
        origem.text = "Pedido do ${Pedidos.origemDe(p)}"
        linha(partes.acao, 22f, cores.secundario)
        if (p.optString("tipo") == "autorizar") {
            linha(partes.alvo, 20f, cores.texto, mono = true)
        } else {
            linha(partes.alvo, 36f, cores.texto, negrito = true)
        }
        conta = null
        val contas = Pedidos.contas(p)
        val escolher = contas != null && partes.conta == null
        // Mudar o nome de uma conta: qual (escolhida, se houver várias) e o nome novo.
        val mudar = p.optString("tipo") == "mudar-conta"
        if (escolher) {
            linha(if (mudar) "Que conta?" else "Com que conta?", 18f, cores.secundario, cima = 24)
            escolherConta(p)
        } else if (partes.conta != null) {
            linha(if (mudar) "a conta" else "com a conta", 18f, cores.secundario, cima = 20)
            linha(partes.conta, 28f, cores.texto)
            partes.nomeVisivel?.let { linha(it, 18f, cores.secundario) }
            conta = contas?.firstOrNull()?.first
        }
        if (mudar) {
            linha("passa a chamar-se", 18f, cores.secundario, cima = 20)
            linha(p.optString("novo"), 28f, cores.texto)
        }
        Pedidos.contexto(p)?.let {
            val comando = p.optString("tipo") == "preencher"
            if (comando) linha("no comando", 18f, cores.secundario, cima = 20)
            linha(it, 18f, cores.texto, cima = if (comando) 0 else 20, mono = true)
        }
        partes.pormenor?.let { linha(it, 13f, cores.secundario, cima = 20, mono = true) }

        val situacao = p.optString("situacao")
        if (situacao != "pendente") {
            Notificacoes.limpar(this, id)
            val frase = when (situacao) {
                "aprovado" -> "Já foi aprovado."
                "recusado" -> "Foi recusado."
                "cancelado" -> "Foi cancelado por quem o pediu."
                "falhou" -> "Falhou: ${p.optString("erro")}"
                else -> "Já não está à espera de aprovação."
            }
            linha(frase, 20f, cores.texto, cima = 32)
            return
        }
        fun recusar() = emFundo({ ligacao.pedir("POST", "/pedidos/$id/recusar") }) { r ->
            val resposta = r.getOrElse { return@emFundo aviso(it.message) }
            Notificacoes.limpar(this, id)
            aviso(if (resposta.ok) "Recusado." else resposta.erro)
            finish()
        }
        // O dedo aprova e o Recusar do pedido do dedo recusa. Se ele se fechar sem decisão, fica o
        // ecrã com o botão Aprovar em cima do sensor, para tentar outra vez, e o X para recusar.
        fun pedirAprovacao() = aprovarPedido(
            ligacao,
            p,
            conta,
            aprovado = {
                Notificacoes.limpar(this, id)
                aviso("Aprovado.")
                finish()
            },
            recusar = ::recusar,
            falhou = { erro ->
                aprovar.visibility = View.VISIBLE
                if (erro != CANCELADO) aviso(erro)
            },
        )
        fechar.setOnClickListener { recusar() }
        aprovar.setOnClickListener { pedirAprovacao() }
        // Com várias contas, primeiro escolhe-se a conta; senão o pedido do dedo abre logo, uma vez.
        if (escolher || id == jaPedido) {
            aprovar.visibility = View.VISIBLE
        } else {
            jaPedido = id
            pedirAprovacao()
        }
    }

    /** As contas de uma entrada, em letra grande, com a primeira já escolhida. */
    private fun escolherConta(p: JSONObject) {
        val contas = Pedidos.contas(p).orEmpty()
        val grupo = RadioGroup(this)
        contas.forEachIndexed { i, (id, rotulo) ->
            grupo.addView(RadioButton(this).apply {
                text = rotulo
                textSize = 22f
                setTextColor(cores.texto)
                buttonTintList = ColorStateList.valueOf(cores.destaque)
                setPadding(dp(8), dp(10), 0, dp(10))
                this.id = i + 1
                setOnClickListener { conta = id }
            })
        }
        grupo.check(1)
        conta = contas.firstOrNull()?.first
        coluna.addView(grupo)
    }

    private fun linha(
        texto: String,
        tamanho: Float,
        cor: Int,
        negrito: Boolean = false,
        cima: Int = 0,
        mono: Boolean = false,
    ) = coluna.addView(TextView(this).apply {
        text = texto
        setTextSize(TypedValue.COMPLEX_UNIT_SP, tamanho)
        setTextColor(cor)
        if (negrito) setTypeface(typeface, Typeface.BOLD)
        if (mono) typeface = Typeface.MONOSPACE
        includeFontPadding = false
        setPadding(0, dp(cima), 0, dp(4))
    })
}
