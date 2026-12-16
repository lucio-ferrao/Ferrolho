package org.ferrao.passarchy

import android.app.Activity
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.util.TypedValue
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.util.concurrent.Executors

/** Uma thread para os pedidos ao serviço; o resultado volta à thread principal. */
private val fundo = Executors.newSingleThreadExecutor()

fun <T> Activity.emFundo(trabalho: () -> T, depois: (Result<T>) -> Unit) {
    fundo.execute {
        val r = runCatching(trabalho)
        r.exceptionOrNull()?.let { android.util.Log.w("Keyarchy", "pedido falhou", it) }
        runOnUiThread { if (!isDestroyed) depois(r) }
    }
}

fun Activity.aviso(texto: String?) = Toast.makeText(this, texto ?: "Erro.", Toast.LENGTH_LONG).show()

fun Context.dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

/** As cores do sistema (Material You), no tema claro ou no escuro. */
class Cores(c: Context) {
    private val escuro =
        (c.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

    private val cor = { claro: Int, noEscuro: Int -> c.getColor(if (escuro) noEscuro else claro) }

    val fundo = cor(android.R.color.system_neutral1_10, android.R.color.system_neutral1_900)
    val cartao = cor(android.R.color.system_neutral1_50, android.R.color.system_neutral1_800)
    val texto = cor(android.R.color.system_neutral1_900, android.R.color.system_neutral1_100)
    val secundario = cor(android.R.color.system_neutral2_700, android.R.color.system_neutral2_200)
    val destaque = cor(android.R.color.system_accent1_600, android.R.color.system_accent1_200)
    val sobreDestaque = cor(android.R.color.system_accent1_0, android.R.color.system_accent1_800)
    val tonal = cor(android.R.color.system_accent2_100, android.R.color.system_accent2_700)
    val sobreTonal = cor(android.R.color.system_accent2_900, android.R.color.system_accent2_100)

    /** O vermelho de erro do Material 3, que o sistema não dá. */
    val perigo = if (escuro) 0xFFF2B8B5.toInt() else 0xFFB3261E.toInt()
    val sobrePerigo = if (escuro) 0xFF601410.toInt() else 0xFFFFFFFF.toInt()
}

enum class Estilo { PRINCIPAL, TONAL, PERIGO }

private fun forma(cor: Int, raio: Int) = GradientDrawable().apply {
    cornerRadius = raio.toFloat()
    setColor(cor)
}

/** O toque: a cor `sobre` a 20 %, presa à forma `mascara`. */
private fun toque(sobre: Int, conteudo: GradientDrawable?, mascara: GradientDrawable) =
    RippleDrawable(ColorStateList.valueOf((sobre and 0x00FFFFFF) or 0x33000000), conteudo, mascara)

/**
 * Um ecrã simples: uma coluna dentro de um ScrollView, com as margens do sistema. Todo o texto
 * começa na mesma margem (32 dp): o de fora dos cartões e o de dentro, porque os cartões saem
 * 16 dp para os lados e têm 16 dp por dentro.
 */
fun Activity.ecra(): LinearLayout {
    val coluna = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(32), dp(16), dp(32), dp(32))
        // Os cartões desenham-se para lá da margem.
        clipToPadding = false
        clipChildren = false
    }
    val rolar = ScrollView(this).apply {
        setBackgroundColor(Cores(this@ecra).fundo)
        addView(coluna)
    }
    rolar.setOnApplyWindowInsetsListener { v, insets ->
        val barras = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
        v.setPadding(barras.left, barras.top, barras.right, barras.bottom)
        WindowInsets.CONSUMED
    }
    setContentView(rolar)
    return coluna
}

fun LinearLayout.titulo(texto: String): TextView = TextView(context).apply {
    this.text = texto
    textSize = 26f
    setTypeface(typeface, Typeface.BOLD)
    setTextColor(Cores(context).texto)
    setPadding(0, context.dp(12), 0, context.dp(4))
}.also { addView(it) }

/** O cabeçalho de uma secção, na cor de destaque. */
fun LinearLayout.seccao(texto: String): TextView = TextView(context).apply {
    this.text = texto
    textSize = 14f
    setTypeface(typeface, Typeface.BOLD)
    setTextColor(Cores(context).destaque)
    setPadding(0, context.dp(24), 0, context.dp(4))
}.also { addView(it) }

/** O título dentro de um cartão. */
fun LinearLayout.subtitulo(texto: String): TextView = TextView(context).apply {
    this.text = texto
    textSize = 17f
    typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    setTextColor(Cores(context).texto)
    setPadding(0, context.dp(4), 0, context.dp(2))
}.also { addView(it) }

fun LinearLayout.texto(texto: String = "", mono: Boolean = false, secundario: Boolean = false): TextView =
    TextView(context).apply {
        this.text = texto
        textSize = if (secundario) 14f else 15f
        setTextIsSelectable(true)
        val cores = Cores(context)
        setTextColor(if (secundario) cores.secundario else cores.texto)
        if (mono) typeface = Typeface.MONOSPACE
        setPadding(0, context.dp(4), 0, context.dp(4))
    }.also { addView(it) }

/**
 * Um cartão: fundo arredondado na cor das superfícies, com o conteúdo em coluna. Sai 16 dp para cada
 * lado da coluna, para o texto de dentro ficar na margem do de fora.
 */
fun LinearLayout.cartao(): LinearLayout {
    // Quem recebe o cartão não o corta onde ele sai para os lados.
    clipChildren = false
    return novoCartao()
}

private fun LinearLayout.novoCartao(): LinearLayout = LinearLayout(context).apply {
    orientation = LinearLayout.VERTICAL
    background = forma(Cores(context).cartao, context.dp(20))
    setPadding(context.dp(16), context.dp(12), context.dp(16), context.dp(16))
    // As linhas tocáveis estendem o fundo do toque para fora do texto.
    clipToPadding = false
}.also {
    addView(it, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
        topMargin = context.dp(8)
        marginStart = -context.dp(16)
        marginEnd = -context.dp(16)
    })
}

/** Uma fila de botões lado a lado. */
fun LinearLayout.fila(): LinearLayout = LinearLayout(context).apply {
    orientation = LinearLayout.HORIZONTAL
}.also { addView(it, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)) }

private fun novoBotao(c: Context, texto: String, estilo: Estilo, acao: (View) -> Unit): Button {
    val cores = Cores(c)
    val (cor, sobre) = when (estilo) {
        Estilo.PRINCIPAL -> cores.destaque to cores.sobreDestaque
        Estilo.TONAL -> cores.tonal to cores.sobreTonal
        Estilo.PERIGO -> cores.perigo to cores.sobrePerigo
    }
    val raio = c.dp(24)
    return Button(c).apply {
        this.text = texto
        isAllCaps = false
        textSize = 15f
        setTextColor(sobre)
        background = toque(sobre, forma(cor, raio), forma(0xFFFFFFFF.toInt(), raio))
        stateListAnimator = null
        minHeight = c.dp(48)
        minimumHeight = c.dp(48)
        minWidth = 0
        minimumWidth = 0
        setPadding(c.dp(20), 0, c.dp(20), 0)
        setOnClickListener(acao)
    }
}

/** Um botão a toda a largura; numa [fila], os botões dividem a largura entre si. */
fun LinearLayout.botao(texto: String, estilo: Estilo = Estilo.TONAL, acao: (View) -> Unit): Button {
    val b = novoBotao(context, texto, estilo, acao)
    val lado = orientation == LinearLayout.HORIZONTAL
    val medidas = if (lado) LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f) else LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
    medidas.topMargin = context.dp(8)
    if (lado && childCount > 0) medidas.marginStart = context.dp(8)
    addView(b, medidas)
    return b
}

/** Um botão à medida do texto, encostado à esquerda (o «Voltar» dos ecrãs de dentro). */
fun LinearLayout.botaoCurto(texto: String, estilo: Estilo = Estilo.TONAL, acao: (View) -> Unit): Button {
    val b = novoBotao(context, texto, estilo, acao)
    addView(b, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { topMargin = context.dp(8) })
    return b
}

/** Uma linha de lista, só para ler: o texto principal e, por baixo, o secundário. */
fun LinearLayout.linha(principal: String, secundario: String? = null): LinearLayout {
    val l = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, context.dp(10), 0, context.dp(10))
        textos(principal, secundario)
    }
    addView(l, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
    return l
}

private fun LinearLayout.textos(principal: String, secundario: String?) {
    val cores = Cores(context)
    addView(TextView(context).apply {
        text = principal
        textSize = 16f
        setTextColor(cores.texto)
    })
    if (secundario != null) {
        addView(TextView(context).apply {
            text = secundario
            textSize = 13f
            setTextColor(cores.secundario)
        })
    }
}

/** Uma linha que sai 16 dp para os lados, como os cartões, para o texto ficar na margem. */
private fun LinearLayout.porLinha(l: View) {
    clipChildren = false
    addView(l, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
        topMargin = context.dp(6)
        marginStart = -context.dp(16)
        marginEnd = -context.dp(16)
    })
}

/**
 * Uma linha que abre alguma coisa, com aspeto de botão: fundo de cartão, o texto principal, o
 * secundário por baixo e a seta à direita.
 */
fun LinearLayout.linhaBotao(principal: String, secundario: String?, acao: (View) -> Unit): LinearLayout {
    val cores = Cores(context)
    val raio = context.dp(16)
    val l = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(context.dp(16), context.dp(12), context.dp(16), context.dp(12))
        background = toque(cores.texto, forma(cores.cartao, raio), forma(0xFFFFFFFF.toInt(), raio))
        setOnClickListener(acao)
        val coluna = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            textos(principal, secundario)
        }
        addView(coluna, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        addView(TextView(context).apply {
            text = "›"
            textSize = 24f
            setTextColor(cores.secundario)
            setPadding(context.dp(12), 0, 0, 0)
        })
    }
    porLinha(l)
    return l
}

/** Uma linha de cartão com um botão à direita, para a ação mais usada dela. */
fun LinearLayout.linhaComBotao(principal: String, botao: String, acao: (View) -> Unit): LinearLayout {
    val l = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = forma(Cores(context).cartao, context.dp(16))
        setPadding(context.dp(16), context.dp(8), context.dp(8), context.dp(8))
        val texto = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            textos(principal, null)
        }
        addView(texto, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        addView(
            novoBotao(context, botao, Estilo.PRINCIPAL, acao),
            LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginStart = context.dp(8) },
        )
    }
    porLinha(l)
    return l
}

/** Um campo de procura, com o fundo dos cartões; `mudou` recebe o texto a cada letra. */
fun LinearLayout.campoProcura(dica: String, texto: String, mudou: (String) -> Unit): EditText {
    val cores = Cores(context)
    val campo = EditText(context).apply {
        hint = dica
        setText(texto)
        setSingleLine()
        imeOptions = EditorInfo.IME_ACTION_SEARCH
        textSize = 16f
        setTextColor(cores.texto)
        setHintTextColor(cores.secundario)
        background = forma(cores.cartao, context.dp(24))
        setPadding(context.dp(16), context.dp(12), context.dp(16), context.dp(12))
        addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, inicio: Int, antes: Int, depois: Int) {}
            override fun onTextChanged(s: CharSequence?, inicio: Int, antes: Int, depois: Int) {}
            override fun afterTextChanged(s: Editable?) = mudou(s?.toString().orEmpty())
        })
    }
    clipChildren = false
    addView(campo, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
        topMargin = context.dp(12)
        marginStart = -context.dp(16)
        marginEnd = -context.dp(16)
    })
    return campo
}

/** O que [pedirDedo] dá a `falha` quando o pedido do dedo se fecha sem decisão. */
const val CANCELADO = "Cancelado."

/**
 * Pede a impressão digital (só biometria forte: o PIN não chega). Com `cripto`, a operação fica
 * presa a esta autenticação; sem ele, abre a janela das chaves com prazo.
 */
fun Activity.pedirDedo(
    titulo: String,
    subtitulo: String,
    cripto: BiometricPrompt.CryptoObject?,
    sucesso: (BiometricPrompt.AuthenticationResult) -> Unit,
    falha: (String) -> Unit,
    recusar: (() -> Unit)? = null,
    descricao: String? = null,
) {
    val builder = BiometricPrompt.Builder(this)
        .setTitle(titulo)
        .setSubtitle(subtitulo)
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    // Um texto comprido (o comando do sudo) vai na descrição, que tem várias linhas.
    if (descricao != null) builder.setDescription(descricao)
    // Com `recusar`, o botão de baixo recusa o pedido em vez de só fechar.
    if (recusar != null) {
        builder.setNegativeButton("Recusar", mainExecutor) { _, _ -> recusar() }
    } else {
        builder.setNegativeButton("Cancelar", mainExecutor) { _, _ -> falha(CANCELADO) }
    }
    val prompt = builder.build()
    val resposta = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = sucesso(r)
        override fun onAuthenticationError(codigo: Int, mensagem: CharSequence) = falha(
            when (codigo) {
                BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED, BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> CANCELADO
                else -> mensagem.toString()
            },
        )
    }
    if (cripto != null) {
        prompt.authenticate(cripto, CancellationSignal(), mainExecutor, resposta)
    } else {
        prompt.authenticate(CancellationSignal(), mainExecutor, resposta)
    }
}
