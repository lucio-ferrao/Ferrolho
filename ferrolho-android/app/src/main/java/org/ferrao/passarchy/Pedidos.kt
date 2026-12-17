package org.ferrao.passarchy

import org.json.JSONArray
import org.json.JSONObject

/** Os pedidos como o serviço os mostra, e o que o telemóvel assina para os aprovar. */
object Pedidos {
    /**
     * A mensagem de aprovação, montada só com o que o pedido mostra (a mesma regra que o serviço
     * usa em `servico::mensagem_aprovacao`): linhas separadas por `\n`. `complemento` é a conta
     * escolhida numa entrada, ou o resumo do histórico entregue num ver-histórico. O contexto de
     * uma entrada ou de um preenchimento, se o houver, vai no fim, uma linha cada.
     */
    fun mensagem(p: JSONObject, complemento: String?): ByteArray {
        val linhas = mutableListOf("passarchy aprovacao v1", p.getString("id"))
        when (p.getString("tipo")) {
            "entrar" -> {
                linhas += listOf("entrar", p.getString("rp_id"), p.getString("client_data_hash"), complemento.orEmpty())
                linhas += linhasContexto(p)
            }
            "registar" -> linhas += listOf(
                "registar",
                p.getString("rp_id"),
                p.getJSONObject("utilizador").getString("id"),
                p.getString("client_data_hash"),
            )
            "registar-aparelho" -> linhas += listOf(
                "registar-aparelho",
                p.getString("impressao"),
                p.getString("aparelho_tipo"),
                p.getString("nome"),
            )
            "revogar-aparelho" -> linhas += listOf("revogar-aparelho", p.getString("aparelho"))
            "apagar-passkey" -> linhas += listOf("apagar-passkey", p.getString("rp_id"), p.getString("id_credencial"))
            "autorizar" -> linhas += listOf("autorizar", p.getString("servico"), p.getString("utilizador"), p.getString("comando"))
            "ver-historico" -> linhas += listOf("ver-historico", p.getString("chave"), p.campo("filtro").orEmpty(), complemento.orEmpty())
            "guardar-palavras-passe" -> linhas += listOf("guardar-palavras-passe", resumoEntradas(p.getJSONArray("entradas")))
            "preencher" -> {
                linhas += listOf("preencher", p.getString("site"), p.getString("chave"), complemento.orEmpty())
                linhas += linhasContexto(p)
            }
            "apagar-palavra-passe" -> linhas += listOf("apagar-palavra-passe", p.getString("palavra_passe"))
            "mudar-conta" -> linhas += listOf("mudar-conta", p.getString("site"), p.getString("novo"), complemento.orEmpty())
            "guardar-otp" -> linhas += listOf("guardar-otp", p.getString("palavra_passe"))
            "ver-otp" -> linhas += listOf("ver-otp", p.getString("palavra_passe"), p.getString("chave"))
            else -> error("tipo de pedido desconhecido")
        }
        return linhas.joinToString("\n").toByteArray()
    }

    /**
     * O resumo que se assina para guardar palavras-passe, como `servico::resumo_entradas`: SHA-256
     * de uma linha `site\tutilizador` por entrada, cada uma acabada em `\n`.
     */
    fun resumoEntradas(entradas: JSONArray): String {
        val texto = StringBuilder()
        for (i in 0 until entradas.length()) {
            val e = entradas.getJSONObject(i)
            texto.append(e.getString("site")).append('\t').append(e.optString("utilizador")).append('\n')
        }
        return b64(Selagem.sha256(texto.toString().toByteArray()))
    }

    /** O rótulo da palavra-passe entregue a quem pediu o preenchimento, como `servico::rotulo_preenchimento`. */
    fun rotuloPreenchimento(chave: String) = "passarchy preencher v1\n$chave"

    /** Como `servico::rotulo_codigo_otp`. */
    fun rotuloCodigoOtp(chave: String) = "passarchy codigo otp v1\n$chave"

    /** O site sem o `https://`, para mostrar. */
    fun site(origem: String) = origem.removePrefix("https://")

    fun contaPalavraPasse(c: JSONObject): String = c.campo("utilizador") ?: "sem conta"

    /**
     * As contas por onde escolher numa entrada (passkeys) ou num preenchimento (palavras-passe):
     * o id que vai na aprovação e o que se mostra. `null` nos outros pedidos.
     */
    fun contas(p: JSONObject): List<Pair<String, String>>? {
        val contas = p.optJSONArray("contas") ?: return null
        val lista = (0 until contas.length()).map { contas.getJSONObject(it) }
        return when (p.optString("tipo")) {
            "entrar" -> lista.map { c ->
                val nome = nomeConta(c)
                val visivel = c.campo("nome_visivel")?.takeIf { it != nome }
                c.getString("id_credencial") to (if (visivel != null) "$nome\n$visivel" else nome)
            }
            // A conta, e o site dela quando não é o mesmo do pedido (um subdomínio).
            "preencher", "mudar-conta" -> lista.map { c ->
                val outro = c.optString("site").takeIf { it != p.optString("site") }
                c.getString("id") to (if (outro != null) "${contaPalavraPasse(c)}\n${site(outro)}" else contaPalavraPasse(c))
            }
            else -> null
        }
    }

    /** A prova de registo: a chave de aprovação assina a impressão TLS e a chave de desbloqueio. */
    fun mensagemRegisto(impressao: String, chaveDesbloqueio: String): ByteArray =
        "passarchy registo v1\n$impressao\n$chaveDesbloqueio".toByteArray()

    private fun origem(p: JSONObject) = p.campo("origem_nome") ?: "aparelho desconhecido"

    /** Título curto, para a notificação e para o ecrã de aprovação. */
    fun titulo(p: JSONObject): String = when (p.optString("tipo")) {
        "entrar" -> "Entrar em ${p.optString("rp_id")}"
        "registar" -> "Criar passkey em ${p.optString("rp_id")}"
        "registar-aparelho" -> "Registar o aparelho ${p.optString("nome")}"
        "revogar-aparelho" -> "Revogar o aparelho ${p.optString("nome")}"
        "apagar-passkey" -> "Apagar a passkey de ${nomeConta(p)} em ${p.optString("rp_id")}"
        "autorizar" -> "${p.optString("servico")} no ${origem(p)}"
        "ver-historico" -> "Ver o histórico"
        "guardar-palavras-passe" -> {
            val entradas = p.optJSONArray("entradas")
            if (entradas != null && entradas.length() == 1) {
                "Guardar a palavra-passe de ${site(entradas.getJSONObject(0).optString("site"))}"
            } else {
                "Importar ${entradas?.length() ?: 0} palavras-passe"
            }
        }
        "preencher" -> "${acaoPreencher(p)} ${site(p.optString("site"))}"
        "apagar-palavra-passe" -> "Apagar a palavra-passe de ${site(p.optString("site"))}"
        "mudar-conta" -> "Mudar o nome da conta em ${site(p.optString("site"))}"
        "guardar-otp" -> "Guardar o código OTP de ${site(p.optString("site"))}"
        "ver-otp" -> "Ver o código OTP de ${site(p.optString("site"))}"
        else -> "Pedido pendente"
    }

    /** O resto do pedido numa linha: a conta e de onde vem. */
    fun descricao(p: JSONObject): String {
        val pedido = "pedido do ${origem(p)}"
        return when (p.optString("tipo")) {
            "entrar" -> {
                val contas = p.optJSONArray("contas")
                if (contas != null && contas.length() == 1) {
                    "com a conta ${nomeConta(contas.getJSONObject(0))} · $pedido"
                } else {
                    "${contas?.length() ?: 0} contas · $pedido"
                }
            }
            "registar" -> "para a conta ${p.optJSONObject("utilizador")?.let(::nomeConta).orEmpty()} · $pedido"
            "registar-aparelho" -> "${if (p.optString("aparelho_tipo") == "telemovel") "telemóvel" else "PC"} · $pedido"
            "revogar-aparelho", "apagar-passkey" -> pedido
            "autorizar" -> p.optString("comando")
            "ver-historico" -> "${p.optString("alvo")} · $pedido"
            "guardar-palavras-passe" -> {
                val entradas = p.optJSONArray("entradas")
                if (entradas != null && entradas.length() == 1) {
                    "conta ${contaPalavraPasse(entradas.getJSONObject(0))} · $pedido"
                } else {
                    pedido
                }
            }
            "preencher" -> {
                val contas = p.optJSONArray("contas")
                if (contas != null && contas.length() == 1) {
                    "com a conta ${contaPalavraPasse(contas.getJSONObject(0))} · $pedido"
                } else {
                    "${contas?.length() ?: 0} contas · $pedido"
                }
            }
            "apagar-palavra-passe", "guardar-otp", "ver-otp" -> "conta ${contaPalavraPasse(p)} · $pedido"
            "mudar-conta" -> "para ${p.optString("novo")} · $pedido"
            else -> ""
        }
    }

    private fun linhasContexto(p: JSONObject): List<String> {
        val a = p.optJSONArray("contexto") ?: return emptyList()
        return (0 until a.length()).map { a.getString(it) }
    }

    /**
     * O que levou a uma entrada, como o PC o diz (no ssh, o comando de quem o chamou e o do ssh),
     * uma linha cada; `null` se o pedido não o trouxer.
     */
    /**
     * Com contexto, o preenchimento é o do `ferrolho correr` (ou do `ferrolho aws`): o segredo não
     * vai para um campo, vai para o comando que o contexto mostra.
     */
    fun acaoPreencher(p: JSONObject): String =
        if (linhasContexto(p).isEmpty()) "Preencher a palavra-passe de" else "Usar o token de"

    fun contexto(p: JSONObject): String? = linhasContexto(p).takeIf { it.isNotEmpty() }?.joinToString("\n") { legivel(it) }

    /**
     * Um comando como o PC o manda (`comando_de`), para se ler como se escreveu: `\u{a}` muda de
     * linha, `[N espaços]` indenta e a plica dentro de plicas (`'\''`) fica só plica, como no
     * script de um `bash -c '…'`. Mais de duas linhas em branco seguidas, ou mais de 8 espaços,
     * ficam marcados, para nada se poder esconder fora da vista.
     */
    fun legivel(comando: String): String = comando
        .replace("'\\''", "'")
        .replace(Regex("""(?:\\u\{a\})+""")) { m ->
            val n = m.value.length / 5
            if (n <= 3) "\n".repeat(n) else m.value
        }
        .replace(Regex("""\[(\d+) espaços\]""")) { m ->
            val n = m.groupValues[1].toIntOrNull() ?: 0
            if (n in 4..8) " ".repeat(n) else m.value
        }

    fun nomeConta(c: JSONObject): String = c.campo("nome") ?: c.campo("nome_visivel") ?: "conta sem nome"

    /**
     * O pedido em partes, para o ecrã de aprovação em letra grande: a ação ("Entrar em"), o que ela
     * toca (o site ou o aparelho), a conta e o nome que o site mostra (se for outro), e um pormenor.
     * Numa entrada com várias contas, a conta fica por escolher (`null`).
     */
    data class Partes(val acao: String, val alvo: String, val conta: String?, val nomeVisivel: String?, val pormenor: String?)

    fun partes(p: JSONObject): Partes {
        val site = p.optString("rp_id")
        fun visivel(c: JSONObject) = c.campo("nome_visivel")?.takeIf { it != nomeConta(c) }
        return when (p.optString("tipo")) {
            "entrar" -> {
                val contas = p.optJSONArray("contas")
                val uma = contas?.takeIf { it.length() == 1 }?.getJSONObject(0)
                Partes("Entrar em", site, uma?.let(::nomeConta), uma?.let(::visivel), null)
            }
            "registar" -> {
                val u = p.optJSONObject("utilizador") ?: JSONObject()
                Partes("Criar uma passkey em", site, nomeConta(u), visivel(u), null)
            }
            "registar-aparelho" -> Partes(
                if (p.optString("aparelho_tipo") == "telemovel") "Registar o telemóvel" else "Registar o PC",
                p.optString("nome"),
                null,
                null,
                "Impressão ${p.optString("impressao")}",
            )
            "revogar-aparelho" -> Partes("Revogar o aparelho", p.optString("nome"), null, null, null)
            "apagar-passkey" -> Partes("Apagar a passkey em", site, nomeConta(p), visivel(p), null)
            "autorizar" -> Partes("${p.optString("servico")} como ${p.optString("utilizador")}", legivel(p.optString("comando")), null, null, null)
            "ver-historico" -> Partes("Ver o histórico", p.optString("alvo"), null, null, null)
            "guardar-palavras-passe" -> {
                val entradas = p.optJSONArray("entradas") ?: JSONArray()
                // A palavra-passe nova vem com uma chave nova: o OTP da que substitui perde-se.
                val semOtp = (0 until entradas.length()).count { entradas.getJSONObject(it).optBoolean("perde_otp") }
                if (entradas.length() == 1) {
                    val e = entradas.getJSONObject(0)
                    val aviso = if (semOtp > 0) "Perde o código OTP guardado: volta a lê-lo depois." else null
                    Partes("Guardar a palavra-passe de", site(e.optString("site")), contaPalavraPasse(e), null, aviso)
                } else {
                    // Os sites da importação, até 8.
                    val sites = (0 until entradas.length()).map { site(entradas.getJSONObject(it).optString("site")) }.distinct()
                    val mais = if (sites.size > 8) "\ne mais ${sites.size - 8} sites" else ""
                    val aviso = if (semOtp > 0) "\n$semOtp perdem o código OTP guardado" else ""
                    Partes("Importar", "${entradas.length()} palavras-passe", null, null, sites.take(8).joinToString("\n") + mais + aviso)
                }
            }
            "preencher" -> {
                val contas = p.optJSONArray("contas")
                val uma = contas?.takeIf { it.length() == 1 }?.getJSONObject(0)
                Partes(acaoPreencher(p), site(p.optString("site")), uma?.let(::contaPalavraPasse), null, null)
            }
            "apagar-palavra-passe" -> Partes("Apagar a palavra-passe de", site(p.optString("site")), contaPalavraPasse(p), null, null)
            "mudar-conta" -> {
                val contas = p.optJSONArray("contas")
                val uma = contas?.takeIf { it.length() == 1 }?.getJSONObject(0)
                Partes("Mudar o nome da conta em", site(p.optString("site")), uma?.let(::contaPalavraPasse), null, null)
            }
            "guardar-otp" -> Partes("Guardar o código OTP de", site(p.optString("site")), contaPalavraPasse(p), null, null)
            "ver-otp" -> Partes("Ver o código OTP de", site(p.optString("site")), contaPalavraPasse(p), null, null)
            else -> Partes("Pedido", p.optString("tipo"), null, null, null)
        }
    }

    /** De onde vem o pedido, para o ecrã de aprovação. */
    fun origemDe(p: JSONObject): String = origem(p)
}
