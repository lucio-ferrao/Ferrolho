package org.ferrao.passarchy

import android.app.Activity
import android.hardware.biometrics.BiometricPrompt
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * O histórico dos pedidos fechados. O serviço sela cada entrada para a chave de histórico de cada
 * telemóvel ([Selagem]). Abre-se aqui,
 * com o dedo dos últimos [Chaves.JANELA_HISTORICO] segundos; num ver-histórico, sela-se outra vez
 * da mesma maneira para a chave temporária do aparelho que o pediu.
 */
object Historico {
    private val quando = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm", Locale.forLanguageTag("pt-PT"))
        .withZone(ZoneId.of("Europe/Lisbon"))

    /** O que a chave de aprovação assina ao registar a chave de histórico no serviço. */
    fun mensagemChave(chave: String): ByteArray = "passarchy historico v1\n${Chaves.impressao()}\n$chave".toByteArray()

    /** Lê e abre o histórico deste telemóvel, do mais antigo para o mais recente. Bloqueia. */
    fun ler(ligacao: Ligacao): List<JSONObject> {
        val aparelhos = obter(ligacao, "/aparelhos") as JSONArray
        val impressao = Chaves.impressao()
        val proprio = (0 until aparelhos.length()).map { aparelhos.getJSONObject(it) }
            .find { it.campo("impressao") == impressao }?.getString("id")
            ?: error("o serviço não conhece este telemóvel")
        val entradas = obter(ligacao, "/historico") as JSONArray
        return (0 until entradas.length()).map { entradas.getJSONObject(it) }.map { e ->
            val efemera = deB64(e.getString("efemera"))
            val rotulo = "passarchy historico v1\n${e.getString("id")}\n$proprio"
            val texto = Selagem.abrir(Chaves.acordoHistorico(efemera), efemera, deB64(e.getString("cifra")), rotulo)
            JSONObject(String(texto, Charsets.UTF_8))
        }
    }

    /**
     * As entradas de um filtro: `passkey:<id>` (as entradas com essa conta, o apagar dessa passkey
     * e o registo com o mesmo site e o mesmo nome de conta, que é preciso a `passkey` para saber),
     * `aparelho:<id>` (os pedidos que esse aparelho fez) ou nenhum (tudo).
     */
    fun filtrar(entradas: List<JSONObject>, filtro: String?, passkey: JSONObject?): List<JSONObject> {
        if (filtro == null) return entradas
        val (tipo, alvo) = filtro.split(":", limit = 2).takeIf { it.size == 2 } ?: return emptyList()
        return entradas.filter { e ->
            val op = e.optJSONObject("operacao") ?: JSONObject()
            when (tipo) {
                "aparelho" -> e.campo("origem") == alvo
                "passkey" -> when (op.optString("tipo")) {
                    "entrar" -> e.campo("conta") == alvo
                    "apagar-passkey" -> op.campo("id_credencial") == alvo
                    "registar" -> passkey != null &&
                        op.campo("rp_id") == passkey.campo("rp_id") &&
                        op.optJSONObject("utilizador")?.campo("nome") == passkey.campo("nome")
                    else -> false
                }
                else -> false
            }
        }
    }

    /**
     * Aprovar um ver-histórico: abre o histórico, filtra-o como o pedido diz e sela a lista para a
     * chave temporária de quem pediu. Bloqueia; tem de correr na janela do dedo.
     */
    fun entregar(ligacao: Ligacao, p: JSONObject): JSONObject {
        val filtro = p.campo("filtro")
        val passkey = filtro?.takeIf { it.startsWith("passkey:") }?.let { f ->
            val passkeys = obter(ligacao, "/passkeys") as JSONArray
            (0 until passkeys.length()).map { passkeys.getJSONObject(it) }
                .find { it.campo("id_credencial") == f.removePrefix("passkey:") }
        }
        val lista = JSONArray(filtrar(ler(ligacao), filtro, passkey))
        return Selagem.selar(deB64(p.getString("chave")), "passarchy entrega v1\n${p.getString("id")}", lista.toString().toByteArray())
    }

    /** O resumo da entrega que vai na mensagem assinada: SHA-256 de `efemera\ncifra`, em base64url. */
    fun resumo(entrega: JSONObject): String =
        b64(Selagem.sha256("${entrega.getString("efemera")}\n${entrega.getString("cifra")}".toByteArray()))

    /** Uma entrada numa linha de lista: o tipo e o pormenor; por baixo, quando, como acabou e quem. */
    fun descrever(e: JSONObject): Pair<String, String> {
        val op = e.optJSONObject("operacao") ?: JSONObject()
        val site = op.campo("rp_id").orEmpty()
        val (tipo, pormenor) = when (op.optString("tipo")) {
            "entrar" -> {
                val contas = op.optJSONArray("contas") ?: JSONArray()
                val conta = (0 until contas.length()).map { contas.getJSONObject(it) }
                    .find { it.campo("id_credencial") == e.campo("conta") }
                val onde = if (conta != null) "$site · ${Pedidos.nomeConta(conta)}" else site
                "Entrada" to (Pedidos.contexto(op)?.let { "$onde\n$it" } ?: onde)
            }
            "registar" -> "Passkey nova" to "$site · ${Pedidos.nomeConta(op.optJSONObject("utilizador") ?: JSONObject())}"
            "apagar-passkey" -> "Apagar a passkey" to "$site · ${Pedidos.nomeConta(op)}"
            "registar-aparelho" -> "Registar um aparelho" to op.optString("nome")
            "revogar-aparelho" -> "Revogar um aparelho" to op.optString("nome")
            "autorizar" -> op.optString("servico") to "como ${op.optString("utilizador")}: ${Pedidos.legivel(op.optString("comando"))}"
            "ver-historico" -> "Ver o histórico" to op.optString("alvo")
            "guardar-palavras-passe" -> {
                val entradas = op.optJSONArray("entradas") ?: JSONArray()
                if (entradas.length() == 1) {
                    val e = entradas.getJSONObject(0)
                    "Palavra-passe guardada" to "${Pedidos.site(e.optString("site"))} · ${Pedidos.contaPalavraPasse(e)}"
                } else {
                    "Palavras-passe importadas" to "${entradas.length()}"
                }
            }
            "preencher" -> {
                val contas = op.optJSONArray("contas") ?: JSONArray()
                val conta = (0 until contas.length()).map { contas.getJSONObject(it) }
                    .find { it.campo("id") == e.campo("conta") }
                val site = Pedidos.site(op.optString("site"))
                "Palavra-passe" to (if (conta != null) "$site · ${Pedidos.contaPalavraPasse(conta)}" else site)
            }
            "mudar-conta" -> {
                val contas = op.optJSONArray("contas") ?: JSONArray()
                val conta = (0 until contas.length()).map { contas.getJSONObject(it) }
                    .find { it.campo("id") == e.campo("conta") }
                val antiga = conta?.let(Pedidos::contaPalavraPasse) ?: "?"
                "Conta mudada" to "${Pedidos.site(op.optString("site"))} · $antiga → ${op.optString("novo")}"
            }
            "apagar-palavra-passe" -> "Apagar a palavra-passe" to "${Pedidos.site(op.optString("site"))} · ${Pedidos.contaPalavraPasse(op)}"
            "guardar-otp" -> "Código OTP guardado" to "${Pedidos.site(op.optString("site"))} · ${Pedidos.contaPalavraPasse(op)}"
            "ver-otp" -> "Código OTP visto" to "${Pedidos.site(op.optString("site"))} · ${Pedidos.contaPalavraPasse(op)}"
            else -> op.optString("tipo") to ""
        }
        val situacao = when (e.optString("situacao")) {
            "aprovado" -> "aprovado"
            "recusado" -> "recusado"
            "expirado" -> "expirou"
            "cancelado" -> "cancelado"
            "falhou" -> "falhou" + e.campo("erro")?.let { ": $it" }.orEmpty()
            else -> e.optString("situacao")
        }
        val decisor = e.campo("decisor")?.let { " por $it" }.orEmpty()
        val origem = e.campo("origem_nome") ?: "aparelho desconhecido"
        val data = quando.format(Instant.ofEpochSecond(e.optLong("fechado")))
        return (if (pormenor.isEmpty()) tipo else "$tipo · $pormenor") to "$data · $situacao$decisor · pedido do $origem"
    }

    private fun obter(ligacao: Ligacao, caminho: String): Any? {
        val r = ligacao.pedir("GET", caminho)
        if (!r.ok) throw IllegalStateException(r.erro)
        return r.json
    }
}

/**
 * Regista a chave de histórico deste telemóvel no serviço (uma vez): cria-a, pede o dedo e assina-a
 * com a chave de aprovação. O mesmo dedo abre a chave de histórico durante 30 s, para `depois`.
 */
fun Activity.registarHistorico(ligacao: Ligacao, depois: () -> Unit, falhou: (String) -> Unit) {
    emFundo({
        Chaves.criarHistorico()
        Chaves.assinatura()
    }) { r ->
        val assinatura = r.getOrElse { return@emFundo falhou("A chave de histórico não funciona: ${it.message}") }
        pedirDedo(
            "Começar o histórico",
            "Este telemóvel passa a guardar o histórico dos pedidos",
            BiometricPrompt.CryptoObject(assinatura),
            { resultado ->
                val s = resultado.cryptoObject!!.signature!!
                val chave = Chaves.historicoSec1()
                s.update(Historico.mensagemChave(chave))
                val corpo = JSONObject().put("chave", chave).put("assinatura", b64(s.sign()))
                emFundo({ ligacao.pedir("POST", "/aparelhos/historico", corpo) }) { r2 ->
                    val resposta = r2.getOrElse { return@emFundo falhou(it.message ?: "Erro.") }
                    if (!resposta.ok) return@emFundo falhou(resposta.erro)
                    ligacao.historicoRegistado = true
                    depois()
                }
            },
            falhou,
        )
    }
}
