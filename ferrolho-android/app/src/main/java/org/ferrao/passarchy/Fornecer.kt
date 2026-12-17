package org.ferrao.passarchy

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.LinearLayout
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONArray
import org.json.JSONObject
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

/**
 * O passo final do Gestor de Credenciais quando se escolhe o Passarchy. Cria o pedido no serviço
 * (registar uma passkey ou entrar com ela), aprova-o logo aqui com o dedo e devolve a resposta
 * WebAuthn a quem pediu, um browser ou uma app.
 */
class Fornecer : Activity() {
    companion object {
        const val EXTRA_OPERACAO = "operacao"
        const val EXTRA_CONTA = "conta"
        const val REGISTAR = "registar"
        const val ENTRAR = "entrar"

        /** Quanto tempo o pedido fica à espera no serviço. */
        private const val PRAZO_MS = 120_000

        /** O clientDataJSON numa resposta a um browser, que tem o verdadeiro e o põe no lugar deste. */
        private val SUBSTITUTO = b64("{}".toByteArray())
    }

    /** Uma recusa, com o erro WebAuthn que quem pediu deve receber. */
    private class Recusa(val tipo: Tipo, mensagem: String) : Exception(mensagem) {
        enum class Tipo { SEGURANCA, JA_EXISTE, NAO_SUPORTADO, OUTRO }
    }

    /** O clientDataJSON (em base64url) e o seu SHA-256, que é o que a passkey assina. */
    private class DadosCliente(val json: String, val hash: ByteArray)

    private lateinit var ligacao: Ligacao
    private lateinit var coluna: LinearLayout

    /** O pedido criado no serviço: se isto acabar sem resposta, cancela-se lá. */
    @Volatile
    private var pedido: String? = null
    private var respondido = false

    override fun onCreate(estado: Bundle?) {
        super.onCreate(estado)
        ligacao = Ligacao(this)
        coluna = ecra()
        coluna.titulo("Ferrolho")
        coluna.texto("A pedir ao serviço de casa…")
        when (intent.getStringExtra(EXTRA_OPERACAO)) {
            REGISTAR -> registar()
            ENTRAR -> entrar()
            else -> finish()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (!respondido) cancelarNoServico()
    }

    private fun registar() {
        val chamada = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val webauthn = chamada?.callingRequest as? CreatePublicKeyCredentialRequest
        if (chamada == null || webauthn == null) return falhar(Recusa(Recusa.Tipo.OUTRO, "Pedido inválido."))
        val o = runCatching { JSONObject(webauthn.requestJson) }
            .getOrElse { return falhar(Recusa(Recusa.Tipo.OUTRO, "Pedido inválido.")) }
        emFundo({
            val rp = o.getJSONObject("rp")
            val rpId = rp.campo("id") ?: throw Recusa(Recusa.Tipo.OUTRO, "O pedido não diz o site.")
            val algoritmos = o.optJSONArray("pubKeyCredParams") ?: JSONArray()
            val es256 = (0 until algoritmos.length()).map { algoritmos.getJSONObject(it) }
                .any { it.optString("type") == "public-key" && it.optInt("alg") == -7 }
            if (!es256) throw Recusa(Recusa.Tipo.NAO_SUPORTADO, "O site não aceita chaves ES256, as únicas que o Passarchy faz.")
            val cliente = dadosCliente(chamada.callingAppInfo, webauthn.clientDataHash, "webauthn.create", o.getString("challenge"), rpId)
            val u = o.getJSONObject("user")
            val r = ligacao.pedir(
                "POST",
                "/pedidos/registar",
                JSONObject()
                    .put("rp_id", rpId)
                    .put("rp_nome", rp.campo("name"))
                    .put(
                        "utilizador",
                        JSONObject()
                            .put("id", b64(deB64(u.getString("id"))))
                            .put("nome", u.campo("name").orEmpty())
                            .put("nome_visivel", u.campo("displayName").orEmpty()),
                    )
                    .put("client_data_hash", b64(cliente.hash))
                    .put("excluir", JSONArray(idsCredenciais(o.optJSONArray("excludeCredentials"))))
                    .put("algoritmos", JSONArray(listOf(-7)))
                    .put("prazo_ms", PRAZO_MS),
            )
            if (r.objeto.optString("erro") == "excluida") {
                throw Recusa(Recusa.Tipo.JA_EXISTE, "Já tens uma passkey desta conta neste site.")
            }
            Pair(abrirPedido(r), cliente)
        }) { r ->
            val (p, cliente) = r.getOrElse { return@emFundo falhar(it) }
            aprovarEDevolver(p, null) { resultado -> devolverRegisto(resultado, cliente, o) }
        }
    }

    private fun entrar() {
        val chamada = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val opcao = chamada?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull()
        val conta = intent.getStringExtra(EXTRA_CONTA)
        if (chamada == null || opcao == null || conta == null) return falhar(Recusa(Recusa.Tipo.OUTRO, "Pedido inválido."))
        emFundo({
            val o = JSONObject(opcao.requestJson)
            val rpId = o.campo("rpId") ?: throw Recusa(Recusa.Tipo.OUTRO, "O pedido não diz o site.")
            val cliente = dadosCliente(chamada.callingAppInfo, opcao.clientDataHash, "webauthn.get", o.getString("challenge"), rpId)
            val r = ligacao.pedir(
                "POST",
                "/pedidos/entrar",
                JSONObject()
                    .put("rp_id", rpId)
                    .put("client_data_hash", b64(cliente.hash))
                    .put("lista_permitida", JSONArray(listOf(conta)))
                    .put("prazo_ms", PRAZO_MS),
            )
            Pair(abrirPedido(r), cliente)
        }) { r ->
            val (p, cliente) = r.getOrElse { return@emFundo falhar(it) }
            aprovarEDevolver(p, conta) { resultado -> devolverEntrada(resultado, cliente) }
        }
    }

    /** Guarda o id do pedido criado e vai buscá-lo como os telemóveis o veem (para o aprovar). */
    private fun abrirPedido(criado: Resposta): JSONObject {
        if (!criado.ok) throw Recusa(Recusa.Tipo.OUTRO, criado.erro)
        val id = criado.objeto.getString("pedido")
        pedido = id
        val r = ligacao.pedir("GET", "/pedidos/$id")
        if (!r.ok) throw Recusa(Recusa.Tipo.OUTRO, r.erro)
        return r.objeto
    }

    private fun aprovarEDevolver(p: JSONObject, conta: String?, devolver: (JSONObject) -> Unit) {
        coluna.removeAllViews()
        coluna.titulo(Pedidos.titulo(p))
        coluna.texto(Pedidos.descricao(p))
        aprovarPedido(
            ligacao,
            p,
            conta,
            aprovado = { emFundo({ resultado(p.getString("id")) }) { r -> r.fold(devolver) { falhar(it) } } },
            falhou = { falhar(Recusa(Recusa.Tipo.OUTRO, it)) },
        )
    }

    /** O resultado de um pedido aprovado: o serviço executa-o logo ao aprovar. */
    private fun resultado(id: String): JSONObject {
        val r = ligacao.pedir("GET", "/pedidos/$id/resultado?espera_ms=10000")
        if (!r.ok) throw Recusa(Recusa.Tipo.OUTRO, r.erro)
        val o = r.objeto
        return when (o.optString("situacao")) {
            "aprovado" -> o.getJSONObject("resultado")
            "falhou" -> throw Recusa(Recusa.Tipo.OUTRO, o.optString("erro"))
            else -> throw Recusa(Recusa.Tipo.OUTRO, "O pedido ficou ${o.optString("situacao")}.")
        }
    }

    private fun devolverRegisto(r: JSONObject, cliente: DadosCliente, opcoes: JSONObject) {
        val id = r.getString("id_credencial")
        val extensoes = JSONObject()
        if (opcoes.optJSONObject("extensions")?.optBoolean("credProps") == true) {
            extensoes.put("credProps", JSONObject().put("rk", true))
        }
        val json = JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", cliente.json)
                    .put("attestationObject", r.getString("objeto_atestacao"))
                    .put("authenticatorData", r.getString("dados_autenticador"))
                    .put("publicKey", r.getString("chave_publica"))
                    .put("publicKeyAlgorithm", r.getInt("algoritmo"))
                    // Também pela chave virtual do PC, que o browser vê como uma chave USB.
                    .put("transports", JSONArray(listOf("internal", "usb"))),
            )
            .put("clientExtensionResults", extensoes)
        val resposta = Intent()
        PendingIntentHandler.setCreateCredentialResponse(resposta, CreatePublicKeyCredentialResponse(json.toString()))
        concluir(resposta)
    }

    private fun devolverEntrada(r: JSONObject, cliente: DadosCliente) {
        val id = r.getString("id_credencial")
        val json = JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", cliente.json)
                    .put("authenticatorData", r.getString("dados_autenticador"))
                    .put("signature", r.getString("assinatura"))
                    .put("userHandle", r.campo("utilizador")),
            )
            .put("clientExtensionResults", JSONObject())
        val resposta = Intent()
        PendingIntentHandler.setGetCredentialResponse(resposta, GetCredentialResponse(PublicKeyCredential(json.toString())))
        concluir(resposta)
    }

    private fun concluir(resposta: Intent) {
        respondido = true
        setResult(RESULT_OK, resposta)
        finish()
    }

    private fun falhar(e: Throwable) {
        val recusa = e as? Recusa ?: Recusa(Recusa.Tipo.OUTRO, e.message ?: "Erro.")
        aviso(recusa.message)
        cancelarNoServico()
        val resposta = Intent()
        if (intent.getStringExtra(EXTRA_OPERACAO) == REGISTAR) {
            PendingIntentHandler.setCreateCredentialException(resposta, excecaoRegisto(recusa))
        } else {
            PendingIntentHandler.setGetCredentialException(resposta, excecaoEntrada(recusa))
        }
        respondido = true
        setResult(RESULT_OK, resposta)
        finish()
    }

    /** Sem resposta, o pedido não fica pendente nos outros telemóveis. */
    private fun cancelarNoServico() {
        val id = pedido ?: return
        pedido = null
        emFundo({ ligacao.pedir("DELETE", "/pedidos/$id") }) { }
    }

    private fun excecaoRegisto(r: Recusa): CreateCredentialException = when (r.tipo) {
        Recusa.Tipo.SEGURANCA -> CreatePublicKeyCredentialDomException(SecurityError(), r.message)
        Recusa.Tipo.JA_EXISTE -> CreatePublicKeyCredentialDomException(InvalidStateError(), r.message)
        Recusa.Tipo.NAO_SUPORTADO -> CreatePublicKeyCredentialDomException(NotSupportedError(), r.message)
        Recusa.Tipo.OUTRO -> CreateCredentialUnknownException(r.message)
    }

    private fun excecaoEntrada(r: Recusa): GetCredentialException = when (r.tipo) {
        Recusa.Tipo.SEGURANCA -> GetPublicKeyCredentialDomException(SecurityError(), r.message)
        else -> GetCredentialUnknownException(r.message)
    }

    /**
     * O clientDataJSON de que a passkey assina o resumo. Um browser da lista em
     * `res/raw/navegadores.json` (Chrome e Firefox) manda já o resumo, porque é ele quem monta o
     * clientDataJSON com a origem do site e quem garante que o site pode usar o rpId. Uma app não
     * pode dizer de que site vem: o site tem de a autorizar no seu assetlinks.json, e o
     * clientDataJSON monta-se aqui com a origem da assinatura da app.
     */
    private fun dadosCliente(info: CallingAppInfo, resumo: ByteArray?, tipo: String, desafio: String, rpId: String): DadosCliente {
        val navegadores = resources.openRawResource(R.raw.navegadores).bufferedReader().use { it.readText() }
        val origem = try {
            info.getOrigin(navegadores)
        } catch (_: IllegalStateException) {
            throw Recusa(Recusa.Tipo.SEGURANCA, "${info.packageName} pede em nome de um site, mas não é um browser conhecido.")
        }
        if (origem != null) {
            return DadosCliente(SUBSTITUTO, resumo ?: throw Recusa(Recusa.Tipo.OUTRO, "O browser não mandou o resumo do pedido."))
        }
        verificarApp(info, rpId)
        val certificado = info.signingInfo.apkContentsSigners.first().toByteArray()
        val json = JSONObject()
            .put("type", tipo)
            .put("challenge", desafio)
            .put("origin", "android:apk-key-hash:" + b64(sha256(certificado)))
            .put("androidPackageName", info.packageName)
            .toString()
            .toByteArray()
        return DadosCliente(b64(json), sha256(json))
    }

    /**
     * O site `rpId` autoriza esta app a usar as suas credenciais? É o assetlinks.json do site, com a
     * relação delegate_permission/common.get_login_creds, o pacote e a impressão do certificado da
     * app (atual ou anterior, para uma troca de chave não a deixar de fora).
     */
    private fun verificarApp(info: CallingAppInfo, rpId: String) {
        val assinatura = info.signingInfo
        val impressoes = (assinatura.signingCertificateHistory?.toList().orEmpty() + assinatura.apkContentsSigners.toList())
            .map { c -> sha256(c.toByteArray()).joinToString(":") { "%02X".format(it) } }
            .toSet()
        val ligacao = URL("https://$rpId/.well-known/assetlinks.json").openConnection() as HttpsURLConnection
        ligacao.instanceFollowRedirects = false
        ligacao.connectTimeout = 10_000
        ligacao.readTimeout = 10_000
        val declaracoes = try {
            if (ligacao.responseCode == 200) JSONArray(ligacao.inputStream.bufferedReader().use { it.readText() }) else JSONArray()
        } finally {
            ligacao.disconnect()
        }
        val autorizada = (0 until declaracoes.length()).mapNotNull { declaracoes.optJSONObject(it) }.any { d ->
            val relacoes = d.optJSONArray("relation") ?: JSONArray()
            val alvo = d.optJSONObject("target") ?: JSONObject()
            val certificados = alvo.optJSONArray("sha256_cert_fingerprints") ?: JSONArray()
            (0 until relacoes.length()).any { relacoes.optString(it) == "delegate_permission/common.get_login_creds" } &&
                alvo.optString("namespace") == "android_app" &&
                alvo.optString("package_name") == info.packageName &&
                (0 until certificados.length()).any { certificados.optString(it).uppercase() in impressoes }
        }
        if (!autorizada) throw Recusa(Recusa.Tipo.SEGURANCA, "O site $rpId não autoriza a app ${info.packageName}.")
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
}
