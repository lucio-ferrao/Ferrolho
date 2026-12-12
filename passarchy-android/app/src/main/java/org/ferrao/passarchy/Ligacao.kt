package org.ferrao.passarchy

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import org.json.JSONTokener
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

fun b64(bytes: ByteArray): String =
    Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

fun deB64(texto: String): ByteArray = Base64.decode(texto, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

/** Um campo de texto do JSON: null se faltar, se for null ou se vier vazio (o optString daria "null"). */
fun JSONObject.campo(nome: String): String? = if (isNull(nome)) null else optString(nome).ifEmpty { null }

class Resposta(val codigo: Int, val json: Any?) {
    val ok get() = codigo in 200..299
    val objeto get() = json as? JSONObject ?: JSONObject()

    /** A mensagem de erro do serviço, ou o código HTTP. */
    val erro: String get() = (json as? JSONObject)?.optString("mensagem")?.takeIf { it.isNotEmpty() } ?: "erro $codigo"
}

/**
 * Pedidos HTTPS a um serviço com TLS mútuo: o serviço confere-se pela impressão do certificado e
 * o telemóvel apresenta `certificado` e `chave`. Os pedidos bloqueiam: chamar fora da thread
 * principal.
 */
class Cliente(
    private val endereco: String,
    private val impressaoServidor: String,
    certificado: X509Certificate,
    chave: PrivateKey,
) {
    private val contexto: SSLContext = run {
        val gestor = object : X509ExtendedKeyManager() {
            override fun chooseClientAlias(t: Array<out String>?, e: Array<out Principal>?, s: Socket?) = "tls"
            override fun chooseEngineClientAlias(t: Array<out String>?, e: Array<out Principal>?, m: SSLEngine?) = "tls"
            override fun getClientAliases(t: String?, e: Array<out Principal>?) = arrayOf("tls")
            override fun getCertificateChain(alias: String?) = arrayOf(certificado)
            override fun getPrivateKey(alias: String?): PrivateKey = chave
            override fun getServerAliases(t: String?, e: Array<out Principal>?): Array<String>? = null
            override fun chooseServerAlias(t: String?, e: Array<out Principal>?, s: Socket?): String? = null
        }
        val confianca = object : X509TrustManager {
            override fun checkServerTrusted(cadeia: Array<out X509Certificate>, tipo: String?) {
                val recebido = hex(MessageDigest.getInstance("SHA-256").digest(cadeia[0].encoded))
                if (recebido != impressaoServidor) throw CertificateException("não é o serviço conhecido")
            }

            override fun checkClientTrusted(cadeia: Array<out X509Certificate>?, tipo: String?) =
                throw CertificateException()

            override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
        }
        SSLContext.getInstance("TLSv1.3").apply { init(arrayOf(gestor), arrayOf(confianca), null) }
    }

    fun pedir(metodo: String, caminho: String, corpo: JSONObject? = null): Resposta {
        val ligacao = URL("https://$endereco$caminho").openConnection() as HttpsURLConnection
        ligacao.sslSocketFactory = contexto.socketFactory
        // O certificado do serviço confere-se pela impressão, não pelo nome.
        ligacao.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
        ligacao.connectTimeout = 10_000
        ligacao.readTimeout = 30_000
        ligacao.requestMethod = metodo
        try {
            if (corpo != null) {
                ligacao.doOutput = true
                ligacao.setRequestProperty("content-type", "application/json")
                ligacao.outputStream.use { it.write(corpo.toString().toByteArray()) }
            }
            val codigo = ligacao.responseCode
            val texto = (if (codigo < 400) ligacao.inputStream else ligacao.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            val json = if (texto.isBlank()) null else JSONTokener(texto).nextValue()
            return Resposta(codigo, json)
        } finally {
            ligacao.disconnect()
        }
    }
}

/**
 * A ligação ao serviço deste telemóvel: endereço e impressão do certificado do serviço (guardados
 * nas preferências) e a identidade TLS do Keystore.
 */
class Ligacao(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("passarchy", Context.MODE_PRIVATE)

    var endereco: String?
        get() = prefs.getString("endereco", null)
        set(v) = prefs.edit().putString("endereco", v).apply()

    var impressaoServidor: String?
        get() = prefs.getString("impressao_servidor", null)
        set(v) = prefs.edit().putString("impressao_servidor", v?.lowercase()).apply()

    /** Deixar de estar registado esquece também a chave de histórico registada. */
    var registado: Boolean
        get() = prefs.getBoolean("registado", false)
        set(v) {
            val e = prefs.edit().putBoolean("registado", v)
            if (!v) e.remove("historico_registado")
            e.apply()
        }

    /** A chave de histórico deste telemóvel já está no serviço: o histórico é selado para ela. */
    var historicoRegistado: Boolean
        get() = prefs.getBoolean("historico_registado", false)
        set(v) = prefs.edit().putBoolean("historico_registado", v).apply()

    /** O último token do Firebase que o serviço aceitou. */
    var tokenEnviado: String?
        get() = prefs.getString("token_enviado", null)
        set(v) = prefs.edit().putString("token_enviado", v).apply()

    val configurada get() = endereco != null && impressaoServidor != null

    /** Configurada e registada: pode pedir e aprovar. */
    val pronta get() = configurada && registado

    private val cliente by lazy {
        Cliente(endereco!!, impressaoServidor!!, Chaves.certificadoTls(), Chaves.chaveTls())
    }

    fun pedir(metodo: String, caminho: String, corpo: JSONObject? = null): Resposta = cliente.pedir(metodo, caminho, corpo)

    /** Dá ao serviço o token do Firebase deste telemóvel, se ainda não o tiver. */
    fun enviarToken(token: String) {
        if (!configurada || !registado || token == tokenEnviado) return
        val r = pedir("POST", "/aparelhos/aviso", JSONObject().put("token", token))
        if (r.ok) tokenEnviado = token
    }
}
