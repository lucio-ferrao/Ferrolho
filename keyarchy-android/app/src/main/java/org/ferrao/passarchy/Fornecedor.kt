package org.ferrao.passarchy

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Log
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * O Passarchy no Gestor de Credenciais do Android. Oferece-se para guardar as passkeys novas e, para
 * cada site, mostra as contas que o serviço tem (a lista está lá em claro). O resto passa-se em
 * [Fornecer], quando se escolhe uma das entradas.
 */
class Fornecedor : CredentialProviderService() {
    private val fundo = Executors.newSingleThreadExecutor()

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest || !Ligacao(this).pronta) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }
        val entrada = CreateEntry(
            accountName = "Serviço de casa",
            pendingIntent = intencao(Fornecer.REGISTAR, null, 0),
            description = "Fica no Keyarchy; aprovas com o dedo.",
        )
        callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entrada)))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val ligacao = Ligacao(this)
        val opcoes = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
        if (opcoes.isEmpty() || !ligacao.pronta) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }
        fundo.execute {
            // Sem o serviço não há contas para mostrar; os outros fornecedores aparecem na mesma.
            val passkeys = try {
                ligacao.pedir("GET", "/passkeys").takeIf { it.ok }?.json as? JSONArray
            } catch (e: Exception) {
                Log.w("Keyarchy", "sem a lista de passkeys", e)
                null
            } ?: JSONArray()
            val entradas = mutableListOf<CredentialEntry>()
            for (opcao in opcoes) {
                val o = runCatching { JSONObject(opcao.requestJson) }.getOrNull() ?: continue
                val rpId = o.campo("rpId") ?: continue
                val permitidas = runCatching { idsCredenciais(o.optJSONArray("allowCredentials")) }.getOrNull() ?: continue
                for (i in 0 until passkeys.length()) {
                    val p = passkeys.getJSONObject(i)
                    val id = p.getString("id_credencial")
                    if (p.campo("rp_id") != rpId || (permitidas.isNotEmpty() && id !in permitidas)) continue
                    entradas += PublicKeyCredentialEntry(
                        context = this,
                        username = Pedidos.nomeConta(p),
                        pendingIntent = intencao(Fornecer.ENTRAR, id, entradas.size + 1),
                        beginGetPublicKeyCredentialOption = opcao,
                        displayName = p.campo("nome_visivel"),
                    )
                }
            }
            callback.onResult(BeginGetCredentialResponse(credentialEntries = entradas))
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Não se guarda nenhuma escolha entre pedidos.
        callback.onResult(null)
    }

    /** O passo final de uma entrada; o sistema junta-lhe o pedido, por isso tem de ser mutável. */
    private fun intencao(operacao: String, conta: String?, codigo: Int): PendingIntent =
        PendingIntent.getActivity(
            this,
            codigo,
            Intent(this, Fornecer::class.java)
                .putExtra(Fornecer.EXTRA_OPERACAO, operacao)
                .putExtra(Fornecer.EXTRA_CONTA, conta),
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
}

/** Os ids (base64url, como o serviço os escreve) de uma lista de descritores de credenciais WebAuthn. */
fun idsCredenciais(lista: JSONArray?): List<String> {
    if (lista == null) return emptyList()
    return (0 until lista.length())
        .map { lista.getJSONObject(it) }
        .filter { it.optString("type", "public-key") == "public-key" }
        .map { b64(deB64(it.getString("id"))) }
}
