package org.ferrao.passarchy

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

/**
 * Os avisos do Firebase: um pedido novo, ou uma entrada aprovada. Só trazem o tipo e o
 * identificador; os detalhes vêm do serviço, pela ligação TLS mútua. O Firebase chama isto fora da
 * thread principal.
 */
class Avisos : FirebaseMessagingService() {
    override fun onMessageReceived(mensagem: RemoteMessage) {
        val tipo = mensagem.data["tipo"]
        if (tipo != "pedido" && tipo != "entrada") return
        val id = mensagem.data["id"] ?: return
        val p = try {
            Ligacao(this).pedir("GET", "/pedidos/$id").takeIf { it.ok }?.objeto
        } catch (_: Exception) {
            null
        }
        if (tipo == "pedido") {
            Notificacoes.pedido(this, id, p)
        } else if (p != null && p.optString("situacao") == "aprovado" && p.optString("tipo") == "entrar") {
            Notificacoes.entrada(this, id, p)
        }
    }

    override fun onNewToken(token: String) {
        try {
            Ligacao(this).enviarToken(token)
        } catch (_: Exception) {
            // Volta a tentar quando a app abrir.
        }
    }
}
