package org.ferrao.passarchy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.json.JSONObject

/**
 * Cada aviso de pedido do Firebase acaba sempre numa notificação visível, mesmo quando já não há
 * nada a aprovar: o Firebase baixa a prioridade às apps cujos avisos não mostram nada. As entradas
 * aprovadas vão num canal à parte, sem som nem vibração.
 */
object Notificacoes {
    private const val PEDIDOS = "pedidos"
    private const val ENTRADAS = "entradas"

    private fun gestor(c: Context): NotificationManager {
        val g = c.getSystemService(NotificationManager::class.java)
        g.createNotificationChannel(
            NotificationChannel(PEDIDOS, "Pedidos de aprovação", NotificationManager.IMPORTANCE_HIGH),
        )
        g.createNotificationChannel(
            NotificationChannel(ENTRADAS, "Entradas aprovadas", NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
            },
        )
        return g
    }

    private fun idDe(pedido: String) = pedido.hashCode() or 0x100

    /** Um pedido novo; sem `p` (o serviço não respondeu a tempo), uma notificação genérica. */
    fun pedido(c: Context, id: String, p: JSONObject?) {
        val abrir = PendingIntent.getActivity(
            c,
            idDe(id),
            Intent(c, Aprovar::class.java).putExtra(Aprovar.EXTRA_ID, id),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val pendente = p?.optString("situacao") == "pendente"
        val n = Notification.Builder(c, PEDIDOS)
            .setSmallIcon(R.drawable.notificacao)
            .setContentTitle(if (p != null && pendente) Pedidos.titulo(p) else if (p != null) "Pedido já fechado" else "Pedido pendente")
            .setContentText(if (p != null && pendente) Pedidos.descricao(p) else "Toca para ver.")
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(abrir)
            .setAutoCancel(true)
            .apply {
                val expira = p?.optLong("expira_em", 0) ?: 0
                if (pendente && expira > 0) setTimeoutAfter(expira * 1000)
            }
            .build()
        gestor(c).notify(idDe(id), n)
    }

    /**
     * Uma entrada aprovada (aqui ou noutro telemóvel). Fica no lugar da notificação do pedido, se
     * houver; tocar abre a app, que pede o dedo.
     */
    fun entrada(c: Context, id: String, p: JSONObject) {
        val abrir = PendingIntent.getActivity(
            c,
            idDe(id),
            Intent(c, Principal::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = Notification.Builder(c, ENTRADAS)
            .setSmallIcon(R.drawable.notificacao)
            .setContentTitle("Entrada em ${p.optString("rp_id")}")
            .setContentText(Pedidos.descricao(p))
            .setContentIntent(abrir)
            .setAutoCancel(true)
            .build()
        gestor(c).notify(idDe(id), n)
    }

    fun limpar(c: Context, id: String) = gestor(c).cancel(idDe(id))
}
