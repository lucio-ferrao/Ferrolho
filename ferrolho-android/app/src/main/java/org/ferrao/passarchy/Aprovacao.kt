package org.ferrao.passarchy

import android.app.Activity
import android.hardware.biometrics.BiometricPrompt
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import org.json.JSONObject

/**
 * Um pedido pendente em `destino`: o que é, de onde vem, a conta a usar numa entrada com várias, e
 * os botões Recusar e Aprovar. `decidido` recebe a mensagem a mostrar quando fica decidido.
 */
fun Activity.mostrarPedido(destino: LinearLayout, ligacao: Ligacao, p: JSONObject, decidido: (String) -> Unit) {
    val id = p.getString("id")
    destino.subtitulo(Pedidos.titulo(p))
    destino.texto(Pedidos.descricao(p), secundario = true)
    var conta: String? = null
    // Numa entrada ou num preenchimento, a conta a usar.
    Pedidos.contas(p)?.takeIf { it.isNotEmpty() }?.let { contas ->
        val grupo = RadioGroup(this)
        contas.forEachIndexed { i, (id, rotulo) ->
            grupo.addView(
                RadioButton(this).apply {
                    text = rotulo.replace("\n", " · ")
                    setTextColor(Cores(context).texto)
                    this.id = i + 1
                    setOnClickListener { conta = id }
                },
            )
        }
        grupo.check(1)
        conta = contas[0].first
        destino.addView(grupo)
    }
    when (p.optString("tipo")) {
        "registar" -> {
            val u = p.getJSONObject("utilizador")
            destino.texto("Conta: ${u.optString("nome")} (${u.optString("nome_visivel")})")
        }
        "registar-aparelho" -> destino.texto("Impressão: ${p.optString("impressao")}", mono = true)
    }
    val botoes = destino.fila()
    botoes.botao("Recusar") {
        emFundo({ ligacao.pedir("POST", "/pedidos/$id/recusar") }) { r ->
            val resposta = r.getOrElse { return@emFundo aviso(it.message) }
            Notificacoes.limpar(this, id)
            decidido(if (resposta.ok) "Recusado." else resposta.erro)
        }
    }
    botoes.botao("Aprovar", Estilo.PRINCIPAL) {
        aprovarPedido(
            ligacao,
            p,
            conta,
            aprovado = {
                Notificacoes.limpar(this, id)
                decidido("Aprovado.")
            },
            falhou = { aviso(it) },
        )
    }
}

/**
 * Aprova o pedido `p` neste telemóvel. Vai buscar o desafio da cópia que a aprovação abre (a da
 * passkey `conta`, ou a da chave mestra num registo ou revogação de aparelho) e pede o dedo: com
 * ele, a chave de aprovação assina e a de desbloqueio responde ao desafio, que só aceita o dedo dos
 * últimos segundos. Serve os pedidos dos outros aparelhos e os que este telemóvel faz e aprova logo
 * (passkeys do Gestor de Credenciais, apagar passkeys e revogar aparelhos). Num ver-histórico, o
 * mesmo dedo abre a chave de histórico, e o que se assina é o resumo do que se entrega.
 */
fun Activity.aprovarPedido(
    ligacao: Ligacao,
    p: JSONObject,
    conta: String?,
    aprovado: () -> Unit,
    recusar: (() -> Unit)? = null,
    falhou: (String) -> Unit,
) {
    val id = p.getString("id")
    // O ver-histórico entrega o histórico deste telemóvel: sem a chave registada, regista-se antes.
    val historico = p.optString("tipo") == "ver-historico"
    if (historico && !ligacao.historicoRegistado) {
        return registarHistorico(
            ligacao,
            depois = {
                aviso("O histórico deste telemóvel começa agora: os pedidos anteriores não ficaram guardados para ele.")
                aprovarPedido(ligacao, p, conta, aprovado, recusar, falhou)
            },
            falhou = falhou,
        )
    }
    val assinatura = try {
        Chaves.assinatura()
    } catch (e: Exception) {
        return falhou("A chave de aprovação não funciona: ${e.message}")
    }
    emFundo({ ligacao.pedir("POST", "/pedidos/$id/desafio", JSONObject().put("id_credencial", conta)) }) { r ->
        val desafio = r.getOrElse { return@emFundo falhou(it.message ?: "Erro.") }
        if (!desafio.ok) return@emFundo falhou(desafio.erro)
        // Só a entrada, o preenchimento, o OTP e a gestão de aparelhos abrem uma cópia. A resposta ao desafio é o acordo
        // com a chave de desbloqueio, e não se vê a que cópia responde: um desafio noutro tipo de
        // pedido só pode vir de quem se faz passar pelo serviço, à procura de abrir outra cópia.
        val comDesafio = p.optString("tipo") in setOf("entrar", "preencher", "mudar-conta", "guardar-otp", "ver-otp", "registar-aparelho", "revogar-aparelho")
        if (!desafio.objeto.isNull("desafio") && !comDesafio) {
            return@emFundo falhou("O serviço pediu uma resposta que este pedido não leva: recusado.")
        }
        // Num comando, o subtítulo diz como quem corre e o comando vai inteiro na descrição.
        val comando = p.optString("tipo") == "autorizar"
        pedirDedo(
            Pedidos.titulo(p),
            if (comando) "como ${p.optString("utilizador")}" else Pedidos.descricao(p),
            BiometricPrompt.CryptoObject(assinatura),
            { resultado ->
                val s = resultado.cryptoObject!!.signature!!
                val d = desafio.objeto
                emFundo({
                    val corpo = JSONObject()
                    // No ver-histórico assina-se o resumo do histórico selado para quem o pediu,
                    // aberto com este mesmo dedo; nos outros, a conta escolhida.
                    val complemento = if (historico) {
                        val entrega = Historico.entregar(ligacao, p)
                        corpo.put("entrega", entrega)
                        Historico.resumo(entrega)
                    } else {
                        corpo.put("id_credencial", conta)
                        conta
                    }
                    s.update(Pedidos.mensagem(p, complemento))
                    corpo.put("assinatura", b64(s.sign()))
                    if (!d.isNull("desafio")) {
                        corpo.put("desafio", d.getString("desafio"))
                        corpo.put("x", b64(Chaves.acordo(deB64(d.getString("ponto")))))
                    }
                    ligacao.pedir("POST", "/pedidos/$id/aprovar", corpo)
                }) { r2 ->
                    val resposta = r2.getOrElse { return@emFundo falhou(it.message ?: "Erro.") }
                    if (resposta.ok) aprovado() else falhou(resposta.erro)
                }
            },
            falhou,
            recusar,
            if (comando) Pedidos.legivel(p.optString("comando")) else Pedidos.contexto(p),
        )
    }
}
