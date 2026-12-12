package org.ferrao.passarchy

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/**
 * A selagem do serviço, `cripto::selar`: ECDH P-256 com uma chave efémera, HKDF-SHA256 com a
 * efémera (SEC1) por sal e o rótulo por info, e ChaCha20-Poly1305 com o nonce a zeros e o rótulo
 * nos dados autenticados. Serve o histórico e as palavras-passe entregues a este telemóvel.
 */
object Selagem {
    /** Um par P-256 em software, para uma entrega só: esquece-se depois de abrir. */
    fun parNovo(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** Sela `dados` para `destino` (SEC1) com uma chave efémera em software. */
    fun selar(destino: ByteArray, rotulo: String, dados: ByteArray): JSONObject {
        val par = parNovo()
        val x = acordo(par.private, destino)
        val efemera = Chaves.sec1(par.public as ECPublicKey)
        val cifra = cifra(Cipher.ENCRYPT_MODE, derivar(x, efemera, rotulo), rotulo, dados)
        return JSONObject().put("efemera", b64(efemera)).put("cifra", b64(cifra))
    }

    /** Abre o que o serviço selou para a chave pública de `privada`. */
    fun abrirCom(privada: PrivateKey, selado: JSONObject, rotulo: String): ByteArray {
        val efemera = deB64(selado.getString("efemera"))
        return abrir(acordo(privada, efemera), efemera, deB64(selado.getString("cifra")), rotulo)
    }

    /** Abre com o `x` do acordo já feito (o da chave de histórico, no Keystore). */
    fun abrir(x: ByteArray, efemera: ByteArray, cifra: ByteArray, rotulo: String): ByteArray =
        cifra(Cipher.DECRYPT_MODE, derivar(x, efemera, rotulo), rotulo, cifra)

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun acordo(privada: PrivateKey, outro: ByteArray): ByteArray {
        require(outro.size == 65 && outro[0] == 4.toByte()) { "ponto P-256 inválido" }
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val publica = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(
                ECPoint(BigInteger(1, outro.copyOfRange(1, 33)), BigInteger(1, outro.copyOfRange(33, 65))),
                params,
            ),
        )
        return KeyAgreement.getInstance("ECDH").run {
            init(privada)
            doPhase(publica, true)
            generateSecret()
        }
    }

    private fun cifra(modo: Int, chave: ByteArray, rotulo: String, dados: ByteArray): ByteArray =
        Cipher.getInstance("ChaCha20/Poly1305/NoPadding").run {
            init(modo, SecretKeySpec(chave, "ChaCha20"), IvParameterSpec(ByteArray(12)))
            updateAAD(rotulo.toByteArray())
            doFinal(dados)
        }

    /** HKDF-SHA256 com 32 bytes de saída: um só bloco da expansão. */
    private fun derivar(ikm: ByteArray, sal: ByteArray, info: String): ByteArray {
        fun hmac(chave: ByteArray, dados: ByteArray) = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(chave, "HmacSHA256"))
            doFinal(dados)
        }
        return hmac(hmac(sal, ikm), info.toByteArray() + byteArrayOf(1))
    }
}
