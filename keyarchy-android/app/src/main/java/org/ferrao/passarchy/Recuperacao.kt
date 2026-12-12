package org.ferrao.passarchy

import android.net.Uri
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * O papel de recuperação (`passarchy://recuperar?endereco=…&impressao=…&codigo=…`) e a identidade
 * TLS que dele se deriva: com ela, um telemóvel novo liga-se ao serviço sem convite e regista-se.
 *
 * A derivação é a mesma do serviço (`cripto::escalar_tls_do_codigo`): base32 de Crockford do código,
 * HKDF-SHA256 com sal vazio e `info` = "passarchy recuperacao tls v1" seguido de um contador, até dar
 * um escalar P-256 válido. A chave fica só na memória; o Keystore não entra aqui.
 */
class Recuperacao private constructor(val endereco: String, val impressao: String, val codigo: String) {
    companion object {
        private const val BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

        /** Lê o papel; `null` se não for um papel de recuperação bem formado. */
        fun de(uri: Uri): Recuperacao? {
            if (uri.scheme != "passarchy" || uri.host != "recuperar") return null
            val endereco = uri.getQueryParameter("endereco")?.takeIf { it.isNotBlank() } ?: return null
            val impressao = uri.getQueryParameter("impressao")?.lowercase() ?: return null
            val codigo = uri.getQueryParameter("codigo") ?: return null
            if (!Regex("[0-9a-f]{64}").matches(impressao)) return null
            if (runCatching { bytesDoCodigo(codigo) }.isFailure) return null
            return Recuperacao(endereco, impressao, codigo)
        }

        private fun bytesDoCodigo(codigo: String): ByteArray {
            var acumulado = 0
            var bits = 0
            val saida = ByteArrayOutputStream()
            for (ch in codigo) {
                if (ch == '-' || ch == ' ') continue
                val c = when (val m = ch.uppercaseChar()) {
                    'O' -> '0'
                    'I', 'L' -> '1'
                    else -> m
                }
                val v = BASE32.indexOf(c)
                require(v >= 0) { "código com caracteres inválidos" }
                acumulado = (acumulado shl 5) or v
                bits += 5
                if (bits >= 8) {
                    bits -= 8
                    saida.write((acumulado shr bits) and 0xff)
                }
            }
            val bytes = saida.toByteArray()
            require(bytes.size == 20) { "o código tem 32 caracteres" }
            return bytes
        }

        private fun hmac(chave: ByteArray, dados: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(chave, "HmacSHA256"))
                doFinal(dados)
            }

        // P-256.
        private val P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        private val N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
        private val GX = BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
        private val GY = BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
        private val TRES = BigInteger.valueOf(3)

        private fun soma(a: Pair<BigInteger, BigInteger>?, b: Pair<BigInteger, BigInteger>?): Pair<BigInteger, BigInteger>? {
            if (a == null) return b
            if (b == null) return a
            val (x1, y1) = a
            val (x2, y2) = b
            val l = if (x1 == x2) {
                if ((y1 + y2).mod(P) == BigInteger.ZERO) return null
                // Duplicar: λ = (3x² − 3) / 2y (a = −3).
                (TRES * x1 * x1 - TRES).mod(P) * (BigInteger.TWO * y1).modInverse(P)
            } else {
                (y2 - y1).mod(P) * (x2 - x1).mod(P).modInverse(P)
            }.mod(P)
            val x3 = (l * l - x1 - x2).mod(P)
            return x3 to (l * (x1 - x3) - y1).mod(P)
        }

        private fun vezesG(k: BigInteger): Pair<BigInteger, BigInteger> {
            var r: Pair<BigInteger, BigInteger>? = null
            for (i in k.bitLength() - 1 downTo 0) {
                r = soma(r, r)
                if (k.testBit(i)) r = soma(r, GX to GY)
            }
            return r!!
        }

        private fun fixo(n: BigInteger): ByteArray {
            val b = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(32 - b.size) + b
        }

        // DER.
        private fun tlv(tag: Int, conteudo: ByteArray): ByteArray {
            val n = conteudo.size
            val tamanho = when {
                n < 0x80 -> byteArrayOf(n.toByte())
                n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
                else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
            }
            return byteArrayOf(tag.toByte()) + tamanho + conteudo
        }

        private fun seq(vararg partes: ByteArray) = tlv(0x30, partes.fold(ByteArray(0)) { a, b -> a + b })

        private fun hexa(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        private val OID_ECDSA_SHA256 = tlv(0x06, hexa("2a8648ce3d040302"))
        private val OID_EC = tlv(0x06, hexa("2a8648ce3d0201"))
        private val OID_P256 = tlv(0x06, hexa("2a8648ce3d030107"))
        private val OID_CN = tlv(0x06, hexa("550403"))
    }

    /** O escalar da identidade de recuperação (o mesmo que o serviço calcula). */
    private fun escalar(): BigInteger {
        val prk = hmac(ByteArray(32), bytesDoCodigo(codigo))
        for (contador in 0..255) {
            val info = "passarchy recuperacao tls v1".toByteArray() + byteArrayOf(contador.toByte(), 1)
            val candidato = BigInteger(1, hmac(prk, info))
            if (candidato.signum() > 0 && candidato < N) return candidato
        }
        error("sem escalar válido")
    }

    /** A identidade de recuperação: a chave (só em memória) e um certificado autoassinado dela. */
    fun identidade(): Pair<X509Certificate, PrivateKey> {
        val s = escalar()
        val parametros = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val chave = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(s, parametros))
        val (x, y) = vezesG(s)
        val nome = seq(tlv(0x31, seq(OID_CN, tlv(0x0c, "passarchy recuperacao".toByteArray()))))
        val spki = seq(seq(OID_EC, OID_P256), tlv(0x03, byteArrayOf(0, 4) + fixo(x) + fixo(y)))
        val tbs = seq(
            tlv(0xa0, tlv(0x02, byteArrayOf(2))),
            tlv(0x02, byteArrayOf(1)),
            seq(OID_ECDSA_SHA256),
            nome,
            seq(tlv(0x17, "250101000000Z".toByteArray()), tlv(0x18, "99991231235959Z".toByteArray())),
            nome,
            spki,
        )
        val assinatura = Signature.getInstance("SHA256withECDSA").run {
            initSign(chave)
            update(tbs)
            sign()
        }
        val der = seq(tbs, seq(OID_ECDSA_SHA256), tlv(0x03, byteArrayOf(0) + assinatura))
        val certificado = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
        return certificado to chave
    }
}
