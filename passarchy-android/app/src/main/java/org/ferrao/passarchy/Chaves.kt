package org.ferrao.passarchy

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import javax.security.auth.x500.X500Principal

/**
 * As chaves do telemóvel, todas no Keystore e todas P-256:
 * - **tls**: a identidade da ligação ao serviço (TLS mútuo). Sem impressão digital, porque serve
 *   a cada ligação.
 * - **aprovação**: assina as aprovações e a prova de registo. Pede a impressão digital a cada
 *   assinatura.
 * - **desbloqueio**: o acordo de chaves que abre, em cada aprovação, a cópia deste telemóvel da
 *   chave da passkey (ou da chave mestra, na gestão de aparelhos). O acordo de chaves só aceita a
 *   impressão digital presa à operação a partir da API 37; para servir também telemóveis mais
 *   antigos, aceita a impressão digital dos últimos [JANELA_DESBLOQUEIO] segundos (a da assinatura
 *   da aprovação), e só esta app pode usar a chave.
 *
 * - **histórico**: o serviço sela para ela o histórico deste telemóvel. Cria-se só quando for
 *   precisa, no TEE (são muitos acordos seguidos, um por entrada), e aceita o dedo dos últimos
 *   [JANELA_HISTORICO] segundos.
 *
 * As três últimas deixam de funcionar se se juntar uma impressão digital nova ao telemóvel: aí é
 * preciso registar o telemóvel outra vez.
 */
object Chaves {
    private const val TLS = "passarchy-tls"
    private const val APROVACAO = "passarchy-aprovacao"
    private const val DESBLOQUEIO = "passarchy-desbloqueio"
    private const val HISTORICO = "passarchy-historico"
    const val JANELA_DESBLOQUEIO = 5
    const val JANELA_HISTORICO = 30

    private fun loja() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun existem(): Boolean = loja().run {
        containsAlias(TLS) && containsAlias(APROVACAO) && containsAlias(DESBLOQUEIO)
    }

    /** Cria as chaves que faltarem. */
    fun criar() {
        val loja = loja()
        if (!loja.containsAlias(TLS)) {
            gerar(TLS, KeyProperties.PURPOSE_SIGN, strongBox = false) {
                // O TLS assina resumos já feitos (NONE) ou pede o SHA-256.
                setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            }
        }
        if (!loja.containsAlias(APROVACAO)) {
            gerar(APROVACAO, KeyProperties.PURPOSE_SIGN, strongBox = true) {
                setDigests(KeyProperties.DIGEST_SHA256)
                setUserAuthenticationRequired(true)
                setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                setInvalidatedByBiometricEnrollment(true)
            }
        }
        if (!loja.containsAlias(DESBLOQUEIO)) {
            gerar(DESBLOQUEIO, KeyProperties.PURPOSE_AGREE_KEY, strongBox = true) {
                setUserAuthenticationRequired(true)
                setUserAuthenticationParameters(JANELA_DESBLOQUEIO, KeyProperties.AUTH_BIOMETRIC_STRONG)
                setInvalidatedByBiometricEnrollment(true)
            }
        }
    }

    /** Cria a chave de histórico, se ainda não existir. */
    fun criarHistorico() {
        if (loja().containsAlias(HISTORICO)) return
        gerar(HISTORICO, KeyProperties.PURPOSE_AGREE_KEY, strongBox = false) {
            setUserAuthenticationRequired(true)
            setUserAuthenticationParameters(JANELA_HISTORICO, KeyProperties.AUTH_BIOMETRIC_STRONG)
            setInvalidatedByBiometricEnrollment(true)
        }
    }

    /** Apaga-as todas: o telemóvel passa a ser um aparelho novo, com outra impressão. */
    fun apagar() {
        val loja = loja()
        listOf(TLS, APROVACAO, DESBLOQUEIO, HISTORICO).forEach { if (loja.containsAlias(it)) loja.deleteEntry(it) }
    }

    private fun gerar(
        alias: String,
        proposito: Int,
        strongBox: Boolean,
        configurar: KeyGenParameterSpec.Builder.() -> Unit,
    ) {
        fun tentar(comStrongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(alias, proposito)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setCertificateSubject(X500Principal("CN=$alias"))
                .setIsStrongBoxBacked(comStrongBox)
                .apply(configurar)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                .apply { initialize(spec) }
                .generateKeyPair()
        }
        if (strongBox) {
            // O StrongBox (o chip à parte) nem sempre existe nem faz tudo; sem ele, fica no TEE.
            try {
                tentar(true)
                return
            } catch (_: Exception) {
            }
        }
        tentar(false)
    }

    fun certificadoTls(): X509Certificate = loja().getCertificate(TLS) as X509Certificate

    fun chaveTls(): PrivateKey = loja().getKey(TLS, null) as PrivateKey

    /** SHA-256 do certificado TLS, em hexadecimal: é por isto que o serviço conhece o telemóvel. */
    fun impressao(): String = hex(MessageDigest.getInstance("SHA-256").digest(certificadoTls().encoded))

    private fun publica(alias: String): ECPublicKey = loja().getCertificate(alias).publicKey as ECPublicKey

    fun aprovacaoSec1(): String = b64(sec1(publica(APROVACAO)))

    fun desbloqueioSec1(): String = b64(sec1(publica(DESBLOQUEIO)))

    fun historicoSec1(): String = b64(sec1(publica(HISTORICO)))

    /** A assinatura pronta a usar depois da impressão digital (vai no CryptoObject). */
    fun assinatura(): Signature =
        Signature.getInstance("SHA256withECDSA").apply {
            initSign(loja().getKey(APROVACAO, null) as PrivateKey)
        }

    /**
     * O `x` do acordo entre a chave de desbloqueio e `ponto` (SEC1 sem compressão). Só funciona até
     * [JANELA_DESBLOQUEIO] segundos depois da impressão digital.
     */
    fun acordo(ponto: ByteArray): ByteArray = acordoCom(DESBLOQUEIO, ponto)

    /** O `x` do acordo entre a chave de histórico e `ponto`, até [JANELA_HISTORICO] segundos depois do dedo. */
    fun acordoHistorico(ponto: ByteArray): ByteArray = acordoCom(HISTORICO, ponto)

    private fun acordoCom(alias: String, ponto: ByteArray): ByteArray {
        require(ponto.size == 65 && ponto[0] == 4.toByte()) { "ponto P-256 inválido" }
        val parametros = publica(alias).params
        val outro = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(
                ECPoint(BigInteger(1, ponto.copyOfRange(1, 33)), BigInteger(1, ponto.copyOfRange(33, 65))),
                parametros,
            ),
        )
        return KeyAgreement.getInstance("ECDH", "AndroidKeyStore").run {
            init(loja().getKey(alias, null) as PrivateKey)
            doPhase(outro, true)
            generateSecret()
        }
    }

    fun sec1(chave: ECPublicKey): ByteArray {
        fun fixo(n: BigInteger): ByteArray {
            val b = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(32 - b.size) + b
        }
        return byteArrayOf(4) + fixo(chave.w.affineX) + fixo(chave.w.affineY)
    }
}
