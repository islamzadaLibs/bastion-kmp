package az.bastion.data.source.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import az.bastion.domain.model.BastionError
import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec

public actual class CryptoEngine actual constructor() {
    private val secureRandom = SecureRandom()
    private val keyStore: KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    public actual suspend fun generateKey(spec: KeySpec): Unit = withContext(Dispatchers.IO) {
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER
        )
        val builder = KeyGenParameterSpec.Builder(
            spec.alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_SIZE)
            .setRandomizedEncryptionRequired(true)

        if (spec.requireUserAuthentication) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    spec.validityDurationSeconds.coerceAtLeast(0),
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(spec.validityDurationSeconds)
            }
        }

        if (spec.requireStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
            runCatching {
                generator.init(builder.build())
                generator.generateKey()
            }.getOrElse {
                builder.setIsStrongBoxBacked(false)
                generator.init(builder.build())
                generator.generateKey()
            }
        } else {
            generator.init(builder.build())
            generator.generateKey()
        }
        Unit
    }

    public actual suspend fun keyExists(alias: String): Boolean = withContext(Dispatchers.IO) {
        keyStore.containsAlias(alias)
    }

    public actual suspend fun deleteKey(alias: String): Unit = withContext(Dispatchers.IO) {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    public actual suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray?
    ): EncryptedPayload = withContext(Dispatchers.IO) {
        val key = keyStore.getKey(keyAlias, null)
            ?: throw BastionError.KeyNotFound(keyAlias)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM).apply {
            init(Cipher.ENCRYPT_MODE, key)
            associatedData?.let { updateAAD(it) }
        }
        val combined = cipher.doFinal(plaintext)
        val tagLen = GCM_TAG_BITS / 8
        val ciphertext = combined.copyOfRange(0, combined.size - tagLen)
        val tag = combined.copyOfRange(combined.size - tagLen, combined.size)
        EncryptedPayload(
            ciphertext = ciphertext,
            iv = cipher.iv,
            tag = tag,
            keyAlias = keyAlias
        )
    }

    public actual suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray?
    ): ByteArray = withContext(Dispatchers.IO) {
        val key = keyStore.getKey(payload.keyAlias, null)
            ?: throw BastionError.KeyNotFound(payload.keyAlias)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, payload.iv))
            associatedData?.let { updateAAD(it) }
        }
        cipher.doFinal(payload.ciphertext + payload.tag)
    }

    public actual suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLengthBits: Int
    ): ByteArray = withContext(Dispatchers.Default) {
        val spec = PBEKeySpec(password, salt, iterations, keyLengthBits)
        try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
        } finally {
            spec.clearPassword()
        }
    }

    public actual fun randomBytes(size: Int): ByteArray = ByteArray(size).also {
        secureRandom.nextBytes(it)
    }

    private companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val AES_GCM_TRANSFORM = "AES/GCM/NoPadding"
        const val AES_KEY_SIZE = 256
        const val GCM_TAG_BITS = 128
    }
}
