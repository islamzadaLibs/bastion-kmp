package az.bastion.data.source.crypto

import az.bastion.domain.model.BastionError
import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreCrypto.CCCrypt
import platform.CoreCrypto.CCHmac
import platform.CoreCrypto.kCCAlgorithmAES
import platform.CoreCrypto.kCCDecrypt
import platform.CoreCrypto.kCCEncrypt
import platform.CoreCrypto.kCCHmacAlgSHA256
import platform.CoreCrypto.kCCKeySizeAES256
import platform.CoreCrypto.kCCOptionPKCS7Padding
import platform.CoreCrypto.kCCSuccess
import platform.Security.SecRandomCopyBytes
import platform.Security.kSecRandomDefault
import platform.posix.size_tVar

@OptIn(ExperimentalForeignApi::class)
public actual class CryptoEngine actual constructor() {

    private val keychain = KeychainStore()

    public actual suspend fun generateKey(spec: KeySpec) {
        val masterKey = randomBytes(AES_KEY_BYTES + HMAC_KEY_BYTES)
        keychain.store(spec.alias, masterKey)
    }

    public actual suspend fun keyExists(alias: String): Boolean = keychain.exists(alias)

    public actual suspend fun deleteKey(alias: String) {
        keychain.delete(alias)
    }

    public actual suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray?
    ): EncryptedPayload {
        val masterKey = keychain.load(keyAlias) ?: throw BastionError.KeyNotFound(keyAlias)
        val encKey = masterKey.copyOfRange(0, AES_KEY_BYTES)
        val macKey = masterKey.copyOfRange(AES_KEY_BYTES, AES_KEY_BYTES + HMAC_KEY_BYTES)

        val iv = randomBytes(AES_BLOCK_BYTES)
        val ciphertext = aesCbc(kCCEncrypt, encKey, iv, plaintext)
        val tag = hmacSha256(macKey, iv + (associatedData ?: ByteArray(0)) + ciphertext)

        return EncryptedPayload(
            ciphertext = ciphertext,
            iv = iv,
            tag = tag,
            keyAlias = keyAlias,
            algorithm = "AES-256-CBC-HMAC-SHA256"
        )
    }

    public actual suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray?
    ): ByteArray {
        val masterKey = keychain.load(payload.keyAlias)
            ?: throw BastionError.KeyNotFound(payload.keyAlias)
        val encKey = masterKey.copyOfRange(0, AES_KEY_BYTES)
        val macKey = masterKey.copyOfRange(AES_KEY_BYTES, AES_KEY_BYTES + HMAC_KEY_BYTES)

        val expectedTag = hmacSha256(
            macKey,
            payload.iv + (associatedData ?: ByteArray(0)) + payload.ciphertext
        )
        if (!expectedTag.constantTimeEquals(payload.tag)) {
            throw BastionError.CryptoFailure("HMAC verification failed")
        }
        return aesCbc(kCCDecrypt, encKey, payload.iv, payload.ciphertext)
    }

    public actual suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLengthBits: Int
    ): ByteArray {
        val lenBytes = keyLengthBits / 8
        val output = ByteArray(lenBytes)
        val passwordBytes = password.concatToString().encodeToByteArray()

        val status = passwordBytes.usePinned { pw ->
            salt.usePinned { s ->
                output.usePinned { out ->
                    platform.CoreCrypto.CCKeyDerivationPBKDF(
                        platform.CoreCrypto.kCCPBKDF2.convert(),
                        pw.addressOf(0).reinterpret(),
                        passwordBytes.size.convert(),
                        s.addressOf(0).reinterpret(),
                        salt.size.convert(),
                        platform.CoreCrypto.kCCPRFHmacAlgSHA256.convert(),
                        iterations.convert(),
                        out.addressOf(0).reinterpret(),
                        lenBytes.convert()
                    )
                }
            }
        }
        if (status != kCCSuccess) {
            throw BastionError.CryptoFailure("PBKDF2 failed with status $status")
        }
        return output
    }

    public actual fun randomBytes(size: Int): ByteArray {
        val out = ByteArray(size)
        out.usePinned { pinned ->
            val status = SecRandomCopyBytes(kSecRandomDefault, size.convert(), pinned.addressOf(0))
            if (status != 0) throw BastionError.CryptoFailure("SecRandomCopyBytes failed: $status")
        }
        return out
    }

    private fun aesCbc(op: UInt, key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray =
        memScoped {
            val outputSize = input.size + AES_BLOCK_BYTES
            val output = ByteArray(outputSize)
            val movedOut = alloc<size_tVar>()

            val status = key.usePinned { keyP ->
                iv.usePinned { ivP ->
                    input.usePinned { inP ->
                        output.usePinned { outP ->
                            CCCrypt(
                                op.convert(),
                                kCCAlgorithmAES.convert(),
                                kCCOptionPKCS7Padding.convert(),
                                keyP.addressOf(0),
                                kCCKeySizeAES256.convert(),
                                ivP.addressOf(0),
                                inP.addressOf(0),
                                input.size.convert(),
                                outP.addressOf(0),
                                outputSize.convert(),
                                movedOut.ptr
                            )
                        }
                    }
                }
            }
            if (status != kCCSuccess) {
                throw BastionError.CryptoFailure("CCCrypt failed with status $status")
            }
            output.copyOfRange(0, movedOut.value.toInt())
        }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val output = ByteArray(HMAC_OUTPUT_BYTES)
        key.usePinned { keyP ->
            data.usePinned { dataP ->
                output.usePinned { outP ->
                    CCHmac(
                        kCCHmacAlgSHA256.convert(),
                        keyP.addressOf(0),
                        key.size.convert(),
                        dataP.addressOf(0),
                        data.size.convert(),
                        outP.addressOf(0)
                    )
                }
            }
        }
        return output
    }

    private fun ByteArray.constantTimeEquals(other: ByteArray): Boolean {
        if (size != other.size) return false
        var result = 0
        for (i in indices) result = result or (this[i].toInt() xor other[i].toInt())
        return result == 0
    }

    private companion object {
        const val AES_KEY_BYTES = 32
        const val AES_BLOCK_BYTES = 16
        const val HMAC_KEY_BYTES = 32
        const val HMAC_OUTPUT_BYTES = 32
    }
}
