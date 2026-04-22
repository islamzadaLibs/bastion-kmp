package az.bastion.data.source.crypto

import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec

public expect class CryptoEngine() {
    public suspend fun generateKey(spec: KeySpec)
    public suspend fun keyExists(alias: String): Boolean
    public suspend fun deleteKey(alias: String)
    public suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray?
    ): EncryptedPayload
    public suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray?
    ): ByteArray
    public suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLengthBits: Int
    ): ByteArray
    public fun randomBytes(size: Int): ByteArray
}
