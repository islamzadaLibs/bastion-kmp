package az.bastion.domain.repository

import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import az.bastion.util.BastionResult

public interface CryptoRepository {
    public suspend fun generateKey(spec: KeySpec): BastionResult<Unit>
    public suspend fun keyExists(alias: String): Boolean
    public suspend fun deleteKey(alias: String): BastionResult<Unit>
    public suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray? = null
    ): BastionResult<EncryptedPayload>
    public suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray? = null
    ): BastionResult<ByteArray>
    public suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = 310_000,
        keyLengthBits: Int = 256
    ): BastionResult<ByteArray>
    public fun randomBytes(size: Int): ByteArray
}
