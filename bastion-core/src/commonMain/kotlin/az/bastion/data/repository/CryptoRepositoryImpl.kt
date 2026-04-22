package az.bastion.data.repository

import az.bastion.data.source.crypto.CryptoEngine
import az.bastion.domain.model.BastionError
import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import az.bastion.domain.repository.CryptoRepository
import az.bastion.util.BastionResult
import az.bastion.util.runBastionCatching

public class CryptoRepositoryImpl(
    private val engine: CryptoEngine
) : CryptoRepository {

    override suspend fun generateKey(spec: KeySpec): BastionResult<Unit> =
        runBastionCatching(errorMapper = { BastionError.CryptoFailure("generateKey", it) }) {
            engine.generateKey(spec)
        }

    override suspend fun keyExists(alias: String): Boolean = engine.keyExists(alias)

    override suspend fun deleteKey(alias: String): BastionResult<Unit> =
        runBastionCatching(errorMapper = { BastionError.CryptoFailure("deleteKey", it) }) {
            engine.deleteKey(alias)
        }

    override suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray?
    ): BastionResult<EncryptedPayload> =
        runBastionCatching(errorMapper = { BastionError.CryptoFailure("encrypt", it) }) {
            engine.encrypt(plaintext, keyAlias, associatedData)
        }

    override suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray?
    ): BastionResult<ByteArray> =
        runBastionCatching(errorMapper = { BastionError.CryptoFailure("decrypt", it) }) {
            engine.decrypt(payload, associatedData)
        }

    override suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLengthBits: Int
    ): BastionResult<ByteArray> =
        runBastionCatching(errorMapper = { BastionError.CryptoFailure("deriveKey", it) }) {
            engine.deriveKey(password, salt, iterations, keyLengthBits)
        }

    override fun randomBytes(size: Int): ByteArray = engine.randomBytes(size)
}
