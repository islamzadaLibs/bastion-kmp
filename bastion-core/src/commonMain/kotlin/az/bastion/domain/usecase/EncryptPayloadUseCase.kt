package az.bastion.domain.usecase

import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import az.bastion.domain.repository.CryptoRepository
import az.bastion.util.BastionResult
import az.bastion.util.DispatcherProvider
import kotlinx.coroutines.withContext

public class EncryptPayloadUseCase(
    private val repository: CryptoRepository,
    private val dispatchers: DispatcherProvider
) {
    public suspend operator fun invoke(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray? = null,
        keySpec: KeySpec? = null
    ): BastionResult<EncryptedPayload> = withContext(dispatchers.default) {
        if (!repository.keyExists(keyAlias)) {
            val spec = keySpec ?: KeySpec(alias = keyAlias)
            val genResult = repository.generateKey(spec)
            if (genResult is BastionResult.Failure) return@withContext genResult
        }
        repository.encrypt(plaintext, keyAlias, associatedData)
    }
}
