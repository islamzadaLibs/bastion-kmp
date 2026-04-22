package az.bastion.domain.usecase

import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.repository.CryptoRepository
import az.bastion.util.BastionResult
import az.bastion.util.DispatcherProvider
import kotlinx.coroutines.withContext

public class DecryptPayloadUseCase(
    private val repository: CryptoRepository,
    private val dispatchers: DispatcherProvider
) {
    public suspend operator fun invoke(
        payload: EncryptedPayload,
        associatedData: ByteArray? = null
    ): BastionResult<ByteArray> = withContext(dispatchers.default) {
        repository.decrypt(payload, associatedData)
    }
}
