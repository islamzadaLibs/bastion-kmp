package az.bastion.domain.usecase

import az.bastion.domain.model.BastionError
import az.bastion.domain.repository.CryptoRepository
import az.bastion.util.BastionResult
import az.bastion.util.DispatcherProvider
import kotlinx.coroutines.withContext

public class DeriveKeyFromPasswordUseCase(
    private val repository: CryptoRepository,
    private val dispatchers: DispatcherProvider
) {
    public suspend operator fun invoke(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = DEFAULT_ITERATIONS,
        keyLengthBits: Int = DEFAULT_KEY_LENGTH_BITS
    ): BastionResult<ByteArray> = withContext(dispatchers.default) {
        if (iterations < MIN_ITERATIONS) {
            return@withContext BastionResult.Failure(
                BastionError.ConfigurationError(
                    "PBKDF2 iterations must be >= $MIN_ITERATIONS (OWASP 2023)"
                )
            )
        }
        if (salt.size < MIN_SALT_BYTES) {
            return@withContext BastionResult.Failure(
                BastionError.ConfigurationError("Salt must be at least $MIN_SALT_BYTES bytes")
            )
        }
        repository.deriveKey(password, salt, iterations, keyLengthBits)
    }

    public companion object {
        public const val DEFAULT_ITERATIONS: Int = 310_000
        public const val DEFAULT_KEY_LENGTH_BITS: Int = 256
        public const val MIN_ITERATIONS: Int = 100_000
        public const val MIN_SALT_BYTES: Int = 16
    }
}
