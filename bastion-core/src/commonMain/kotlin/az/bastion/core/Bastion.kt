package az.bastion.core

import az.bastion.domain.model.EncryptedPayload
import az.bastion.domain.model.KeySpec
import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat
import az.bastion.domain.usecase.DecryptPayloadUseCase
import az.bastion.domain.usecase.DeriveKeyFromPasswordUseCase
import az.bastion.domain.usecase.EncryptPayloadUseCase
import az.bastion.domain.usecase.ObserveThreatsUseCase
import az.bastion.domain.usecase.RunSecurityAuditUseCase
import az.bastion.presentation.mvi.SecurityViewModel
import az.bastion.util.BastionResult
import kotlinx.coroutines.flow.Flow

public class Bastion internal constructor(
    public val config: BastionConfig,
    private val runAuditUseCase: RunSecurityAuditUseCase,
    private val observeThreatsUseCase: ObserveThreatsUseCase,
    private val encryptUseCase: EncryptPayloadUseCase,
    private val decryptUseCase: DecryptPayloadUseCase,
    private val deriveKeyUseCase: DeriveKeyFromPasswordUseCase,
    private val viewModelFactory: () -> SecurityViewModel
) {
    public suspend fun audit(): BastionResult<SecurityReport> = runAuditUseCase()

    public fun threats(): Flow<Threat> = observeThreatsUseCase()

    public suspend fun encrypt(
        plaintext: ByteArray,
        keyAlias: String,
        associatedData: ByteArray? = null,
        keySpec: KeySpec? = null
    ): BastionResult<EncryptedPayload> =
        encryptUseCase(plaintext, keyAlias, associatedData, keySpec)

    public suspend fun decrypt(
        payload: EncryptedPayload,
        associatedData: ByteArray? = null
    ): BastionResult<ByteArray> = decryptUseCase(payload, associatedData)

    public suspend fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = DeriveKeyFromPasswordUseCase.DEFAULT_ITERATIONS
    ): BastionResult<ByteArray> = deriveKeyUseCase(password, salt, iterations)

    public fun securityViewModel(): SecurityViewModel = viewModelFactory()
}
