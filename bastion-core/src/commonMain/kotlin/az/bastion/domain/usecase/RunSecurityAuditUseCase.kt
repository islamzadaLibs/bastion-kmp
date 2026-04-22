package az.bastion.domain.usecase

import az.bastion.domain.model.SecurityReport
import az.bastion.domain.repository.ThreatRepository
import az.bastion.util.BastionResult
import az.bastion.util.DispatcherProvider
import az.bastion.util.runBastionCatching
import az.bastion.domain.model.BastionError
import kotlinx.coroutines.withContext

public class RunSecurityAuditUseCase(
    private val repository: ThreatRepository,
    private val dispatchers: DispatcherProvider
) {
    public suspend operator fun invoke(): BastionResult<SecurityReport> =
        withContext(dispatchers.default) {
            runBastionCatching(
                errorMapper = { BastionError.DetectionFailed("audit", it) }
            ) {
                repository.runAudit()
            }
        }
}
