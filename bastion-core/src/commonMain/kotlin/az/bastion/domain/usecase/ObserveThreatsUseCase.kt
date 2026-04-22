package az.bastion.domain.usecase

import az.bastion.domain.model.Threat
import az.bastion.domain.repository.ThreatRepository
import kotlinx.coroutines.flow.Flow

public class ObserveThreatsUseCase(
    private val repository: ThreatRepository
) {
    public operator fun invoke(): Flow<Threat> = repository.observeThreats()
}
