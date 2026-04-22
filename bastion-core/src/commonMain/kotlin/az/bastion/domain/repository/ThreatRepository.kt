package az.bastion.domain.repository

import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat
import kotlinx.coroutines.flow.Flow

public interface ThreatRepository {
    public suspend fun runAudit(): SecurityReport
    public fun observeThreats(): Flow<Threat>
    public suspend fun deviceFingerprint(): String
}
