package az.bastion.presentation.mvi

import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat
import az.bastion.domain.model.ThreatLevel

public data class SecurityState(
    val isLoading: Boolean = false,
    val report: SecurityReport? = null,
    val liveThreats: List<Threat> = emptyList(),
    val dismissedThreatIds: Set<String> = emptySet(),
    val errorMessage: String? = null
) {
    public val overallLevel: ThreatLevel
        get() = report?.overallLevel ?: ThreatLevel.SAFE

    public val visibleThreats: List<Threat>
        get() = (report?.threats ?: emptyList())
            .filterNot { it.id in dismissedThreatIds }

    public val isBlocking: Boolean
        get() = report?.isBlocking == true
}
