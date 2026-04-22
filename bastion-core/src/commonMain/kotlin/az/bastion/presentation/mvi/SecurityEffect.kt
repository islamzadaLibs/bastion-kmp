package az.bastion.presentation.mvi

import az.bastion.domain.model.ThreatLevel

public sealed interface SecurityEffect {
    public data class BlockApp(val level: ThreatLevel, val reason: String) : SecurityEffect
    public data class ShowWarning(val message: String) : SecurityEffect
    public data class ReportReady(val reportId: String) : SecurityEffect
}
