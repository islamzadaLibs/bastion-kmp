package az.bastion.presentation.mvi

import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat

public interface Reducer<S, A> {
    public fun reduce(state: S, action: A): S
}

public sealed interface SecurityAction {
    public data object AuditStarted : SecurityAction
    public data class AuditCompleted(val report: SecurityReport) : SecurityAction
    public data class AuditFailed(val message: String) : SecurityAction
    public data class ThreatObserved(val threat: Threat) : SecurityAction
    public data class ThreatDismissed(val id: String) : SecurityAction
    public data object ErrorCleared : SecurityAction
}

public class SecurityReducer : Reducer<SecurityState, SecurityAction> {
    override fun reduce(state: SecurityState, action: SecurityAction): SecurityState =
        when (action) {
            SecurityAction.AuditStarted -> state.copy(isLoading = true, errorMessage = null)
            is SecurityAction.AuditCompleted -> state.copy(
                isLoading = false,
                report = action.report,
                errorMessage = null
            )
            is SecurityAction.AuditFailed -> state.copy(
                isLoading = false,
                errorMessage = action.message
            )
            is SecurityAction.ThreatObserved -> {
                val exists = state.liveThreats.any { it.id == action.threat.id }
                if (exists) state else state.copy(liveThreats = state.liveThreats + action.threat)
            }
            is SecurityAction.ThreatDismissed -> state.copy(
                dismissedThreatIds = state.dismissedThreatIds + action.id
            )
            SecurityAction.ErrorCleared -> state.copy(errorMessage = null)
        }
}
