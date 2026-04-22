package az.bastion.presentation.mvi

import az.bastion.domain.model.ThreatLevel
import az.bastion.domain.usecase.ObserveThreatsUseCase
import az.bastion.domain.usecase.RunSecurityAuditUseCase
import az.bastion.util.BastionResult
import az.bastion.util.DispatcherProvider
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch

public class SecurityViewModel(
    private val runAudit: RunSecurityAuditUseCase,
    private val observeThreats: ObserveThreatsUseCase,
    private val reducer: SecurityReducer,
    dispatchers: DispatcherProvider
) : MviViewModel<SecurityIntent, SecurityState, SecurityEffect>(
    initialState = SecurityState(),
    dispatchers = dispatchers
) {
    init {
        observeThreats()
            .onEach { threat ->
                updateState { reducer.reduce(it, SecurityAction.ThreatObserved(threat)) }
            }
            .launchIn(scope)
    }

    override fun handle(intent: SecurityIntent) {
        when (intent) {
            SecurityIntent.RunAudit,
            SecurityIntent.Refresh -> startAudit()
            is SecurityIntent.DismissThreat -> dispatch(SecurityAction.ThreatDismissed(intent.threatId))
            SecurityIntent.ClearError -> dispatch(SecurityAction.ErrorCleared)
        }
    }

    private fun startAudit() {
        dispatch(SecurityAction.AuditStarted)
        scope.launch {
            when (val result = runAudit()) {
                is BastionResult.Success -> {
                    dispatch(SecurityAction.AuditCompleted(result.value))
                    if (result.value.isBlocking) {
                        emitEffect(
                            SecurityEffect.BlockApp(
                                level = result.value.overallLevel,
                                reason = result.value.threats
                                    .filter { it.level.weight >= ThreatLevel.HIGH.weight }
                                    .joinToString { it.description }
                            )
                        )
                    } else if (result.value.threats.isNotEmpty()) {
                        emitEffect(
                            SecurityEffect.ShowWarning(
                                "${result.value.threats.size} threat(s) detected"
                            )
                        )
                    }
                }
                is BastionResult.Failure -> {
                    dispatch(
                        SecurityAction.AuditFailed(
                            result.error.message ?: "Security audit failed"
                        )
                    )
                }
            }
        }
    }

    private fun dispatch(action: SecurityAction) {
        updateState { reducer.reduce(it, action) }
    }
}
