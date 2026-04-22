package az.bastion.presentation.mvi

public sealed interface SecurityIntent {
    public data object RunAudit : SecurityIntent
    public data object Refresh : SecurityIntent
    public data class DismissThreat(val threatId: String) : SecurityIntent
    public data object ClearError : SecurityIntent
}
