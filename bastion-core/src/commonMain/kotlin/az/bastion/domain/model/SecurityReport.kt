package az.bastion.domain.model

import kotlinx.datetime.Instant

public data class SecurityReport(
    val generatedAt: Instant,
    val deviceFingerprint: String,
    val overallLevel: ThreatLevel,
    val threats: List<Threat>,
    val passedChecks: List<String>,
    val durationMillis: Long
) {
    public val isSafe: Boolean get() = overallLevel == ThreatLevel.SAFE
    public val isBlocking: Boolean get() = overallLevel.weight >= ThreatLevel.HIGH.weight

    public fun threatsOf(level: ThreatLevel): List<Threat> =
        threats.filter { it.level == level }

    public fun hasThreat(id: String): Boolean =
        threats.any { it.id == id }
}
