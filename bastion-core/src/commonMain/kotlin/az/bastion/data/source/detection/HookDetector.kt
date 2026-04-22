package az.bastion.data.source.detection

public expect class HookDetector() : ThreatDetector {
    override val id: String
    override suspend fun detect(): List<az.bastion.domain.model.Threat>
}
