package az.bastion.data.source.detection

public expect class EmulatorDetector() : ThreatDetector {
    override val id: String
    override suspend fun detect(): List<az.bastion.domain.model.Threat>
}
