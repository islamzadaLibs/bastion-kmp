package az.bastion.data.source.detection

import az.bastion.domain.model.Threat

public interface ThreatDetector {
    public val id: String
    public suspend fun detect(): List<Threat>
}
