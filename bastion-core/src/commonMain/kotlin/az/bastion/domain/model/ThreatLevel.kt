package az.bastion.domain.model

public enum class ThreatLevel(public val weight: Int) {
    SAFE(0),
    LOW(1),
    MEDIUM(2),
    HIGH(3),
    CRITICAL(4);

    public companion object {
        public fun maxOf(levels: Collection<ThreatLevel>): ThreatLevel =
            levels.maxByOrNull { it.weight } ?: SAFE
    }
}
