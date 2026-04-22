package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import az.bastion.util.BastionLogger
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

public class DetectionOrchestrator(
    private val detectors: List<ThreatDetector>,
    private val logger: BastionLogger
) {
    public suspend fun runAll(): AggregatedResult = coroutineScope {
        val deferred = detectors.map { detector ->
            async {
                val start = currentTimeMillis()
                val result = runCatching { detector.detect() }
                val duration = currentTimeMillis() - start
                DetectorOutcome(
                    id = detector.id,
                    threats = result.getOrElse {
                        logger.warn(TAG, "Detector ${detector.id} failed", it)
                        emptyList()
                    },
                    failed = result.isFailure,
                    durationMillis = duration
                )
            }
        }
        val outcomes = deferred.awaitAll()
        AggregatedResult(
            threats = outcomes.flatMap { it.threats },
            passedChecks = outcomes.filter { it.threats.isEmpty() && !it.failed }.map { it.id },
            failedChecks = outcomes.filter { it.failed }.map { it.id }
        )
    }

    public data class AggregatedResult(
        val threats: List<Threat>,
        val passedChecks: List<String>,
        val failedChecks: List<String>
    )

    private data class DetectorOutcome(
        val id: String,
        val threats: List<Threat>,
        val failed: Boolean,
        val durationMillis: Long
    )

    private companion object {
        const val TAG = "DetectionOrchestrator"
    }
}

internal expect fun currentTimeMillis(): Long
