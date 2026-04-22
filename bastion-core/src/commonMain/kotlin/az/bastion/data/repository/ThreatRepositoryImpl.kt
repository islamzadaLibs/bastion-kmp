package az.bastion.data.repository

import az.bastion.data.source.detection.DetectionOrchestrator
import az.bastion.data.source.detection.DeviceFingerprintProvider
import az.bastion.data.source.detection.currentTimeMillis
import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat
import az.bastion.domain.model.ThreatLevel
import az.bastion.domain.repository.ThreatRepository
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.datetime.Clock

public class ThreatRepositoryImpl(
    private val orchestrator: DetectionOrchestrator,
    private val fingerprintProvider: DeviceFingerprintProvider
) : ThreatRepository {

    private val threatFlow = MutableSharedFlow<Threat>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    override suspend fun runAudit(): SecurityReport {
        val start = currentTimeMillis()
        val result = orchestrator.runAll()
        val fingerprint = fingerprintProvider.fingerprint()
        result.threats.forEach { threatFlow.tryEmit(it) }
        val overall = ThreatLevel.maxOf(result.threats.map { it.level })
        return SecurityReport(
            generatedAt = Clock.System.now(),
            deviceFingerprint = fingerprint,
            overallLevel = overall,
            threats = result.threats,
            passedChecks = result.passedChecks,
            durationMillis = currentTimeMillis() - start
        )
    }

    override fun observeThreats(): Flow<Threat> = threatFlow.asSharedFlow()

    override suspend fun deviceFingerprint(): String = fingerprintProvider.fingerprint()
}
