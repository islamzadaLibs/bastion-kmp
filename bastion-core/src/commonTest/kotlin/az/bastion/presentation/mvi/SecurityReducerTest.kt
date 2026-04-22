package az.bastion.presentation.mvi

import az.bastion.domain.model.SecurityReport
import az.bastion.domain.model.Threat
import az.bastion.domain.model.ThreatLevel
import io.kotest.matchers.shouldBe
import kotlinx.datetime.Clock
import kotlin.test.Test

class SecurityReducerTest {

    private val reducer = SecurityReducer()

    @Test
    fun `AuditStarted sets loading true and clears error`() {
        val initial = SecurityState(errorMessage = "old")
        val next = reducer.reduce(initial, SecurityAction.AuditStarted)
        next.isLoading shouldBe true
        next.errorMessage shouldBe null
    }

    @Test
    fun `AuditCompleted stores report and clears loading`() {
        val report = SecurityReport(
            generatedAt = Clock.System.now(),
            deviceFingerprint = "fp",
            overallLevel = ThreatLevel.LOW,
            threats = emptyList(),
            passedChecks = listOf("root", "hook"),
            durationMillis = 42L
        )
        val next = reducer.reduce(
            SecurityState(isLoading = true),
            SecurityAction.AuditCompleted(report)
        )
        next.isLoading shouldBe false
        next.report shouldBe report
    }

    @Test
    fun `AuditFailed stores error and clears loading`() {
        val next = reducer.reduce(
            SecurityState(isLoading = true),
            SecurityAction.AuditFailed("boom")
        )
        next.isLoading shouldBe false
        next.errorMessage shouldBe "boom"
    }

    @Test
    fun `ThreatObserved appends new threats and dedupes existing ones`() {
        val threat = Threat.Runtime.DebuggerAttached("x")
        val first = reducer.reduce(SecurityState(), SecurityAction.ThreatObserved(threat))
        val second = reducer.reduce(first, SecurityAction.ThreatObserved(threat))
        first.liveThreats.size shouldBe 1
        second.liveThreats.size shouldBe 1
    }

    @Test
    fun `ThreatDismissed adds id to dismissed set`() {
        val next = reducer.reduce(
            SecurityState(),
            SecurityAction.ThreatDismissed("runtime.root")
        )
        next.dismissedThreatIds.contains("runtime.root") shouldBe true
    }
}
