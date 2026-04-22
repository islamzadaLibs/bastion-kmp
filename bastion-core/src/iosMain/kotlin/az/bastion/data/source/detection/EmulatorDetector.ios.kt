package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toKString
import platform.posix.getenv

@OptIn(ExperimentalForeignApi::class)
public actual class EmulatorDetector actual constructor() : ThreatDetector {
    actual override val id: String = "ios.simulator"

    actual override suspend fun detect(): List<Threat> {
        val signals = buildList {
            val simDevice = getenv("SIMULATOR_DEVICE_NAME")?.toKString()
            if (!simDevice.isNullOrEmpty()) add("env:SIMULATOR_DEVICE_NAME=$simDevice")

            val simUdid = getenv("SIMULATOR_UDID")?.toKString()
            if (!simUdid.isNullOrEmpty()) add("env:SIMULATOR_UDID")

            val simRuntime = getenv("SIMULATOR_RUNTIME_VERSION")?.toKString()
            if (!simRuntime.isNullOrEmpty()) add("env:SIMULATOR_RUNTIME_VERSION")

            val simHost = getenv("SIMULATOR_HOST_HOME")?.toKString()
            if (!simHost.isNullOrEmpty()) add("env:SIMULATOR_HOST_HOME")
        }
        return if (signals.isEmpty()) emptyList() else listOf(
            Threat.Runtime.Emulator(
                description = "iOS Simulator detected",
                signals = signals
            )
        )
    }
}
