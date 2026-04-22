package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toKString
import platform.Foundation.NSProcessInfo
import platform.posix.getenv
import platform.posix.getppid

@OptIn(ExperimentalForeignApi::class)
public actual class DebuggerDetector actual constructor() : ThreatDetector {
    actual override val id: String = "ios.debugger"

    actual override suspend fun detect(): List<Threat> {
        val signals = buildList {
            val parentPid = getppid()
            if (parentPid != 1) add("ppid:$parentPid")
            DEBUGGER_ENV_VARS.forEach { env ->
                val value = getenv(env)?.toKString()
                if (!value.isNullOrEmpty()) add("env:$env")
            }
            val processEnv = NSProcessInfo.processInfo.environment
            DEBUGGER_ENV_VARS.forEach { env ->
                if (processEnv.containsKey(env)) add("proc-env:$env")
            }
        }
        return if (signals.isEmpty()) emptyList() else listOf(
            Threat.Runtime.DebuggerAttached(
                "Debugger indicators: ${signals.joinToString(", ")}"
            )
        )
    }

    private companion object {
        val DEBUGGER_ENV_VARS = listOf(
            "DYLD_INSERT_LIBRARIES",
            "DYLD_PRINT_LIBRARIES",
            "_MSSafeMode",
            "NSZombieEnabled"
        )
    }
}
