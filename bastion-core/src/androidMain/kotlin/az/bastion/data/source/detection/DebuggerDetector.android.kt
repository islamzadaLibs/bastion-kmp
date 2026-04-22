package az.bastion.data.source.detection

import android.os.Debug
import az.bastion.domain.model.Threat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

public actual class DebuggerDetector actual constructor() : ThreatDetector {
    actual override val id: String = "android.debugger"

    actual override suspend fun detect(): List<Threat> = withContext(Dispatchers.IO) {
        when {
            Debug.isDebuggerConnected() ->
                listOf(Threat.Runtime.DebuggerAttached("JDWP debugger connected"))
            Debug.waitingForDebugger() ->
                listOf(Threat.Runtime.DebuggerAttached("Process is waiting for debugger"))
            tracerPidNonZero() ->
                listOf(Threat.Runtime.DebuggerAttached("TracerPid is non-zero in /proc/self/status"))
            else -> emptyList()
        }
    }

    private fun tracerPidNonZero(): Boolean = runCatching {
        File("/proc/self/status").useLines { lines ->
            lines.firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')
                ?.trim()
                ?.toIntOrNull()
                ?.let { it != 0 } ?: false
        }
    }.getOrElse { false }
}
