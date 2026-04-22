package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import az.bastion.platform.BastionAndroid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.Socket

public actual class HookDetector actual constructor() : ThreatDetector {
    actual override val id: String = "android.hook"

    actual override suspend fun detect(): List<Threat> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<Threat>()
        detectFrida()?.let(findings::add)
        detectXposed()?.let(findings::add)
        detectSubstrate()?.let(findings::add)
        findings
    }

    private fun detectFrida(): Threat? {
        val maps = readProcMaps()
        val fridaInMaps = FRIDA_LIBS.any { needle -> maps.contains(needle) }
        val fridaPort = FRIDA_PORTS.any { isPortOpen(it) }
        val fridaFiles = FRIDA_FILES.any { File(it).exists() }
        return if (fridaInMaps || fridaPort || fridaFiles) {
            Threat.Runtime.HookFramework(
                description = buildString {
                    append("Frida indicators: ")
                    if (fridaInMaps) append("lib-in-maps ")
                    if (fridaPort) append("default-port-open ")
                    if (fridaFiles) append("files-present")
                }.trim(),
                framework = "Frida"
            )
        } else null
    }

    private fun detectXposed(): Threat? {
        val pm = runCatching { BastionAndroid.requireContext().packageManager }.getOrNull()
            ?: return null
        val installed = XPOSED_PACKAGES.any { pkg ->
            runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess
        }
        val stackHasXposed = runCatching {
            Throwable().stackTrace.any { it.className.contains("de.robv.android.xposed") }
        }.getOrElse { false }
        return if (installed || stackHasXposed) {
            Threat.Runtime.HookFramework(
                description = "Xposed framework detected",
                framework = "Xposed"
            )
        } else null
    }

    private fun detectSubstrate(): Threat? {
        val maps = readProcMaps()
        return if (SUBSTRATE_LIBS.any { maps.contains(it) }) {
            Threat.Runtime.HookFramework(
                description = "Substrate library mapped in process",
                framework = "CydiaSubstrate"
            )
        } else null
    }

    private fun readProcMaps(): String = runCatching {
        File("/proc/self/maps").readText()
    }.getOrElse { "" }

    private fun isPortOpen(port: Int): Boolean = runCatching {
        Socket("127.0.0.1", port).use { true }
    }.getOrElse { false }

    private companion object {
        val FRIDA_LIBS = listOf("frida-agent", "frida-gadget", "gum-js-loop")
        val FRIDA_PORTS = listOf(27042, 27043)
        val FRIDA_FILES = listOf("/data/local/tmp/frida-server", "/data/local/tmp/re.frida.server")
        val XPOSED_PACKAGES = listOf(
            "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager",
            "io.github.lsposed.manager"
        )
        val SUBSTRATE_LIBS = listOf("libsubstrate.so", "substrate")
    }
}
