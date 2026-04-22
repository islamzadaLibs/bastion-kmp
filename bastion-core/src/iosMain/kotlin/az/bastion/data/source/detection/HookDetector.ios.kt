package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toKString
import platform.Foundation.NSBundle
import platform.Foundation.NSFileManager
import platform.posix.getenv

@OptIn(ExperimentalForeignApi::class)
public actual class HookDetector actual constructor() : ThreatDetector {
    actual override val id: String = "ios.hook"

    actual override suspend fun detect(): List<Threat> {
        val findings = mutableListOf<Threat>()
        detectDyldInjection()?.let(findings::add)
        detectFridaArtifacts()?.let(findings::add)
        detectSubstrate()?.let(findings::add)
        return findings
    }

    private fun detectDyldInjection(): Threat? {
        val inserted = getenv("DYLD_INSERT_LIBRARIES")?.toKString()
        return if (!inserted.isNullOrEmpty()) {
            Threat.Runtime.HookFramework(
                description = "DYLD_INSERT_LIBRARIES is set: $inserted",
                framework = "DYLD"
            )
        } else null
    }

    private fun detectFridaArtifacts(): Threat? {
        val fm = NSFileManager.defaultManager
        val hits = FRIDA_PATHS.filter { fm.fileExistsAtPath(it) }
        val bundlePaths = loadedBundlePaths()
        val fridaInBundles = bundlePaths.any { path ->
            FRIDA_SIGNATURES.any { sig -> path.contains(sig, ignoreCase = true) }
        }
        return if (hits.isNotEmpty() || fridaInBundles) {
            Threat.Runtime.HookFramework(
                description = "Frida indicators: ${hits + if (fridaInBundles) listOf("loaded-bundle") else emptyList()}",
                framework = "Frida"
            )
        } else null
    }

    private fun detectSubstrate(): Threat? {
        val bundlePaths = loadedBundlePaths()
        val substrateLoaded = bundlePaths.any { path ->
            SUBSTRATE_SIGNATURES.any { sig -> path.contains(sig, ignoreCase = true) }
        }
        return if (substrateLoaded) {
            Threat.Runtime.HookFramework(
                description = "MobileSubstrate / Cycript signature in loaded bundles",
                framework = "MobileSubstrate"
            )
        } else null
    }

    private fun loadedBundlePaths(): List<String> = runCatching {
        NSBundle.allFrameworks.mapNotNull { (it as? NSBundle)?.bundlePath } +
            NSBundle.allBundles.mapNotNull { (it as? NSBundle)?.bundlePath }
    }.getOrElse { emptyList() }

    private companion object {
        val FRIDA_PATHS = listOf(
            "/usr/sbin/frida-server",
            "/usr/bin/frida-server"
        )
        val FRIDA_SIGNATURES = listOf("frida", "FridaGadget")
        val SUBSTRATE_SIGNATURES = listOf(
            "MobileSubstrate",
            "CydiaSubstrate",
            "SubstrateLoader",
            "cycript"
        )
    }
}
