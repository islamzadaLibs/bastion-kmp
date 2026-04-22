package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSFileManager
import platform.Foundation.NSURL
import platform.UIKit.UIApplication

@OptIn(ExperimentalForeignApi::class)
public actual class RootDetector actual constructor() : ThreatDetector {
    actual override val id: String = "ios.jailbreak"

    actual override suspend fun detect(): List<Threat> {
        val evidence = buildList {
            val fm = NSFileManager.defaultManager
            JAILBREAK_PATHS.forEach { path ->
                if (fm.fileExistsAtPath(path)) add("path:$path")
            }
            JAILBREAK_URL_SCHEMES.forEach { scheme ->
                NSURL.URLWithString(scheme)?.let { url ->
                    if (UIApplication.sharedApplication.canOpenURL(url)) add("scheme:$scheme")
                }
            }
            if (canWriteOutsideSandbox(fm)) add("sandbox:writable-outside")
        }
        return if (evidence.isEmpty()) emptyList() else listOf(
            Threat.Runtime.Jailbroken(
                description = "Device shows ${evidence.size} jailbreak indicator(s)",
                evidence = evidence
            )
        )
    }

    private fun canWriteOutsideSandbox(fm: NSFileManager): Boolean {
        val path = "/private/bastion_jailbreak_test.txt"
        return runCatching {
            val data = "test".encodeToByteArray()
            fm.createFileAtPath(path, contents = null, attributes = null).also {
                if (it) fm.removeItemAtPath(path, null)
            }
        }.getOrElse { false }
    }

    private companion object {
        val JAILBREAK_PATHS = listOf(
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/usr/libexec/sftp-server",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt",
            "/private/var/lib/cydia",
            "/private/var/mobile/Library/SBSettings/Themes",
            "/bin/bash",
            "/usr/bin/ssh",
            "/Library/MobileSubstrate/DynamicLibraries/Veency.plist",
            "/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist"
        )
        val JAILBREAK_URL_SCHEMES = listOf(
            "cydia://package/com.example.package",
            "sileo://",
            "zbra://",
            "filza://",
            "undecimus://"
        )
    }
}
