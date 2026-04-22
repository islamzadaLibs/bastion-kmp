package az.bastion.data.source.detection

import az.bastion.domain.model.Threat
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSBundle
import platform.Foundation.NSFileManager

@OptIn(ExperimentalForeignApi::class)
public actual class IntegrityDetector actual constructor(
    @Suppress("UNUSED_PARAMETER") expectedSignatureSha256: String?
) : ThreatDetector {
    actual override val id: String = "ios.integrity"

    actual override suspend fun detect(): List<Threat> {
        val findings = mutableListOf<Threat>()
        val bundle = NSBundle.mainBundle
        val fm = NSFileManager.defaultManager

        val provisionPath = bundle.pathForResource("embedded", ofType = "mobileprovision")
        val hasEmbeddedProvisioning = provisionPath != null && fm.fileExistsAtPath(provisionPath)
        val isAppStoreBuild = !hasEmbeddedProvisioning

        if (!isAppStoreBuild) {
            findings += Threat.Integrity.UnofficialInstaller(
                description = "Build contains embedded.mobileprovision (non-AppStore distribution)",
                installerPackage = null
            )
        }

        val bundleId = bundle.bundleIdentifier
        if (bundleId.isNullOrBlank()) {
            findings += Threat.Integrity.RepackageSuspected(
                description = "Bundle identifier is missing or blank"
            )
        }

        return findings
    }
}
