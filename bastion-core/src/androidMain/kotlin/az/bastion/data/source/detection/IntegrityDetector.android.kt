package az.bastion.data.source.detection

import android.content.pm.PackageManager
import android.os.Build
import az.bastion.domain.model.Threat
import az.bastion.platform.BastionAndroid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest

public actual class IntegrityDetector actual constructor(
    private val expectedSignatureSha256: String?
) : ThreatDetector {
    actual override val id: String = "android.integrity"

    actual override suspend fun detect(): List<Threat> = withContext(Dispatchers.IO) {
        val context = BastionAndroid.requireContext()
        val pm = context.packageManager
        val pkg = context.packageName
        val findings = mutableListOf<Threat>()

        expectedSignatureSha256?.let { expected ->
            val actual = currentSignatureSha256(pm, pkg)
            if (actual != null && !actual.equals(expected, ignoreCase = true)) {
                findings += Threat.Integrity.SignatureMismatch(
                    description = "APK signature does not match expected fingerprint",
                    expected = expected,
                    actual = actual
                )
            }
        }

        val installer = installerPackage(pm, pkg)
        if (installer !in TRUSTED_INSTALLERS) {
            findings += Threat.Integrity.UnofficialInstaller(
                description = "App installed from untrusted source: ${installer ?: "<unknown>"}",
                installerPackage = installer
            )
        }

        findings
    }

    @Suppress("DEPRECATION")
    private fun currentSignatureSha256(pm: PackageManager, pkg: String): String? = runCatching {
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            info.signingInfo?.let {
                if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory
            } ?: return@runCatching null
        } else {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: return@runCatching null
        }
        val digest = MessageDigest.getInstance("SHA-256")
        sigs.firstOrNull()?.let { digest.digest(it.toByteArray()).toHex() }
    }.getOrNull()

    @Suppress("DEPRECATION")
    private fun installerPackage(pm: PackageManager, pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    private fun ByteArray.toHex(): String =
        joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    private companion object {
        val TRUSTED_INSTALLERS = setOf(
            "com.android.vending",
            "com.google.android.feedback",
            "com.huawei.appmarket",
            "com.sec.android.app.samsungapps"
        )
    }
}
