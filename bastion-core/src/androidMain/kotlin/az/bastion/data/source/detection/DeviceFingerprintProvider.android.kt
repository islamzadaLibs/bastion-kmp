package az.bastion.data.source.detection

import android.os.Build
import android.provider.Settings
import az.bastion.platform.BastionAndroid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest

public actual class DeviceFingerprintProvider actual constructor() {
    public actual suspend fun fingerprint(): String = withContext(Dispatchers.IO) {
        val context = BastionAndroid.requireContext()
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull() ?: ""
        val raw = listOf(
            androidId,
            Build.MANUFACTURER,
            Build.MODEL,
            Build.BRAND,
            Build.DEVICE,
            Build.HARDWARE,
            context.packageName
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256").digest(raw.encodeToByteArray())
        digest.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
    }
}
