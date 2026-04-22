package az.bastion.data.source.detection

import android.os.Build
import az.bastion.domain.model.Threat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

public actual class EmulatorDetector actual constructor() : ThreatDetector {
    actual override val id: String = "android.emulator"

    actual override suspend fun detect(): List<Threat> = withContext(Dispatchers.IO) {
        val signals = buildList {
            if (Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.lowercase().contains("vbox") ||
                Build.FINGERPRINT.lowercase().contains("test-keys")) add("fingerprint")
            if (Build.MODEL.contains("google_sdk", ignoreCase = true) ||
                Build.MODEL.contains("Emulator") ||
                Build.MODEL.contains("Android SDK built for")) add("model")
            if (Build.MANUFACTURER.equals("Genymotion", ignoreCase = true)) add("manufacturer")
            if (Build.HARDWARE == "goldfish" || Build.HARDWARE == "ranchu") add("hardware")
            if (Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic")) add("brand+device")
            if (Build.PRODUCT == "sdk_google" || Build.PRODUCT == "google_sdk" ||
                Build.PRODUCT == "sdk" || Build.PRODUCT == "sdk_x86" ||
                Build.PRODUCT == "vbox86p") add("product")
            if (EMULATOR_FILES.any { File(it).exists() }) add("qemu-files")
        }
        if (signals.isEmpty()) emptyList() else listOf(
            Threat.Runtime.Emulator(
                description = "${signals.size} emulator signal(s) detected",
                signals = signals
            )
        )
    }

    private companion object {
        val EMULATOR_FILES = listOf(
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/sys/qemu_trace",
            "/system/bin/qemu-props"
        )
    }
}
