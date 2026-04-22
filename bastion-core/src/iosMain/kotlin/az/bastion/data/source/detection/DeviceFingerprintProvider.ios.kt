package az.bastion.data.source.detection

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.usePinned
import platform.CoreCrypto.CC_SHA256
import platform.CoreCrypto.CC_SHA256_DIGEST_LENGTH
import platform.Foundation.NSBundle
import platform.UIKit.UIDevice

@OptIn(ExperimentalForeignApi::class)
public actual class DeviceFingerprintProvider actual constructor() {
    public actual suspend fun fingerprint(): String {
        val device = UIDevice.currentDevice
        val idfv = device.identifierForVendor?.UUIDString ?: ""
        val bundleId = NSBundle.mainBundle.bundleIdentifier ?: ""
        val raw = listOf(
            idfv,
            device.model,
            device.systemName,
            device.systemVersion,
            bundleId
        ).joinToString("|")
        return sha256Hex(raw.encodeToByteArray())
    }

    private fun sha256Hex(bytes: ByteArray): String = memScoped {
        val digest = allocArray<platform.posix.uint8_tVar>(CC_SHA256_DIGEST_LENGTH)
        bytes.usePinned { pinned ->
            CC_SHA256(pinned.addressOf(0), bytes.size.toUInt(), digest)
        }
        buildString(CC_SHA256_DIGEST_LENGTH * 2) {
            for (i in 0 until CC_SHA256_DIGEST_LENGTH) {
                val byte = digest[i].toInt() and 0xFF
                append(byte.toString(16).padStart(2, '0'))
            }
        }
    }
}
