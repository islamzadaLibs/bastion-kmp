package az.bastion.data.source.crypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionaryRef
import platform.CoreFoundation.CFMutableDictionaryRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.dataWithBytes
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.errSecItemNotFound
import platform.Security.errSecSuccess
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecMatchLimit
import platform.Security.kSecMatchLimitOne
import platform.Security.kSecReturnData
import platform.Security.kSecValueData

@OptIn(ExperimentalForeignApi::class)
internal class KeychainStore(
    private val service: String = "az.bastion.keys"
) {

    fun store(alias: String, data: ByteArray) {
        delete(alias)
        val nsData = byteArrayToNSData(data)
        val query = baseQuery(alias)
        CFDictionaryAddValue(query, kSecValueData, CFBridgingRetain(nsData))
        val status = SecItemAdd(query, null)
        if (status != errSecSuccess) {
            throw IllegalStateException("Keychain SecItemAdd failed: $status")
        }
    }

    fun load(alias: String): ByteArray? = memScoped {
        val query = baseQuery(alias)
        CFDictionaryAddValue(query, kSecReturnData, kCFBooleanTrue)
        CFDictionaryAddValue(query, kSecMatchLimit, kSecMatchLimitOne)
        val resultRef = alloc<CFTypeRefVar>()
        val status = SecItemCopyMatching(query, resultRef.ptr)
        when (status) {
            errSecSuccess -> {
                val nsData = CFBridgingRelease(resultRef.value) as? NSData
                nsData?.let { nsDataToByteArray(it) }
            }
            errSecItemNotFound -> null
            else -> throw IllegalStateException("Keychain SecItemCopyMatching failed: $status")
        }
    }

    fun exists(alias: String): Boolean = load(alias) != null

    fun delete(alias: String) {
        val query = baseQuery(alias)
        SecItemDelete(query)
    }

    private fun baseQuery(alias: String): CFMutableDictionaryRef {
        val dict = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            0,
            kCFTypeDictionaryKeyCallBacks.ptr,
            kCFTypeDictionaryValueCallBacks.ptr
        ) ?: throw IllegalStateException("Failed to create CFDictionary")
        CFDictionaryAddValue(dict, kSecClass, kSecClassGenericPassword)
        CFDictionaryAddValue(dict, kSecAttrService, CFBridgingRetain(service))
        CFDictionaryAddValue(dict, kSecAttrAccount, CFBridgingRetain(alias))
        CFDictionaryAddValue(
            dict,
            kSecAttrAccessible,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        )
        return dict
    }

    private fun byteArrayToNSData(bytes: ByteArray): NSData = bytes.usePinned { pinned ->
        NSData.dataWithBytes(pinned.addressOf(0), bytes.size.toULong())
    }

    private fun nsDataToByteArray(nsData: NSData): ByteArray {
        val len = nsData.length.toInt()
        if (len == 0) return ByteArray(0)
        val out = ByteArray(len)
        out.usePinned { pinned ->
            platform.posix.memcpy(pinned.addressOf(0), nsData.bytes, len.toULong())
        }
        return out
    }
}
