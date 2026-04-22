package az.bastion.domain.model

public data class EncryptedPayload(
    val ciphertext: ByteArray,
    val iv: ByteArray,
    val tag: ByteArray,
    val keyAlias: String,
    val algorithm: String = "AES-256-GCM"
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedPayload) return false
        return ciphertext.contentEquals(other.ciphertext) &&
            iv.contentEquals(other.iv) &&
            tag.contentEquals(other.tag) &&
            keyAlias == other.keyAlias &&
            algorithm == other.algorithm
    }

    override fun hashCode(): Int {
        var result = ciphertext.contentHashCode()
        result = 31 * result + iv.contentHashCode()
        result = 31 * result + tag.contentHashCode()
        result = 31 * result + keyAlias.hashCode()
        result = 31 * result + algorithm.hashCode()
        return result
    }
}

public data class KeySpec(
    val alias: String,
    val requireUserAuthentication: Boolean = false,
    val requireStrongBox: Boolean = true,
    val validityDurationSeconds: Int = -1
)
