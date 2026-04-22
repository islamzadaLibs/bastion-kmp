package az.bastion.domain.model

public sealed class BastionError(
    message: String,
    cause: Throwable? = null
) : Throwable(message, cause) {

    public class DetectionFailed(
        detector: String,
        cause: Throwable? = null
    ) : BastionError("Detection failed for $detector", cause)

    public class CryptoFailure(
        operation: String,
        cause: Throwable? = null
    ) : BastionError("Crypto operation failed: $operation", cause)

    public class KeyNotFound(alias: String) :
        BastionError("Key with alias '$alias' not found in keystore")

    public class UserAuthenticationRequired(alias: String) :
        BastionError("User authentication required to access key '$alias'")

    public class IntegrityViolation(reason: String) :
        BastionError("Integrity violation: $reason")

    public class Unsupported(feature: String) :
        BastionError("Feature not supported on this platform: $feature")

    public class ConfigurationError(reason: String) :
        BastionError("Configuration error: $reason")
}
