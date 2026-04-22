package az.bastion.core

import az.bastion.util.BastionLogger
import az.bastion.util.NoOpLogger

public class BastionConfig private constructor(
    public val enableRootDetection: Boolean,
    public val enableDebuggerDetection: Boolean,
    public val enableHookDetection: Boolean,
    public val enableEmulatorDetection: Boolean,
    public val enableIntegrityCheck: Boolean,
    public val expectedSignatureSha256: String?,
    public val blockingThresholdWeight: Int,
    public val logger: BastionLogger,
    public val failClosedOnError: Boolean
) {
    public class Builder {
        public var enableRootDetection: Boolean = true
        public var enableDebuggerDetection: Boolean = true
        public var enableHookDetection: Boolean = true
        public var enableEmulatorDetection: Boolean = true
        public var enableIntegrityCheck: Boolean = true
        public var expectedSignatureSha256: String? = null
        public var blockingThresholdWeight: Int = 3
        public var logger: BastionLogger = NoOpLogger
        public var failClosedOnError: Boolean = true

        public fun build(): BastionConfig = BastionConfig(
            enableRootDetection,
            enableDebuggerDetection,
            enableHookDetection,
            enableEmulatorDetection,
            enableIntegrityCheck,
            expectedSignatureSha256,
            blockingThresholdWeight,
            logger,
            failClosedOnError
        )
    }

    public companion object {
        public fun default(): BastionConfig = Builder().build()
    }
}

public fun bastionConfig(block: BastionConfig.Builder.() -> Unit): BastionConfig =
    BastionConfig.Builder().apply(block).build()
