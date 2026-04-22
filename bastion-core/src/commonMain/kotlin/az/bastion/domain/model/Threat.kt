package az.bastion.domain.model

public sealed class Threat {
    public abstract val id: String
    public abstract val level: ThreatLevel
    public abstract val description: String

    public sealed class Runtime : Threat() {
        public data class Rooted(
            override val description: String,
            val evidence: List<String>
        ) : Runtime() {
            override val id: String = "runtime.root"
            override val level: ThreatLevel = ThreatLevel.CRITICAL
        }

        public data class Jailbroken(
            override val description: String,
            val evidence: List<String>
        ) : Runtime() {
            override val id: String = "runtime.jailbreak"
            override val level: ThreatLevel = ThreatLevel.CRITICAL
        }

        public data class DebuggerAttached(
            override val description: String
        ) : Runtime() {
            override val id: String = "runtime.debugger"
            override val level: ThreatLevel = ThreatLevel.HIGH
        }

        public data class HookFramework(
            override val description: String,
            val framework: String
        ) : Runtime() {
            override val id: String = "runtime.hook"
            override val level: ThreatLevel = ThreatLevel.CRITICAL
        }

        public data class Emulator(
            override val description: String,
            val signals: List<String>
        ) : Runtime() {
            override val id: String = "runtime.emulator"
            override val level: ThreatLevel = ThreatLevel.MEDIUM
        }
    }

    public sealed class Integrity : Threat() {
        public data class SignatureMismatch(
            override val description: String,
            val expected: String,
            val actual: String
        ) : Integrity() {
            override val id: String = "integrity.signature"
            override val level: ThreatLevel = ThreatLevel.CRITICAL
        }

        public data class UnofficialInstaller(
            override val description: String,
            val installerPackage: String?
        ) : Integrity() {
            override val id: String = "integrity.installer"
            override val level: ThreatLevel = ThreatLevel.MEDIUM
        }

        public data class RepackageSuspected(
            override val description: String
        ) : Integrity() {
            override val id: String = "integrity.repackage"
            override val level: ThreatLevel = ThreatLevel.HIGH
        }
    }

    public sealed class Network : Threat() {
        public data class ProxyDetected(
            override val description: String,
            val host: String?
        ) : Network() {
            override val id: String = "network.proxy"
            override val level: ThreatLevel = ThreatLevel.MEDIUM
        }

        public data class VpnDetected(
            override val description: String
        ) : Network() {
            override val id: String = "network.vpn"
            override val level: ThreatLevel = ThreatLevel.LOW
        }

        public data class PinningFailure(
            override val description: String,
            val host: String
        ) : Network() {
            override val id: String = "network.pinning"
            override val level: ThreatLevel = ThreatLevel.CRITICAL
        }
    }

    public sealed class Environment : Threat() {
        public data class ScreenRecording(
            override val description: String
        ) : Environment() {
            override val id: String = "env.screen_recording"
            override val level: ThreatLevel = ThreatLevel.HIGH
        }

        public data class ExternalKeyboard(
            override val description: String
        ) : Environment() {
            override val id: String = "env.keyboard"
            override val level: ThreatLevel = ThreatLevel.LOW
        }

        public data class MockLocation(
            override val description: String
        ) : Environment() {
            override val id: String = "env.mock_location"
            override val level: ThreatLevel = ThreatLevel.MEDIUM
        }
    }
}
