# Bastion-KMP

**Production-grade mobile security SDK for banking and fintech applications.**
Kotlin Multiplatform. Single codebase. Android and iOS.

Bastion detects runtime attacks (root / jailbreak, debuggers, hook frameworks, emulators, repackaging), provides hardware-backed cryptography (Android Keystore with StrongBox, iOS Keychain), and exposes a clean MVI-ready API built on Clean Architecture and SOLID principles.

---

## Why this SDK exists

Banking apps are a high-value target. Most client-side defences found in production apps are ad-hoc, single-signal, and trivial to bypass. Bastion takes a defence-in-depth approach:

- **Multi-signal detection** — no single check is considered authoritative. Root detection combines `test-keys`, SU binaries, root apps, `getprop ro.debuggable`, mount table inspection, and Magisk artefacts. Hook detection combines `/proc/self/maps`, default Frida ports, package signatures, and stack-trace heuristics.
- **Hardware-backed keys by default** — AES-256 keys are generated inside `AndroidKeyStore` with `StrongBox` when available (falling back gracefully on older devices). On iOS keys are stored in the Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
- **AEAD for all symmetric encryption** — AES-256-GCM on Android, AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) on iOS.
- **OWASP-compliant PBKDF2** — 310 000 iterations minimum, SHA-256, 16-byte salt floor, enforced in the use case.
- **Constant-time comparisons** for MAC verification.
- **Fail-closed orchestration** — if any detector throws, the app-level policy can treat the audit as a failure instead of silently passing.

---

## Architecture

Clean Architecture + MVI, structured as follows:

```
bastion-core
├── commonMain
│   ├── core/           Bastion facade + DSL configuration
│   ├── domain/
│   │   ├── model/      Threat, ThreatLevel, SecurityReport, EncryptedPayload, BastionError
│   │   ├── repository/ ThreatRepository, CryptoRepository (interfaces)
│   │   └── usecase/    RunSecurityAudit, Encrypt, Decrypt, DeriveKey, ObserveThreats
│   ├── data/
│   │   ├── repository/ ThreatRepositoryImpl, CryptoRepositoryImpl
│   │   └── source/
│   │       ├── detection/ ThreatDetector contract, expect RootDetector / DebuggerDetector /
│   │       │               HookDetector / EmulatorDetector / IntegrityDetector,
│   │       │               DetectionOrchestrator (concurrent fan-out)
│   │       └── crypto/    expect CryptoEngine
│   ├── presentation/mvi/  SecurityIntent, SecurityState, SecurityEffect,
│   │                       SecurityAction, SecurityReducer, MviViewModel, SecurityViewModel
│   ├── util/              BastionResult, DispatcherProvider, BastionLogger
│   └── di/                Koin module
├── androidMain            actual implementations + Android platform code
└── iosMain                actual implementations + iOS platform code
```

### Layer responsibilities

- **domain** is pure Kotlin. No coroutines in models, no platform dependencies, no Android / iOS types. Pure business vocabulary.
- **data** holds implementations of domain repositories. Detectors and crypto engines live here, declared as `expect` and implemented per-platform.
- **presentation** is the MVI layer. `SecurityViewModel` is common code; the only platform concern is how you observe `state` and `effects` (Jetpack Compose, SwiftUI Combine, Android XML, UIKit — all work).
- **util** provides cross-cutting concerns. `BastionResult<T>` is the explicit success/failure wrapper. `DispatcherProvider` keeps coroutines testable.
- **di** exposes `bastionModule(config)`, a Koin module.

### MVI contract

```
SecurityIntent  →  SecurityViewModel  →  SecurityAction  →  SecurityReducer  →  SecurityState
                                     ↘
                                      SecurityEffect (one-shot)
```

- `Intent` is the user/system request (`RunAudit`, `Refresh`, `DismissThreat`, `ClearError`).
- `State` is immutable and derived. `visibleThreats`, `overallLevel`, and `isBlocking` are computed properties.
- `Effect` is a one-time signal (`BlockApp`, `ShowWarning`, `ReportReady`) emitted through a `Channel` so UI cannot lose or duplicate it.
- `Reducer` is pure: `(State, Action) -> State`, fully testable without coroutines.

---

## Feature matrix

| Capability                              | Android                                                    | iOS                                             |
| --------------------------------------- | ---------------------------------------------------------- | ----------------------------------------------- |
| Root / Jailbreak detection              | test-keys, SU paths, root apps, `getprop`, mount, Magisk   | Cydia/Sileo/Zebra paths, URL schemes, sandbox write |
| Debugger detection                      | `Debug.isDebuggerConnected`, `waitingForDebugger`, TracerPid | `DYLD_INSERT_LIBRARIES`, process env, parent PID |
| Hook framework detection                | Frida (maps + port scan + files), Xposed, Substrate       | DYLD injection, Frida artefacts, MobileSubstrate bundles |
| Emulator / Simulator detection          | `Build.FINGERPRINT`, QEMU files, generic brand/product     | `SIMULATOR_*` env vars                          |
| Integrity (signature + source)          | APK SHA-256 signature, installing package                  | embedded.mobileprovision, bundle identifier     |
| Device fingerprint                      | SHA-256 of `ANDROID_ID` + build info + package             | SHA-256 of IDFV + device + bundle ID            |
| Symmetric encryption                    | AES-256-GCM, AndroidKeyStore, StrongBox when available    | AES-256-CBC + HMAC-SHA256, Keychain             |
| Key derivation                          | PBKDF2-HMAC-SHA256 (JCA)                                   | PBKDF2-HMAC-SHA256 (CommonCrypto)               |
| Secure random                           | `SecureRandom`                                             | `SecRandomCopyBytes`                            |

---

## Getting started

### Gradle

Root `settings.gradle.kts` already wires the module. From your app module:

```kotlin
dependencies {
    implementation(project(":bastion-core"))
}
```

### Android bootstrap

```kotlin
class BankApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        BastionAndroid.init(this)

        val config = bastionConfig {
            enableRootDetection = true
            enableDebuggerDetection = true
            enableHookDetection = true
            enableEmulatorDetection = true
            enableIntegrityCheck = true
            expectedSignatureSha256 = BuildConfig.RELEASE_APK_SHA256
            failClosedOnError = true
        }

        startKoin {
            androidContext(this@BankApplication)
            modules(bastionModule(config))
        }
    }
}
```

### iOS bootstrap

```swift
let config = BastionConfigCompanion.shared.default()
let module = BastionModuleKt.bastionModule(config: config)
let koin = KoinApplicationKt.koinApplication { $0.modules(module: module) }.start()
let bastion = koin.koin.get(clazz: Bastion.self) as! Bastion
```

### Running an audit

```kotlin
when (val result = bastion.audit()) {
    is BastionResult.Success -> {
        val report = result.value
        if (report.isBlocking) blockUser(report)
        else if (!report.isSafe) warnUser(report)
    }
    is BastionResult.Failure -> logAndFailClosed(result.error)
}
```

### Encrypting a token

```kotlin
val token = "user-session-token".encodeToByteArray()
val encrypted = bastion.encrypt(
    plaintext = token,
    keyAlias = "session.key.v1",
    associatedData = "user:42".encodeToByteArray(),
    keySpec = KeySpec(
        alias = "session.key.v1",
        requireUserAuthentication = true,
        requireStrongBox = true,
        validityDurationSeconds = 60
    )
).getOrThrow()
```

### Observing threats from UI

```kotlin
val vm = bastion.securityViewModel()
vm.state.collect { render(it) }
vm.effects.collect { effect -> when (effect) {
    is SecurityEffect.BlockApp -> showBlockingScreen(effect.reason)
    is SecurityEffect.ShowWarning -> showSnackbar(effect.message)
    is SecurityEffect.ReportReady -> { /* no-op */ }
}}
vm.handle(SecurityIntent.RunAudit)
```

---

## Design decisions worth defending in review

1. **No reflection, no code generation in the hot path.** Every detector is a plain class implementing `ThreatDetector`. Adding a new signal is a one-file change plus a single line in `bastionModule`.
2. **`expect class` over `expect fun`.** Detectors are stateful (they may cache evidence between runs, hold reusable hashers, etc.), so a class is the right abstraction and keeps per-platform behaviour localised.
3. **`BastionResult<T>` instead of exceptions at the API boundary.** Exceptions still flow internally where they're natural (JCA, CoreCrypto), but the public contract forces callers to handle failures explicitly — critical for security code.
4. **`DetectionOrchestrator` fans out with `async { }` + `awaitAll()`.** Detectors run concurrently but the caller waits for all of them; a single slow detector cannot silently starve the audit.
5. **StrongBox is preferred but not required.** The Android `CryptoEngine` attempts `setIsStrongBoxBacked(true)` and falls back to the regular TEE on failure. Both paths still produce hardware-backed keys.
6. **Encrypt-then-MAC on iOS, not GCM.** Kotlin/Native's `CCCryptorGCM` cinterop signature is unstable across targets; AES-256-CBC + HMAC-SHA256 with constant-time comparison is an equally strong AEAD construction with fully stable bindings.
7. **OWASP-enforced PBKDF2 parameters.** `DeriveKeyFromPasswordUseCase` rejects iterations below 100 000 or salt shorter than 16 bytes at the use-case layer — policy stays in the domain, not in UI code.
8. **`failClosedOnError` is opt-in but recommended.** Any defender will tell you silently passing a failing detector is worse than failing the audit.

---

## Testing

- `commonTest` ships Kotest assertions and Turbine for Flow testing.
- `SecurityReducerTest` proves each `Action` produces the correct state transition in isolation.
- `BastionResultTest` proves the functional combinators (`map`, `flatMap`, `runBastionCatching`) behave correctly.
- Platform-specific detectors are intentionally not unit-tested against real malicious environments; they are verified on physical devices and rooted test rigs, and their contracts are exercised through integration tests in the sample app.

---

## Module layout

| Path                                       | Purpose                                              |
| ------------------------------------------ | ---------------------------------------------------- |
| `bastion-core/src/commonMain`              | Architecture, MVI, domain, expect declarations       |
| `bastion-core/src/commonTest`              | Pure-Kotlin unit tests                               |
| `bastion-core/src/androidMain`             | Android actual implementations                        |
| `bastion-core/src/iosMain`                 | iOS actual implementations                            |
| `sample/BankApplication.kt`                | Example Android Application class wiring Bastion     |
| `sample/AppDelegate.swift`                 | Example iOS AppDelegate wiring Bastion via Koin      |
| `gradle/libs.versions.toml`                | Version catalog                                      |

---

## Minimum requirements

- Kotlin 2.1.0
- Android Gradle Plugin 8.7+
- `minSdk` 24 (Android 7.0), `targetSdk` 35
- iOS 13+
- JVM 17 toolchain

---

## Roadmap / what a bank would ask for next

- Dynamic certificate pinning with rotation (`NetworkSecurityConfig` on Android, `URLSessionDelegate` bridge on iOS).
- Device attestation (Play Integrity API, DeviceCheck / App Attest).
- Behavioural biometrics SDK module (`bastion-biometrics`) — typing cadence, touch pressure, tilt.
- Post-quantum wrapper (`bastion-pq`) with CRYSTALS-Kyber + Dilithium for long-term secrets.
- `bastion-network` module with `OkHttp`/`Ktor` interceptors that enforce pinning and refuse traffic if the audit is blocking.

---

## License

Copyright 2026. All rights reserved.
