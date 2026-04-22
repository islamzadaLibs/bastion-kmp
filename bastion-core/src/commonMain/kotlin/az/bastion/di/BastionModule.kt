package az.bastion.di

import az.bastion.core.Bastion
import az.bastion.core.BastionConfig
import az.bastion.data.repository.CryptoRepositoryImpl
import az.bastion.data.repository.ThreatRepositoryImpl
import az.bastion.data.source.crypto.CryptoEngine
import az.bastion.data.source.detection.DebuggerDetector
import az.bastion.data.source.detection.DetectionOrchestrator
import az.bastion.data.source.detection.DeviceFingerprintProvider
import az.bastion.data.source.detection.EmulatorDetector
import az.bastion.data.source.detection.HookDetector
import az.bastion.data.source.detection.IntegrityDetector
import az.bastion.data.source.detection.RootDetector
import az.bastion.data.source.detection.ThreatDetector
import az.bastion.domain.repository.CryptoRepository
import az.bastion.domain.repository.ThreatRepository
import az.bastion.domain.usecase.DecryptPayloadUseCase
import az.bastion.domain.usecase.DeriveKeyFromPasswordUseCase
import az.bastion.domain.usecase.EncryptPayloadUseCase
import az.bastion.domain.usecase.ObserveThreatsUseCase
import az.bastion.domain.usecase.RunSecurityAuditUseCase
import az.bastion.presentation.mvi.SecurityReducer
import az.bastion.presentation.mvi.SecurityViewModel
import az.bastion.util.BastionLogger
import az.bastion.util.DefaultDispatcherProvider
import az.bastion.util.DispatcherProvider
import org.koin.core.module.Module
import org.koin.dsl.module

public fun bastionModule(config: BastionConfig): Module = module {
    single { config }
    single<BastionLogger> { config.logger }
    single<DispatcherProvider> { DefaultDispatcherProvider() }

    single { DeviceFingerprintProvider() }
    single { RootDetector() }
    single { DebuggerDetector() }
    single { HookDetector() }
    single { EmulatorDetector() }
    single { IntegrityDetector(config.expectedSignatureSha256) }

    single<List<ThreatDetector>> {
        buildList {
            if (config.enableRootDetection) add(get<RootDetector>())
            if (config.enableDebuggerDetection) add(get<DebuggerDetector>())
            if (config.enableHookDetection) add(get<HookDetector>())
            if (config.enableEmulatorDetection) add(get<EmulatorDetector>())
            if (config.enableIntegrityCheck) add(get<IntegrityDetector>())
        }
    }

    single { DetectionOrchestrator(get(), get()) }
    single { CryptoEngine() }

    single<ThreatRepository> { ThreatRepositoryImpl(get(), get()) }
    single<CryptoRepository> { CryptoRepositoryImpl(get()) }

    factory { RunSecurityAuditUseCase(get(), get()) }
    factory { ObserveThreatsUseCase(get()) }
    factory { EncryptPayloadUseCase(get(), get()) }
    factory { DecryptPayloadUseCase(get(), get()) }
    factory { DeriveKeyFromPasswordUseCase(get(), get()) }

    factory { SecurityReducer() }
    factory { SecurityViewModel(get(), get(), get(), get()) }

    single {
        Bastion(
            config = config,
            runAuditUseCase = get(),
            observeThreatsUseCase = get(),
            encryptUseCase = get(),
            decryptUseCase = get(),
            deriveKeyUseCase = get(),
            viewModelFactory = { get() }
        )
    }
}
