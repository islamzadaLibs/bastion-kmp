package az.bastion.sample

import android.app.Application
import az.bastion.core.Bastion
import az.bastion.core.bastionConfig
import az.bastion.di.bastionModule
import az.bastion.platform.BastionAndroid
import az.bastion.presentation.mvi.SecurityEffect
import az.bastion.presentation.mvi.SecurityIntent
import az.bastion.util.BastionLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import org.koin.android.ext.android.get
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.startKoin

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
            expectedSignatureSha256 = "YOUR_RELEASE_SHA256_HERE"
            failClosedOnError = true
            logger = object : BastionLogger {
                override fun debug(tag: String, message: String) {}
                override fun info(tag: String, message: String) {
                    android.util.Log.i(tag, message)
                }
                override fun warn(tag: String, message: String, cause: Throwable?) {
                    android.util.Log.w(tag, message, cause)
                }
                override fun error(tag: String, message: String, cause: Throwable?) {
                    android.util.Log.e(tag, message, cause)
                }
            }
        }

        startKoin {
            androidContext(this@BankApplication)
            modules(bastionModule(config))
        }

        bootstrapSecurity()
    }

    private fun bootstrapSecurity() {
        val bastion = get<Bastion>()
        val vm = bastion.securityViewModel()
        val scope = CoroutineScope(Dispatchers.Main)

        vm.effects
            .onEach { effect ->
                when (effect) {
                    is SecurityEffect.BlockApp -> {
                        android.util.Log.e("Bastion", "BLOCKED: ${effect.reason}")
                    }
                    is SecurityEffect.ShowWarning -> {
                        android.util.Log.w("Bastion", effect.message)
                    }
                    is SecurityEffect.ReportReady -> Unit
                }
            }
            .launchIn(scope)

        vm.handle(SecurityIntent.RunAudit)
    }
}
