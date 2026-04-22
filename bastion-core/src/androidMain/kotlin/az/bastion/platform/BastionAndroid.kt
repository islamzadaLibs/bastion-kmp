package az.bastion.platform

import android.annotation.SuppressLint
import android.content.Context
import az.bastion.domain.model.BastionError

@SuppressLint("StaticFieldLeak")
public object BastionAndroid {
    private var appContext: Context? = null

    public fun init(context: Context) {
        appContext = context.applicationContext
    }

    internal fun requireContext(): Context = appContext
        ?: throw BastionError.ConfigurationError(
            "BastionAndroid.init(context) must be called before using the SDK on Android"
        )
}
