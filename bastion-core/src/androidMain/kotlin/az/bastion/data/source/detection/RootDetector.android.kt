package az.bastion.data.source.detection

import android.os.Build
import az.bastion.domain.model.Threat
import az.bastion.platform.BastionAndroid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

public actual class RootDetector actual constructor() : ThreatDetector {
    actual override val id: String = "android.root"

    actual override suspend fun detect(): List<Threat> = withContext(Dispatchers.IO) {
        val evidence = buildList {
            if (checkTestKeys()) add("build-tags:test-keys")
            addAll(checkDangerousBinaries())
            addAll(checkRootApps())
            if (checkBuildProps()) add("build.prop anomaly")
            if (checkRwSystem()) add("/system is writable")
            if (checkMagiskFiles()) add("magisk artifact")
        }
        if (evidence.isEmpty()) emptyList() else listOf(
            Threat.Runtime.Rooted(
                description = "Device shows ${evidence.size} root indicator(s)",
                evidence = evidence
            )
        )
    }

    private fun checkTestKeys(): Boolean =
        Build.TAGS?.contains("test-keys") == true

    private fun checkDangerousBinaries(): List<String> =
        SU_PATHS.filter { File(it).exists() }.map { "binary:$it" }

    private fun checkRootApps(): List<String> = runCatching {
        val pm = BastionAndroid.requireContext().packageManager
        ROOT_APPS.filter { pkg ->
            runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess
        }.map { "package:$it" }
    }.getOrElse { emptyList() }

    private fun checkBuildProps(): Boolean = runCatching {
        val process = Runtime.getRuntime().exec("getprop ro.debuggable")
        val result = process.inputStream.bufferedReader().readText().trim()
        process.waitFor()
        result == "1"
    }.getOrElse { false }

    private fun checkRwSystem(): Boolean = runCatching {
        val process = Runtime.getRuntime().exec("mount")
        val output = process.inputStream.bufferedReader().readText()
        process.waitFor()
        output.lineSequence().any { line ->
            line.contains("/system") && line.contains(" rw,")
        }
    }.getOrElse { false }

    private fun checkMagiskFiles(): Boolean =
        MAGISK_PATHS.any { File(it).exists() }

    private companion object {
        val SU_PATHS = listOf(
            "/system/app/Superuser.apk",
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/su",
            "/system/usr/we-need-root/su",
            "/cache/su",
            "/data/su",
            "/dev/su"
        )
        val ROOT_APPS = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "de.robv.android.xposed.installer"
        )
        val MAGISK_PATHS = listOf(
            "/sbin/.magisk",
            "/cache/.disable_magisk",
            "/dev/.magisk.unblock",
            "/cache/magisk.log"
        )
    }
}
