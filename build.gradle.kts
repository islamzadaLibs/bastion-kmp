plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.kotlin.atomicfu)
    alias(libs.plugins.android.library)
    `maven-publish`
}

kotlin { ... }

android { ... }

group = "com.islamzada.bastion"
version = "0.1.0"

publishing {
    repositories {
        mavenLocal()
    }
}