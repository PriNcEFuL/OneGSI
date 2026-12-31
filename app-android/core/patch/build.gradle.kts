// Kotlin/JVM: on-device GSI importer, archive/sparse image unpacker, guest image
// inspector, APEX payload extractor, selective Smali/DEX & ARM64 ELF safety patcher,
// and fail-closed DEX guard verifier. Linked ONLY into :app's full flavor so
// OneOS Probe remains completely untouched.
plugins {
    alias(libs.plugins.kotlin.jvm)
}

kotlin {
    jvmToolchain(libs.versions.jvmToolchain.get().toInt())
}

sourceSets {
    named("main") {
        resources {
            srcDir(rootProject.file("../switcher/patches"))
            include(
                "host_*.txt",
                "OneOSInstalldCodes.smali",
                "OneOSOemNetdCodes.smali",
                "OneOSChargePower.smali",
                "OneOSTelephonyComponentFactory.smali",
                "OneOSSignalPollAosp.smali",
                "OneOSSignalPoll.smali",
                "OneOSGuestLock.smali",
                "OneOSGuestFp.smali",
                "OneOSUdfps.smali",
                "OneOSSehTouch.smali",
                "OneOSFpTouch.smali",
                "OneOSProx.smali",
                "OneOSComfortView.smali",
                "oneui95_floating_add.txt",
            )
        }
    }
}

dependencies {
    api(project(":core:model"))
    implementation(libs.smali)
    implementation(libs.smali.baksmali)
    implementation(libs.smali.dexlib2)
    implementation(libs.smali.util)
    implementation(libs.tukaani.xz)
    testImplementation(libs.junit)
}
