import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.tripartitus.zerowipe"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.tripartitus.zerowipe"
        minSdk = 26
        targetSdk = 35
        versionCode = 25
        versionName = "5.0"
    }

    // Debug builds use AGP's local debug signing key by default. For a private
    // release build signed with the existing app key, point ZW_DEBUG_KEYSTORE
    // at a keystore outside this repository. No key is stored in the source tree.
    signingConfigs {
        val externalDebugKeystore = System.getenv("ZW_DEBUG_KEYSTORE")
        if (!externalDebugKeystore.isNullOrBlank()) {
            getByName("debug") {
                storeFile = file(externalDebugKeystore)
                storePassword = System.getenv("ZW_DEBUG_STORE_PASSWORD") ?: "android"
                keyAlias = System.getenv("ZW_DEBUG_KEY_ALIAS") ?: "androiddebugkey"
                keyPassword = System.getenv("ZW_DEBUG_KEY_PASSWORD") ?: "android"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    buildFeatures {
        viewBinding = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources {
            // BouncyCastle and jspecify both ship this multi-release metadata file.
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
        jniLibs {
            // The staged GhostLock payload and its 32-bit compat helper are
            // executables shipped under lib/arm64-v8a. Legacy packaging extracts
            // them to nativeLibraryDir so the app can exec them.
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation(project(":shell"))
    implementation(project(":root"))

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.viewpager2:viewpager2:1.1.0")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Own ADB client for Android/data. Apache-2.0. The notices are in assets.
    // Kadb 2.1.5 is built with Java 25 classes, which AGP 8.7 cannot dex. 2.1.4 uses Java 21.
    implementation("com.flyfishxu:kadb:2.1.4")
    implementation("com.flyfishxu:kadb-mdns:2.1.4")
    implementation("com.squareup.okio:okio:3.18.2")

    // Optional Shizuku backend. MIT. The notices are in assets and NOTICE.
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.robolectric:robolectric:4.13")
    testImplementation("androidx.test:core:1.6.1")
}

// The shell server is a separate dex. It is generated from the shell AAR and
// packed only into the debug APK as an asset. Release builds have no shell dex.
val shellAar = layout.projectDirectory.file("../shell/build/outputs/aar/shell-debug.aar")
val shellInputJar = layout.buildDirectory.file("intermediates/shellDexInput/shell-classes.jar")
val shellDexDir = layout.buildDirectory.dir("generated/shellDex")
val shellDex = layout.buildDirectory.file("generated/shellDex/zerowipe-shell.dex")

val extractShellClasses = tasks.register<Copy>("extractShellClasses") {
    dependsOn(":shell:assembleDebug")
    from(zipTree(shellAar)) {
        include("classes.jar")
        rename { "shell-classes.jar" }
    }
    into(layout.buildDirectory.dir("intermediates/shellDexInput"))
}

fun d8Tool(): File {
    val buildTools = File(android.sdkDirectory, "build-tools")
    val tool = buildTools.listFiles().orEmpty()
        .filter { File(it, "d8").isFile }
        .sortedByDescending { it.name }
        .firstOrNull()
    return tool?.resolve("d8")
        ?: throw GradleException("No d8 tool found in ${buildTools.absolutePath}")
}

val d8ShellDex = tasks.register<Exec>("d8ShellDex") {
    dependsOn(extractShellClasses)
    val outputDir = shellDexDir.get().asFile
    val inputJar = shellInputJar.get().asFile
    val androidJar = File(android.sdkDirectory, "platforms/android-35/android.jar")
    inputs.file(inputJar)
    inputs.file(androidJar)
    outputs.file(shellDex)
    val javaHome = System.getenv("JAVA_HOME")
    if (!javaHome.isNullOrBlank()) {
        environment("JAVA_HOME", javaHome)
        environment("PATH", File(javaHome, "bin").absolutePath + File.pathSeparator
                + System.getenv("PATH").orEmpty())
    }
    doFirst {
        outputDir.deleteRecursively()
        outputDir.mkdirs()
    }
    commandLine(
        d8Tool().absolutePath,
        "--min-api", "26",
        "--lib", androidJar.absolutePath,
        "--output", outputDir.absolutePath,
        inputJar.absolutePath,
    )
    doLast {
        val produced = File(outputDir, "classes.dex")
        if (!produced.isFile) {
            throw GradleException("d8 did not write classes.dex")
        }
        if (!produced.renameTo(File(outputDir, "zerowipe-shell.dex"))) {
            throw GradleException("Could not rename the shell dex")
        }
    }
}

android.sourceSets.getByName("debug").assets.srcDir(shellDexDir)
tasks.matching { it.name == "mergeDebugAssets" }.configureEach {
    dependsOn(d8ShellDex)
}

// The APK content test opens build/outputs/apk/debug/app-debug.apk, so package
// the debug APK before the debug unit tests run.
tasks.matching { it.name == "testDebugUnitTest" }.configureEach {
    dependsOn("packageDebug")
}
