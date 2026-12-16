pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        // Google-hosted mirror of Maven Central for Shizuku artifacts. Avoids
        // shared GitHub runner rate limits (HTTP 429) on Maven Central.
        maven("https://maven-central.storage-download.googleapis.com/maven2/") {
            content { includeGroup("dev.rikka.shizuku") }
        }
        mavenCentral()
        // Kadb 2.1.5 uses spake2-java, which is published on JitPack.
        maven("https://jitpack.io") {
            content { includeGroup("com.github.Flyfish233") }
        }
    }
}

rootProject.name = "ZeroWipe"
include(":app")
include(":root")
include(":shell")
