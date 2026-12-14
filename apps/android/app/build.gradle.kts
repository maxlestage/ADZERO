import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Le moteur Rust et ses liaisons Kotlin, produits par crates/adzero-ffi/build-android.sh.
val repository: File = rootProject.projectDir.resolve("../..").canonicalFile
val engine: File = repository.resolve("target/android")
if (!engine.resolve("jniLibs").isDirectory) {
    throw GradleException(
        "Moteur absent : lancer d'abord crates/adzero-ffi/build-android.sh (dans ${engine.path})",
    )
}

// Version : celle du workspace Rust, une seule source de vérité.
val version: String = Regex("""(?m)^version = "([0-9.]+)"""")
    .find(repository.resolve("Cargo.toml").readText())!!.groupValues[1]
val (major, minor, patch) = version.split(".").map { it.toInt() }

android {
    namespace = "adzero.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "adzero.android"
        minSdk = 24
        targetSdk = 36
        versionCode = major * 10_000 + minor * 100 + patch
        versionName = version
        // Les ABI du moteur (build-android.sh) : JNA en fournit d'autres, qui
        // installeraient l'application sans son moteur.
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }

    sourceSets["main"].apply {
        jniLibs.srcDir(engine.resolve("jniLibs"))
        java.srcDir(engine.resolve("kotlin"))
        assets.srcDir(layout.buildDirectory.dir("generated/licenses"))
    }

    buildTypes {
        release {
            // JNA et les liaisons passent par la réflexion : pas de réduction
            // de code tant que les règles de conservation ne sont pas testées.
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        // Textes en français ; versions suivies à la main (pas d'accès réseau imposé à lint).
        disable += setOf("Typos", "NewerVersionAvailable", "AndroidGradlePluginVersion", "GradleDependency")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

// Écran « Licences » : la licence d'ADZERO et les mentions des composants tiers.
val licenses = tasks.register("licenses") {
    val output = layout.buildDirectory.dir("generated/licenses")
    val inputs = listOf(
        repository.resolve("LICENSE"),
        repository.resolve("licenses/THIRD-PARTY-mobile.txt"),
        rootProject.projectDir.resolve("THIRD-PARTY-android.txt"),
    )
    inputs.forEach { this.inputs.file(it) }
    outputs.dir(output)
    doLast {
        val text = inputs.joinToString("\n\n") { it.readText() }
        output.get().asFile.resolve("licenses.txt").apply {
            parentFile.mkdirs()
            writeText(text)
        }
    }
}
tasks.named("preBuild") { dependsOn(licenses) }

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    testImplementation("junit:junit:4.13.2")
}
