plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val meshvpnCoreAar = file("libs/meshvpn-core.aar")
val meshvpnAbis = providers.gradleProperty("meshvpnAbis")
    .orElse("arm64-v8a")
    .get()
    .split(',')
    .map { it.trim() }
    .filter { it.isNotEmpty() }

android {
    namespace = "org.meshvpn.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.meshvpn.android"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            abiFilters.addAll(meshvpnAbis)
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }
}

dependencies {
    implementation(files(meshvpnCoreAar))

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
}

tasks.named("preBuild") {
    doFirst {
        if (!meshvpnCoreAar.exists()) {
            logger.warn(
                "Missing ${meshvpnCoreAar.absolutePath}. " +
                    "Run android/scripts/build.sh --aar-only (with gomobile and Android NDK) " +
                    "before building the APK."
            )
        }
    }
}
