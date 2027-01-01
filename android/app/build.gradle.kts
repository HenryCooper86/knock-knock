plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// The device itself is the Go code of this repository, built into
// libs/knock-core.aar by ../build-core.sh. The build stops with that advice
// if the library is missing.
val core = layout.projectDirectory.file("libs/knock-core.aar")
if (!core.asFile.exists()) {
    throw GradleException("app/libs/knock-core.aar is missing. Run android/build-core.sh first; it builds the Go code for Android.")
}

android {
    namespace = "net.bionicloud.knock"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "net.bionicloud.knock"
        minSdk = 26
        targetSdk = 36
        versionCode = 4
        versionName = "0.8.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
    packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
}

dependencies {
    implementation(files(core))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    // Scanning a link as a QR code: the camera, and a reader that runs on the phone.
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    testImplementation(libs.junit)
}
