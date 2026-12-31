plugins {
    id("com.android.application")
}

android {
    namespace = "dev.harmonyonandroid.harmonyswitch"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.harmonyonandroid.harmonyswitch"
        minSdk = 31
        targetSdk = 35
        versionCode = 4313
        versionName = "43.13"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
