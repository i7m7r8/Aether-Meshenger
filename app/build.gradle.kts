plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  alias(libs.plugins.google.devtools.ksp)
}

android {
  namespace = "com.example"
  compileSdk { version = release(36) { minorApiLevel = 1 } }

  defaultConfig {
    applicationId = "com.aethermesh.p2p.qzkxvm"
    minSdk = 24
    targetSdk = 36
    versionCode = 1
    versionName = "1.0"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  // Per-ABI APKs: a phone downloads/installs one ABI instead of all of
  // them (libvlc/webrtc/tor/mlkit native libs dominate the 174 MB
  // universal APK). arm64-v8a is the primary target.
  splits {
    abi {
      isEnable = true
      reset()
      include("arm64-v8a", "armeabi-v7a", "x86_64")
      isUniversalApk = false
    }
  }

  // Do not remove or modify these signingConfigs. They are necessary for building, installing,
  // and updating Android apps in AI Studio.
  signingConfigs {
    create("release") {
      val keystorePath = System.getenv("KEYSTORE_PATH") ?: "${rootDir}/my-upload-key.jks"
      storeFile = file(keystorePath)
      storePassword = System.getenv("STORE_PASSWORD")
      keyAlias = "upload"
      keyPassword = System.getenv("KEY_PASSWORD")
    }
    create("debugConfig") {
      storeFile = file("${rootDir}/debug.keystore")
      storePassword = "android"
      keyAlias = "androiddebugkey"
      keyPassword = "android"
    }
  }

  buildTypes {
    release {
      isCrunchPngs = true
      // R8 + resource shrinking: the single biggest dex/resource win.
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      // Real upload key when provided; otherwise fall back to the stable
      // debug keystore so CI release APKs stay installable by the owner.
      signingConfig = if (System.getenv("KEYSTORE_PATH") != null ||
        file("${rootDir}/my-upload-key.jks").exists()
      ) {
        signingConfigs.getByName("release")
      } else {
        signingConfigs.getByName("debugConfig")
      }
    }
    debug {
      // The owner installs the CI debug APK, so it gets the same size
      // treatment: R8 + resource shrinking + ABI splits + compressed
      // native libs. Still debuggable and debug-signed.
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      signingConfig = signingConfigs.getByName("debugConfig")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
  }
  buildFeatures {
    compose = true
    buildConfig = true
  }
  testOptions { unitTests { isIncludeAndroidResources = true } }
  packaging {
    jniLibs {
      // Legacy packaging stores .so compressed in the APK (extracted at
      // install): smaller download than uncompressed direct-mmap storage.
      useLegacyPackaging = true
      pickFirsts += listOf("lib/**/libc++_shared.so")
    }
  }
  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}


// Some unused dependencies are commented out below instead of being removed.
// This makes it easy to add them back in the future if needed.
dependencies {
  implementation(platform(libs.androidx.compose.bom))
  // implementation(platform(libs.firebase.bom))
  // implementation(libs.accompanist.permissions)
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.camera.camera2)
  implementation(libs.androidx.camera.core)
  implementation(libs.androidx.camera.lifecycle)
  implementation(libs.androidx.camera.view)
  implementation(libs.androidx.camera.mlkit.vision)
  implementation(libs.mlkit.barcode.scanning)
  implementation(libs.zxing.core)
  implementation(libs.kmp.tor.runtime)
  implementation(libs.kmp.tor.resource.exec)
  implementation(libs.libvlc.all)
  implementation(libs.bouncycastle.prov)
  implementation(libs.webrtc.android)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.datastore.preferences)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  // implementation(libs.androidx.navigation.compose)
  implementation(libs.androidx.room.ktx)
  implementation(libs.androidx.room.runtime)
  implementation(libs.coil.compose)
  // implementation(libs.converter.moshi)
  // implementation(libs.firebase.ai)
  // implementation(libs.firebase.firestore)
  // implementation(libs.firebase.auth)
  // implementation(libs.androidx.credentials)
  // implementation(libs.androidx.credentials.play.services)
  // implementation(libs.googleid)
  // implementation(libs.firebase.appcheck.recaptcha)
  // implementation(libs.firebase.appcheck.debug)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  // implementation(libs.logging.interceptor)
  // implementation(libs.moshi.kotlin)
  implementation(libs.okhttp)
  // implementation(libs.play.services.location)
  // implementation(libs.retrofit)
  testImplementation(libs.androidx.compose.ui.test.junit4)
  testImplementation(libs.androidx.core)
  testImplementation(libs.androidx.junit)
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)
  testImplementation(libs.robolectric)
  androidTestImplementation(platform(libs.androidx.compose.bom))
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  androidTestImplementation(libs.androidx.espresso.core)
  androidTestImplementation(libs.androidx.junit)
  androidTestImplementation(libs.androidx.runner)
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
  "ksp"(libs.androidx.room.compiler)
  // "ksp"(libs.moshi.kotlin.codegen)
}

// Surface exact CI task/test failures as GitHub Actions annotations.
// Requires configuration cache off (see gradle.properties).
gradle.taskGraph.addTaskExecutionListener(object : org.gradle.api.execution.TaskExecutionListener {
  override fun beforeExecute(task: org.gradle.api.Task) {}
  override fun afterExecute(task: org.gradle.api.Task, state: org.gradle.api.tasks.TaskState) {
    state.failure?.let { f ->
      val chain = generateSequence(f) { it.cause }.take(8)
        .joinToString(" <- ") { it.toString() }
      println("::error::AETHER_CI_TASK_FAIL " + task.path + " :: " +
        chain.replace("\n", " | ").replace("%", "%%").take(1800))
    }
  }
})
tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
  addTestListener(object : org.gradle.api.tasks.testing.TestListener {
    override fun beforeSuite(suite: org.gradle.api.tasks.testing.TestDescriptor) {}
    override fun afterSuite(suite: org.gradle.api.tasks.testing.TestDescriptor,
                            result: org.gradle.api.tasks.testing.TestResult) {}
    override fun beforeTest(test: org.gradle.api.tasks.testing.TestDescriptor) {}
    override fun afterTest(test: org.gradle.api.tasks.testing.TestDescriptor,
                           result: org.gradle.api.tasks.testing.TestResult) {
      if (result.resultType == org.gradle.api.tasks.testing.TestResult.ResultType.FAILURE) {
        println("::error::AETHER_CI_TEST_FAIL " + test.className + "." + test.name +
          " :: " + (result.exception?.toString() ?: "").replace("\n", " | ").take(900))
      }
    }
  })
}



// Surface configuration-phase failures as annotations too (task listener
// above only sees task failures; a config failure is otherwise invisible).
gradle.buildFinished { result ->
  result.failure?.let { f ->
    val chain = generateSequence(f) { it.cause }.take(8)
      .joinToString(" <- ") { it.toString() }
    println("::error::AETHER_CI_BUILD_FAIL :: " +
      chain.replace("\n", " | ").replace("%", "%%").take(1800))
  }
  // CI uploads .../apk/debug/app-debug.apk; with ABI splits the arm64 APK
  // has a split name, so copy it to the expected artifact name.
  val debugDir = layout.buildDirectory.dir("outputs/apk/debug").get().asFile
  val arm64Apk = java.io.File(debugDir, "app-arm64-v8a-debug.apk")
  if (arm64Apk.exists()) {
    arm64Apk.copyTo(java.io.File(debugDir, "app-debug.apk"), overwrite = true)
  }
  val apkDir = layout.buildDirectory.dir("outputs/apk").get().asFile
  apkDir.walkTopDown().filter { it.extension == "apk" }.sortedBy { it.path }.forEach { apk ->
    println("::notice::AETHER_APK_SIZE " + apk.relativeTo(apkDir).path + " = " + apk.length() + " bytes")
  }
}
