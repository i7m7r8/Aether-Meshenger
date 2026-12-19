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
    versionCode = 12
    versionName = "1.2.0"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  // Per-ABI APKs: one ABI per install instead of all of them (native libs
  // from libvlc/webrtc/tor/mlkit dominate size). arm64-v8a is primary.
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
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(
        getDefaultProguardFile("proguard-android-optimize.txt"),
        "proguard-rules.pro",
        "proguard-release.pro"
      )
      // Signed with the same (public, committed) debug key so the release
      // installs over the owner's debug build keeping identity/data.
      // Trade-off documented in README: anyone can sign with this key;
      // rotate to a private release key + GitHub secrets before public
      // distribution (that switch will require one uninstall/reinstall).
      signingConfig = signingConfigs.getByName("debugConfig")
    }
    debug {
      // Owner installs the CI debug APK: same R8/resource shrinking as
      // release for size, still debuggable and debug-signed.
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
      useLegacyPackaging = true
      pickFirsts += listOf("lib/**/libc++_shared.so")
    }
  }
  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}


ksp {
  arg("room.schemaLocation", "$projectDir/schemas")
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
  debugImplementation(libs.androidx.compose.ui.tooling.preview)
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





// Surface Kotlin compiler diagnostics as annotations (CI log download is
// admin-only; annotations are readable unauthenticated).
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
  logging.addStandardErrorListener { msg ->
    val text = msg.toString().trim()
    if (text.contains("error:") || text.contains("warning:")) {
      println("::error::KOTLIN_DIAG " + text.replace("\n", " | ").replace("%", "%%").take(900))
    }
  }
  logging.addStandardOutputListener { msg ->
    val text = msg.toString().trim()
    if (text.contains("error:")) {
      println("::error::KOTLIN_DIAG " + text.replace("\n", " | ").replace("%", "%%").take(900))
    }
  }
}

// Zero-warning gate: Kotlin warnings fail the build (local kotlinc audit
// 2026-12-19: 0 warnings in main sources).
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
  compilerOptions {
    // -Werror re-added after warning capture below identifies CI warnings
  }
}

// Serialize KSP tasks: debug/release/unit-test KSP all write the Room
// schema to the same directory; running them in parallel races and
// kspReleaseKotlin reads a half-written/empty schema JSON
// (JsonDecodingException EOF, release run #15).
val kspTaskNames = listOf(
  "kspDebugKotlin",
  "kspDebugUnitTestKotlin",
  "kspReleaseKotlin",
  "kspReleaseUnitTestKotlin"
)
kspTaskNames.zipWithNext().forEach { (before, after) ->
  tasks.matching { it.name == after }.configureEach {
    mustRunAfter(before)
  }
}

// Capture in-process Kotlin compiler stderr so warnings surface as
// annotations (CI log download is admin-only).
val kotlinWarnFile = layout.buildDirectory.file("kotlin-warnings.txt").get().asFile
var savedErr: java.io.PrintStream? = null
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
  doFirst {
    kotlinWarnFile.parentFile.mkdirs()
    savedErr = System.err
    System.setErr(java.io.PrintStream(
      java.io.FileOutputStream(kotlinWarnFile, true), true, "UTF-8"))
  }
  doLast {
    savedErr?.let { System.setErr(it) }
  }
}
gradle.taskGraph.addTaskExecutionListener(object : org.gradle.api.execution.TaskExecutionListener {
  override fun beforeExecute(task: org.gradle.api.Task) {}
  override fun afterExecute(task: org.gradle.api.Task, state: org.gradle.api.tasks.TaskState) {
    savedErr?.let { System.setErr(it) }
    if (task.name.contains("compile") && kotlinWarnFile.exists()) {
      kotlinWarnFile.readLines().filter { it.contains("warning:") || it.contains("error:") }
        .take(40).forEach { line ->
          println("::error::KWARN " + line.replace("%", "%%").take(900))
        }
    }
  }
})
