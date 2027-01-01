import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val oldest = 26 // Android 8

android {
    namespace = "com.azael.companion"
    compileSdk = 35
    ndkVersion = "27.2.12479018"
    defaultConfig {
        applicationId = "com.azael.companion"
        minSdk = oldest
        targetSdk = 35
        versionCode = 1
        versionName = "1.4.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    buildFeatures { buildConfig = true }
    buildTypes { release { isMinifyEnabled = false } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}

dependencies { implementation("com.journeyapps:zxing-android-embedded:4.3.0") }

/** Builds phone-core/cmd/azael-phone, the wallet itself, for each kind of phone. */
abstract class BuildGo @Inject constructor(private val run: ExecOperations) : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val sources: ConfigurableFileCollection
    @get:Internal abstract val module: DirectoryProperty
    @get:Internal abstract val ndk: DirectoryProperty
    @get:Input abstract val api: Property<Int>
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction fun build() {
        val host = when { System.getProperty("os.name").startsWith("Windows") -> "windows-x86_64"; System.getProperty("os.name").startsWith("Mac") -> "darwin-x86_64"; else -> "linux-x86_64" }
        val clang = ndk.get().file("toolchains/llvm/prebuilt/$host/bin/clang" + if (host.startsWith("windows")) ".exe" else "").asFile.path
        for ((abi, arch, target) in listOf(Triple("arm64-v8a", "arm64", "aarch64-linux-android"), Triple("armeabi-v7a", "arm", "armv7a-linux-androideabi"), Triple("x86_64", "amd64", "x86_64-linux-android"))) {
            run.exec {
                workingDir = module.get().asFile
                environment("GOOS" to "android", "GOARCH" to arch, "GOARM" to "7", "CGO_ENABLED" to "1", "CC" to "\"$clang\" --target=$target${api.get()}")
                // Phones with 16 KB memory pages need the last option
                commandLine("go", "build", "-buildmode=c-shared", "-trimpath", "-ldflags", "-s -w -extldflags=-Wl,-z,max-page-size=16384,-soname,libazael.so",
                    "-o", out.get().file("$abi/libazael.so").asFile.path, "./cmd/azael-phone")
            }
            out.get().file("$abi/libazael.h").asFile.delete()
        }
    }
}

androidComponents {
    val go = tasks.register<BuildGo>("buildGo") {
        val core = rootProject.layout.projectDirectory.dir("../phone-core")
        sources.from(fileTree(core) { exclude("**/*_test.go", "testdata/**") })
        module.set(core)
        ndk.set(sdkComponents.ndkDirectory)
        api.set(oldest)
    }
    onVariants { it.sources.jniLibs?.addGeneratedSourceDirectory(go, BuildGo::out) }
}
