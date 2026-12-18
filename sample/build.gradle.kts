import java.net.URI
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

// The passkey spike: Credential Manager only offers passkeys for rpID fullplate.app to an app
// whose package + signing cert are in fullplate.app/.well-known/assetlinks.json. Override the
// package with -Pauthkit.sample.applicationId=... if assetlinks.json lists another one.
val sampleApplicationId = providers.gradleProperty("authkit.sample.applicationId").getOrElse("dev.authkit.sample")
val defaultAuthUrl = providers.gradleProperty("authkit.sample.authUrl").getOrElse("http://10.0.2.2:3140")

// Email links (MAGIC_LINK_URL, RESET_PASSWORD_URL, VERIFY_EMAIL_URL on the server) are
// <linkBase>/magic-link, /reset-password, /verify-email. scripts/dev-stack.sh uses https://localhost/auth.
val linkBase = providers.gradleProperty("authkit.sample.linkBase").getOrElse("https://localhost/auth").trimEnd('/')
val linkUri = URI(linkBase)

android {
    namespace = "dev.authkit.sample"
    compileSdk = 36

    defaultConfig {
        applicationId = sampleApplicationId
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = project.version.toString()
        buildConfigField("String", "DEFAULT_AUTH_URL", "\"$defaultAuthUrl\"")
        manifestPlaceholders["redirectScheme"] = "authkit-dev"
        buildConfigField("String", "LINK_BASE", "\"$linkBase\"")
        manifestPlaceholders["linkScheme"] = linkUri.scheme
        manifestPlaceholders["linkHost"] = linkUri.host
        manifestPlaceholders["linkPathPrefix"] = linkUri.path.ifEmpty { "/" }
        // A real host is a verified App Link (needs assetlinks.json there); localhost can't be.
        manifestPlaceholders["linkAutoVerify"] = (linkUri.scheme == "https" && linkUri.host != "localhost").toString()
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
        allWarningsAsErrors = true
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    lint {
        abortOnError = true
        warningsAsErrors = true
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
    }
}

dependencies {
    implementation(project(":ui"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
}

/**
 * Prints the passkey origin and assetlinks fingerprint for a keystore (default: the debug key).
 *   ./gradlew :sample:printApkKeyHash
 *   ./gradlew :sample:printApkKeyHash -Pkeystore=/path/upload.jks -Pstorepass=... -Palias=upload
 */
tasks.register("printApkKeyHash") {
    group = "auth-kit"
    description = "Prints android:apk-key-hash:<hash> and the SHA-256 fingerprint of a signing key."
    val path = providers.gradleProperty("keystore")
        .getOrElse("${System.getProperty("user.home")}/.android/debug.keystore")
    val storePass = providers.gradleProperty("storepass").getOrElse("android")
    val alias = providers.gradleProperty("alias").getOrElse("androiddebugkey")
    doLast {
        val file = File(path)
        require(file.exists()) { "No keystore at $path (build any debug app once to create the debug key)." }
        val store = KeyStore.getInstance(if (path.endsWith(".jks")) "JKS" else KeyStore.getDefaultType())
        file.inputStream().use { store.load(it, storePass.toCharArray()) }
        val cert = store.getCertificate(alias) ?: error("No alias $alias in $path")
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val hash = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        val fingerprint = digest.joinToString(":") { "%02X".format(it) }
        println("Keystore:            $path ($alias)")
        println("PASSKEY_ORIGINS add: android:apk-key-hash:$hash")
        println("assetlinks.json:     \"sha256_cert_fingerprints\": [\"$fingerprint\"]")
    }
}
