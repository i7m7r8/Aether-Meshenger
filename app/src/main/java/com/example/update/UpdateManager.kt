package com.example.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.example.BuildConfig
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

data class UpdateAsset(
    val abi: String,
    val fileName: String,
    val size: Long,
    val sha256: String,
    val url: String,
    val deltaFileName: String?,
    val deltaSize: Long,
    val deltaUrl: String?,
    val deltaFromVersionCode: Int,
    val deltaFromSha256: String?
)

data class AvailableUpdate(
    val versionCode: Int,
    val versionName: String,
    val tag: String,
    val changelog: String,
    val asset: UpdateAsset
)

sealed interface UpdateState {
    data object Idle : UpdateState
    data object Checking : UpdateState
    data object UpToDate : UpdateState
    data class Available(val update: AvailableUpdate) : UpdateState
    data class Downloading(val update: AvailableUpdate, val percent: Int, val delta: Boolean) : UpdateState
    data class Installing(val update: AvailableUpdate) : UpdateState
    data class Failed(val message: String) : UpdateState
}

/**
 * GitHub-Releases based updater. No server of ours: checks the public
 * GitHub API for i7m7r8/Aether-Meshenger, downloads aether-update.json from
 * the latest release, prefers the small delta patch (only changed bytes,
 * applied to the installed APK and hash-verified) and falls back to the
 * full APK. Verifies SHA-256 and signing certificate before handing the
 * APK to PackageInstaller. Android always shows its own install
 * confirmation; silent install is impossible without device-owner/root.
 */
class UpdateManager(private val context: Context) {

    private val _state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = _state.asStateFlow()

    private val prefs = context.getSharedPreferences("aether_update", Context.MODE_PRIVATE)

    fun installedVersionCode(): Int = try {
        val info = context.packageManager.getPackageInfo(context.packageName, 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode.toInt()
        } else {
            @Suppress("DEPRECATION") info.versionCode
        }
    } catch (e: Exception) {
        BuildConfig.VERSION_CODE
    }

    fun installedVersionName(): String = BuildConfig.VERSION_NAME

    /** Automatic check: at most once per [AUTO_CHECK_INTERVAL_MS]. */
    fun maybeAutoCheck(scope: CoroutineScope, enabled: Boolean) {
        if (!enabled) return
        val last = prefs.getLong(KEY_LAST_CHECK, 0L)
        if (System.currentTimeMillis() - last < AUTO_CHECK_INTERVAL_MS) return
        check(scope, userInitiated = false)
    }

    fun check(scope: CoroutineScope, userInitiated: Boolean) {
        if (_state.value is UpdateState.Checking ||
            _state.value is UpdateState.Downloading ||
            _state.value is UpdateState.Installing
        ) return
        _state.value = UpdateState.Checking
        scope.launch {
            try {
                val update = withContext(Dispatchers.IO) { fetchLatestUpdate() }
                prefs.edit().putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply()
                _state.value = when {
                    update == null -> if (userInitiated) UpdateState.UpToDate else UpdateState.Idle
                    update.versionCode > installedVersionCode() -> UpdateState.Available(update)
                    userInitiated -> UpdateState.UpToDate
                    else -> UpdateState.Idle
                }
            } catch (e: Exception) {
                _state.value = if (userInitiated) {
                    UpdateState.Failed(e.message ?: "Update check failed")
                } else {
                    UpdateState.Idle
                }
            }
        }
    }

    fun dismiss() {
        if (_state.value !is UpdateState.Downloading &&
            _state.value !is UpdateState.Installing
        ) {
            _state.value = UpdateState.Idle
        }
    }

    /** Download (delta if possible, else full), verify, then install. */
    fun downloadAndInstall(scope: CoroutineScope, update: AvailableUpdate) {
        scope.launch {
            try {
                val apk = withContext(Dispatchers.IO) { obtainApk(update) }
                if (!withContext(Dispatchers.IO) { verifyApk(apk, update) }) {
                    apk.delete()
                    _state.value = UpdateState.Failed(
                        "Downloaded update failed verification (hash/signature). Not installed."
                    )
                    return@launch
                }
                _state.value = UpdateState.Installing(update)
                withContext(Dispatchers.IO) { install(apk) }
            } catch (e: Exception) {
                _state.value = UpdateState.Failed(e.message ?: "Update download failed")
            }
        }
    }

    fun onInstallResult(success: Boolean, message: String?) {
        _state.value = if (success) {
            UpdateState.Idle
        } else {
            UpdateState.Failed(message ?: "Install failed")
        }
    }

    // ---- network ----

    private fun fetchLatestUpdate(): AvailableUpdate? {
        val release = JSONObject(httpGetString(RELEASES_API_URL))
        val tag = release.optString("tag_name")
        val body = release.optString("body")
        val assets = release.optJSONArray("assets") ?: return null
        var manifestUrl: String? = null
        for (i in 0 until assets.length()) {
            val asset = assets.getJSONObject(i)
            if (asset.optString("name") == MANIFEST_NAME) {
                manifestUrl = asset.optString("browser_download_url")
            }
        }
        val url = manifestUrl ?: return null
        val manifest = JSONObject(httpGetString(url))
        return parseManifest(manifest, tag, body, Build.SUPPORTED_ABIS.toList())
    }

    private fun httpGetString(url: String): String {
        val conn = open(url)
        try {
            if (conn.responseCode !in 200..299) {
                throw IllegalStateException("GitHub returned HTTP ${conn.responseCode}")
            }
            return conn.inputStream.bufferedReader().use {
                it.readText().take(1_048_576)
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun open(url: String): HttpURLConnection {
        // HTTPS-only + GitHub host allowlist (manifest is unsigned;
        // APK hash + signing-cert pin below are the trust anchor).
        val parsed = URL(url)
        require(parsed.protocol == "https") { "Update URL must be https" }
        require(
            parsed.host in setOf(
                "api.github.com", "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com"
            )
        ) { "Update host not allowed: ${parsed.host}" }
        val conn = parsed.openConnection() as HttpURLConnection
        conn.connectTimeout = 20_000
        conn.readTimeout = 60_000
        conn.instanceFollowRedirects = true
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        conn.setRequestProperty("User-Agent", "AetherMesh/${BuildConfig.VERSION_NAME}")
        return conn
    }

    private fun download(url: String, dest: File, onProgress: (Int) -> Unit) {
        val conn = open(url)
        try {
            if (conn.responseCode !in 200..299) {
                throw IllegalStateException("Download failed: HTTP ${conn.responseCode}")
            }
            val total = conn.contentLengthLong
            var read = 0L
            conn.inputStream.buffered().use { input ->
                FileOutputStream(dest).buffered().use { out ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n <= 0) break
                        out.write(buffer, 0, n)
                        read += n
                        require(read <= 300L * 1024 * 1024) {
                            "Update download exceeds size cap"
                        }
                        if (total > 0) onProgress((read * 100 / total).toInt())
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    // ---- delta / full obtain ----

    private fun obtainApk(update: AvailableUpdate): File {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val asset = update.asset
        val safeName = asset.fileName.substringAfterLast('/')
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .takeIf { it.endsWith(".apk") } ?: "update.apk"
        val outApk = File(dir, safeName)
        require(outApk.canonicalFile.parentFile == dir.canonicalFile) {
            "Bad update filename"
        }

        val canDelta = asset.deltaUrl != null &&
            asset.deltaFromVersionCode == installedVersionCode() &&
            asset.deltaFromSha256 != null
        if (canDelta) {
            val installedApk = File(context.applicationInfo.sourceDir)
            if (DeltaPatch.sha256Hex(installedApk) == asset.deltaFromSha256) {
                val patch = File(dir, asset.deltaFileName ?: "update.aedelta")
                _state.value = UpdateState.Downloading(update, 0, delta = true)
                try {
                    download(asset.deltaUrl!!, patch) { percent ->
                        _state.value = UpdateState.Downloading(update, percent, delta = true)
                    }
                    if (DeltaPatch.apply(installedApk, patch, outApk) &&
                        DeltaPatch.sha256Hex(outApk) == asset.sha256
                    ) {
                        patch.delete()
                        return outApk
                    }
                } catch (e: Exception) {
                    // fall through to full download
                }
                patch.delete()
                outApk.delete()
            }
        }

        _state.value = UpdateState.Downloading(update, 0, delta = false)
        download(asset.url, outApk) { percent ->
            _state.value = UpdateState.Downloading(update, percent, delta = false)
        }
        if (DeltaPatch.sha256Hex(outApk) != asset.sha256) {
            outApk.delete()
            throw IllegalStateException("Update hash mismatch. Not installed.")
        }
        return outApk
    }

    // ---- verification + install ----

    private fun verifyApk(apk: File, update: AvailableUpdate): Boolean {
        if (DeltaPatch.sha256Hex(apk) != update.asset.sha256) return false
        val pm = context.packageManager
        val archive = packageInfo(pm, apk.absolutePath) ?: return false
        if (archive.packageName != context.packageName) return false
        val archiveVersion = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archive.longVersionCode.toInt()
        } else {
            @Suppress("DEPRECATION") archive.versionCode
        }
        if (archiveVersion != update.versionCode) return false
        val installedCerts = certHashes(pm, context.packageName)
        val archiveCerts = certHashes(pm, apk.absolutePath)
        return installedCerts.isNotEmpty() && installedCerts == archiveCerts
    }

    private fun packageInfo(pm: PackageManager, pathOrPackage: String): PackageInfo? {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        }
        return try {
            if (pathOrPackage.startsWith("/")) {
                pm.getPackageArchiveInfo(pathOrPackage, flags)
            } else {
                pm.getPackageInfo(pathOrPackage, flags)
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun certHashes(pm: PackageManager, pathOrPackage: String): Set<String> {
        val info = packageInfo(pm, pathOrPackage) ?: return emptySet()
        val certs: List<ByteArray> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signing = info.signingInfo ?: return emptySet()
            val signers = if (signing.hasMultipleSigners()) {
                signing.apkContentsSigners
            } else {
                signing.signingCertificateHistory
            }
            signers.map { it.toByteArray() }
        } else {
            @Suppress("DEPRECATION")
            (info.signatures ?: emptyArray()).map { it.toByteArray() }
        }
        return certs.map { bytes ->
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    private fun install(apk: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            // Send the user to the unknown-sources toggle for this app;
            // they tap Download & install again after allowing it.
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            _state.value = UpdateState.Failed(
                "Allow AetherMesh to install updates, then tap Download & install again."
            )
            return
        }
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL
        ).apply {
            setAppPackageName(context.packageName)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            session.openWrite("aether-update.apk", 0, apk.length()).use { out ->
                apk.inputStream().buffered().use { input -> input.copyTo(out) }
                session.fsync(out)
            }
            val intent = Intent(context, UpdateInstallReceiver::class.java).apply {
                action = ACTION_INSTALL_RESULT
            }
            val pending = PendingIntent.getBroadcast(
                context,
                sessionId,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            session.commit(pending.intentSender)
        }
    }

    companion object {
        const val ACTION_INSTALL_RESULT = "com.example.UPDATE_INSTALL_RESULT"
        private const val KEY_LAST_CHECK = "last_check_ms"
        private const val AUTO_CHECK_INTERVAL_MS = 6L * 60 * 60 * 1000
        private const val MANIFEST_NAME = "aether-update.json"
        private const val RELEASES_API_URL =
            "https://api.github.com/repos/i7m7r8/Aether-Meshenger/releases/latest"

        /** Pure parse, unit-tested. Picks the first supported ABI asset. */
        fun parseManifest(
            manifest: JSONObject,
            fallbackTag: String,
            fallbackChangelog: String,
            supportedAbis: List<String>
        ): AvailableUpdate? {
            val assetsJson = manifest.optJSONArray("assets") ?: return null
            val byAbi = mutableMapOf<String, UpdateAsset>()
            for (i in 0 until assetsJson.length()) {
                val a = assetsJson.getJSONObject(i)
                val delta = a.optJSONObject("delta")
                val asset = UpdateAsset(
                    abi = a.optString("abi"),
                    fileName = a.optString("file"),
                    size = a.optLong("size"),
                    sha256 = a.optString("sha256"),
                    url = a.optString("url"),
                    deltaFileName = delta?.optString("file")?.takeIf { it.isNotBlank() },
                    deltaSize = delta?.optLong("size") ?: 0L,
                    deltaUrl = delta?.optString("url")?.takeIf { it.isNotBlank() },
                    deltaFromVersionCode = delta?.optInt("fromVersionCode") ?: -1,
                    deltaFromSha256 = delta?.optString("fromSha256")?.takeIf { it.isNotBlank() }
                )
                if (asset.abi.isNotBlank() && asset.url.isNotBlank()) {
                    byAbi[asset.abi] = asset
                }
            }
            val chosen = supportedAbis.firstNotNullOfOrNull { byAbi[it] } ?: return null
            return AvailableUpdate(
                versionCode = manifest.optInt("versionCode", -1),
                versionName = manifest.optString("versionName"),
                tag = manifest.optString("tag").ifBlank { fallbackTag },
                changelog = manifest.optString("changelog").ifBlank { fallbackChangelog },
                asset = chosen
            )
        }

        fun isNewer(remoteVersionCode: Int, installedVersionCode: Int): Boolean =
            remoteVersionCode > installedVersionCode
    }
}
