package ai.kael.moblab.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class UpdateInfo(
    val ok: Boolean,
    val tag: String = "",
    val name: String = "",
    val buildNumber: Int = 0,
    val changelog: String = "",
    val downloadUrl: String = "",
    val releaseUrl: String = "",
    val apkSizeBytes: Long = 0L,
    val directDownloadAvailable: Boolean = false,
    val error: String? = null
)

object KaelAppUpdater {
    const val GITHUB_LATEST_RELEASE_API =
        "https://api.github.com/repos/kzen390-debug/kael-moblab/releases/latest"
    const val GITHUB_RELEASES_URL =
        "https://github.com/kzen390-debug/kael-moblab/releases"

    /**
     * Extracts numeric version segments from a tag or versionName (e.g. "v1.0.44" -> [1, 0, 44]).
     */
    fun parseVersionSegments(raw: String): List<Int> {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V")
        if (cleaned.isEmpty()) return emptyList()
        return cleaned
            .substringBefore("-")
            .substringBefore("+")
            .split(".")
            .mapNotNull { it.trim().toIntOrNull() }
    }

    /**
     * Extracts the build/patch number from a release tag like "v1.0.44" -> 44.
     */
    fun parseBuildNumber(tag: String): Int {
        val segs = parseVersionSegments(tag)
        return segs.lastOrNull() ?: 0
    }

    /**
     * Returns true when [remoteTag] represents a strictly newer version than [currentVersion].
     */
    fun isNewerVersion(remoteTag: String, currentVersion: String): Boolean {
        val remote = parseVersionSegments(remoteTag)
        val current = parseVersionSegments(currentVersion)
        if (remote.isEmpty()) return false
        if (current.isEmpty()) return true
        val maxLen = maxOf(remote.size, current.size)
        for (i in 0 until maxLen) {
            val r = remote.getOrElse(i) { 0 }
            val c = current.getOrElse(i) { 0 }
            if (r != c) return r > c
        }
        return false
    }

    suspend fun checkForUpdate(
        apiUrl: String = GITHUB_LATEST_RELEASE_API
    ): UpdateInfo = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(apiUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 15_000
                readTimeout = 30_000
                instanceFollowRedirects = true
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "KAEL-MobLab-Android")
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val raw = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                return@withContext UpdateInfo(
                    ok = false,
                    releaseUrl = GITHUB_RELEASES_URL,
                    error = "GitHub API HTTP $code"
                )
            }
            val obj = JSONObject(raw)
            val tag = obj.optString("tag_name", "").trim()
            val name = obj.optString("name", tag).ifBlank { tag }
            val body = obj.optString("body", "").trim()
            val htmlUrl = obj.optString("html_url", GITHUB_RELEASES_URL)
            val assets = obj.optJSONArray("assets")

            var bestDownloadUrl = ""
            var bestSize = 0L
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val assetName = asset.optString("name", "")
                    val url = asset.optString("browser_download_url", "")
                    val size = asset.optLong("size", 0L)
                    if (assetName.endsWith(".apk", ignoreCase = true) && url.isNotBlank()) {
                        // Prefer named KAEL-MobLab-*.apk over generic app-debug.apk
                        if (bestDownloadUrl.isBlank() || assetName.startsWith("KAEL-MobLab", ignoreCase = true)) {
                            bestDownloadUrl = url
                            bestSize = size
                        }
                    }
                }
            }

            UpdateInfo(
                ok = tag.isNotBlank(),
                tag = tag,
                name = name,
                buildNumber = parseBuildNumber(tag),
                changelog = body,
                downloadUrl = bestDownloadUrl,
                releaseUrl = htmlUrl,
                apkSizeBytes = bestSize,
                directDownloadAvailable = bestDownloadUrl.isNotBlank(),
                error = if (tag.isBlank()) "No release tag found" else null
            )
        } catch (e: Throwable) {
            UpdateInfo(
                ok = false,
                releaseUrl = GITHUB_RELEASES_URL,
                error = e.message ?: "Network error while checking updates"
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun openConnectionFollowingRedirects(startUrl: String, maxRedirects: Int = 5): HttpURLConnection {
        var currentUrl = startUrl
        repeat(maxRedirects) {
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 20_000
                readTimeout = 90_000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "KAEL-MobLab-Android")
            }
            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                code == HttpURLConnection.HTTP_MOVED_TEMP ||
                code == HttpURLConnection.HTTP_SEE_OTHER ||
                code == 307 || code == 308
            ) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank()) throw IllegalStateException("Redirect missing Location header")
                currentUrl = URL(URL(currentUrl), loc).toString()
            } else {
                return conn
            }
        }
        throw IllegalStateException("Too many redirects while downloading APK")
    }

    suspend fun downloadAndInstallApk(
        context: Context,
        downloadUrl: String,
        onProgress: (Float) -> Unit
    ): Result<String> = withContext(Dispatchers.IO) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            try {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(permIntent)
            } catch (_: Throwable) {}
            return@withContext Result.failure(
                IllegalStateException("Allow 'Install unknown apps' for KAEL MobLab in Settings, then tap Update Now again.")
            )
        }

        var conn: HttpURLConnection? = null
        try {
            conn = openConnectionFollowingRedirects(downloadUrl)
            val code = conn.responseCode
            if (code !in 200..299) {
                return@withContext Result.failure(
                    IllegalStateException("HTTP $code: APK download unavailable")
                )
            }
            val ctype = conn.contentType.orEmpty().lowercase()
            if (ctype.contains("json") || ctype.contains("text/html") || ctype.contains("text/plain")) {
                return@withContext Result.failure(
                    IllegalStateException("Server returned metadata instead of an APK file.")
                )
            }

            val total = conn.contentLengthLong.coerceAtLeast(1L)
            val outDir = File(context.cacheDir, "updates").apply { mkdirs() }
            val apkFile = File(outDir, "KAEL-MobLab-latest.apk")

            conn.inputStream.use { input ->
                FileOutputStream(apkFile).use { output ->
                    val buf = ByteArray(32 * 1024)
                    var copied = 0L
                    var lastReportMs = 0L
                    while (true) {
                        val r = input.read(buf)
                        if (r <= 0) break
                        output.write(buf, 0, r)
                        copied += r
                        val now = System.currentTimeMillis()
                        if (now - lastReportMs >= 100L || copied >= total) {
                            lastReportMs = now
                            onProgress((copied.toFloat() / total.toFloat()).coerceIn(0f, 1f))
                        }
                    }
                    output.flush()
                }
            }

            if (apkFile.length() < 1_000_000L) {
                apkFile.delete()
                return@withContext Result.failure(
                    IllegalStateException("Downloaded file is too small to be a valid APK (${apkFile.length()} bytes).")
                )
            }

            val header = ByteArray(2)
            FileInputStream(apkFile).use { it.read(header) }
            if (header[0] != 0x50.toByte() || header[1] != 0x4B.toByte()) {
                apkFile.delete()
                return@withContext Result.failure(
                    IllegalStateException("Downloaded file is not a valid Android APK archive.")
                )
            }

            onProgress(1f)
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(installIntent)
            Result.success("Installer opened for ${apkFile.name}")
        } catch (e: Throwable) {
            Result.failure(e)
        } finally {
            conn?.disconnect()
        }
    }
}
