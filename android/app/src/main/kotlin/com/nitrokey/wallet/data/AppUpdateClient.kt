package com.nitrokey.wallet.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

data class SemVer(
    val major: Int,
    val minor: Int,
    val patch: Int,
) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int {
        if (major != other.major) return major.compareTo(other.major)
        if (minor != other.minor) return minor.compareTo(other.minor)
        return patch.compareTo(other.patch)
    }
}

data class AppUpdateAsset(
    val name: String,
    val sizeBytes: Long,
    val downloadUrl: String,
)

data class AppUpdateRelease(
    val tagName: String,
    val title: String,
    val releaseNotes: String,
    val publishedAt: String?,
    val htmlUrl: String,
    val apkAsset: AppUpdateAsset?,
    val sha256SumsUrl: String?,
)

sealed class AppUpdateCheckResult {
    data class UpToDate(
        val latestTag: String,
        val releaseUrl: String,
    ) : AppUpdateCheckResult()

    data class UpdateAvailable(
        val release: AppUpdateRelease,
    ) : AppUpdateCheckResult()
}

data class VerifiedUpdateApk(
    val file: File,
    val sha256Hex: String,
    val tagName: String,
)

sealed class AppUpdateException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {
    class NetworkPermissionDeniedException(
        message: String = "系统已关闭本应用的网络权限（Network），请在系统设置中允许联网后重试",
        cause: Throwable? = null,
    ) : AppUpdateException(message, cause)

    class UntrustedHostException(
        message: String,
    ) : AppUpdateException(message)

    class ChecksumMissingException(
        message: String = "该 Release 缺少 SHA256SUMS.txt 或对应安装包校验条目，已拒绝自动下载安装",
    ) : AppUpdateException(message)

    class ChecksumMismatchException(
        expectedHex: String,
        actualHex: String,
    ) : AppUpdateException("安装包 SHA-256 校验失败（预期 ${expectedHex.take(12)}…，实际 ${actualHex.take(12)}…），已删除损坏文件")

    class HttpStatusException(
        val statusCode: Int,
        message: String,
    ) : AppUpdateException(message)

    class NetworkIoException(
        message: String,
        cause: Throwable? = null,
    ) : AppUpdateException(message, cause)
}

@Serializable
data class GitHubReleaseAssetDto(
    val name: String = "",
    val size: Long = 0L,
    @SerialName("browser_download_url") val browserDownloadUrl: String = "",
)

@Serializable
data class GitHubReleaseDto(
    @SerialName("tag_name") val tagName: String = "",
    val name: String? = null,
    val body: String? = null,
    val draft: Boolean = false,
    val prerelease: Boolean = false,
    @SerialName("html_url") val htmlUrl: String? = null,
    @SerialName("published_at") val publishedAt: String? = null,
    val assets: List<GitHubReleaseAssetDto> = emptyList(),
)

/**
 * Checks GitHub Releases for `Wenpiner/NitrokeyHSM2-Wallet`, validates redirects against
 * trusted GitHub HTTPS hosts, downloads `SHA256SUMS.txt`, and verifies the APK SHA-256
 * digest before handing off to Android's package installer.
 */
class AppUpdateClient(
    httpClient: OkHttpClient = defaultOkHttpClient(),
    private val latestReleaseUrl: String = LATEST_RELEASE_API_URL,
    private val requireTrustedGitHubHost: Boolean = true,
) {
    private val safeClient: OkHttpClient = httpClient.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    suspend fun checkLatestRelease(
        currentVersionName: String,
        isDebugBuild: Boolean,
    ): AppUpdateCheckResult {
        val headers = mapOf(
            "Accept" to "application/vnd.github+json",
            "X-GitHub-Api-Version" to "2022-11-28",
            "User-Agent" to "NitrokeyHSM2-Wallet-Android/$currentVersionName",
        )
        val rawJson = executeGetWithValidatedRedirects(latestReleaseUrl, headers).use { resp ->
            resp.body?.string().orEmpty()
        }
        val dto = json.decodeFromString<GitHubReleaseDto>(rawJson)
        val cleanUrl = sanitizeReleaseHtmlUrl(dto.htmlUrl)

        if (dto.draft || dto.prerelease || !isRemoteNewer(currentVersionName, dto.tagName)) {
            return AppUpdateCheckResult.UpToDate(
                latestTag = dto.tagName.ifBlank { "v$currentVersionName" },
                releaseUrl = cleanUrl,
            )
        }

        val apkAsset = selectApkAsset(dto.assets, isDebugBuild)
        val sha256SumsUrl = dto.assets
            .firstOrNull { it.name.equals(SHA256SUMS_NAME, ignoreCase = true) }
            ?.browserDownloadUrl
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

        return AppUpdateCheckResult.UpdateAvailable(
            release = AppUpdateRelease(
                tagName = dto.tagName,
                title = dto.name?.trim()?.takeIf { it.isNotEmpty() } ?: dto.tagName,
                releaseNotes = dto.body?.trim().orEmpty(),
                publishedAt = dto.publishedAt,
                htmlUrl = cleanUrl,
                apkAsset = apkAsset,
                sha256SumsUrl = sha256SumsUrl,
            ),
        )
    }

    suspend fun downloadAndVerifyApk(
        release: AppUpdateRelease,
        updatesDir: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ): VerifiedUpdateApk {
        val apkAsset = release.apkAsset
            ?: throw AppUpdateException.NetworkIoException("该版本未提供匹配的 APK 安装包资产")
        val sumsUrl = release.sha256SumsUrl
            ?: throw AppUpdateException.ChecksumMissingException()

        val sumsHeaders = mapOf(
            "User-Agent" to "NitrokeyHSM2-Wallet-Android",
        )
        val sumsText = executeGetWithValidatedRedirects(sumsUrl, sumsHeaders).use { resp ->
            resp.body?.string().orEmpty()
        }
        val sumsMap = parseSha256Sums(sumsText)
        val expectedSha256 = sumsMap[apkAsset.name]
            ?: throw AppUpdateException.ChecksumMissingException(
                "SHA256SUMS.txt 中未找到 ${apkAsset.name} 的校验值，已拒绝安装",
            )

        return withContext(Dispatchers.IO) {
            if (!updatesDir.exists() && !updatesDir.mkdirs()) {
                throw AppUpdateException.NetworkIoException("无法创建更新缓存目录：${updatesDir.absolutePath}")
            }
            updatesDir.listFiles()?.forEach { existing ->
                if (existing.isFile && (existing.name.endsWith(".apk") || existing.name.endsWith(".part"))) {
                    existing.delete()
                }
            }

            val partFile = File(updatesDir, "${apkAsset.name}.part")
            val finalFile = File(updatesDir, apkAsset.name)

            try {
                executeGetWithValidatedRedirects(apkAsset.downloadUrl, sumsHeaders).use { resp ->
                    val body = resp.body
                        ?: throw AppUpdateException.NetworkIoException("下载响应体为空")
                    val totalBytes = body.contentLength().takeIf { it > 0L } ?: apkAsset.sizeBytes
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buf = ByteArray(8 * 1024)
                    var downloaded = 0L

                    body.byteStream().use { input ->
                        FileOutputStream(partFile).use { output ->
                            while (true) {
                                currentCoroutineContext().ensureActive()
                                val read = input.read(buf)
                                if (read < 0) break
                                if (read > 0) {
                                    output.write(buf, 0, read)
                                    digest.update(buf, 0, read)
                                    downloaded += read
                                    onProgress(downloaded, totalBytes)
                                }
                            }
                            output.flush()
                        }
                    }

                    val actualSha256 = digest.digest().joinToString("") { "%02x".format(it) }
                    if (!actualSha256.equals(expectedSha256, ignoreCase = true)) {
                        partFile.delete()
                        throw AppUpdateException.ChecksumMismatchException(expectedSha256, actualSha256)
                    }

                    if (finalFile.exists()) {
                        finalFile.delete()
                    }
                    if (!partFile.renameTo(finalFile)) {
                        throw AppUpdateException.NetworkIoException("无法保存已校验的安装包文件")
                    }
                    VerifiedUpdateApk(
                        file = finalFile,
                        sha256Hex = actualSha256,
                        tagName = release.tagName,
                    )
                }
            } catch (e: CancellationException) {
                partFile.delete()
                throw e
            } catch (e: AppUpdateException) {
                partFile.delete()
                throw e
            } catch (t: Throwable) {
                partFile.delete()
                throw classifyNetworkFailure(t)
            }
        }
    }

    private suspend fun executeGetWithValidatedRedirects(
        initialUrl: String,
        headers: Map<String, String>,
        maxRedirects: Int = 5,
    ): Response {
        var currentUrl = initialUrl
        for (hop in 0..maxRedirects) {
            val parsed = currentUrl.toHttpUrlOrNull()
                ?: throw AppUpdateException.UntrustedHostException("无效的下载 URL：$currentUrl")
            validateRequestUrl(parsed)

            val reqBuilder = Request.Builder().url(parsed).get()
            for ((k, v) in headers) {
                reqBuilder.header(k, v)
            }

            val resp = try {
                safeClient.newCall(reqBuilder.build()).awaitResponse()
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                throw classifyNetworkFailure(t)
            }

            if (resp.isRedirect) {
                val location = resp.header("Location")?.trim()
                resp.close()
                if (location.isNullOrEmpty()) {
                    throw AppUpdateException.HttpStatusException(resp.code, "重定向缺少 Location 头")
                }
                val resolved = parsed.resolve(location)
                    ?: throw AppUpdateException.UntrustedHostException("无效的重定向目标：$location")
                validateRequestUrl(resolved)
                currentUrl = resolved.toString()
                continue
            }

            if (resp.code == 403 || resp.code == 429) {
                val code = resp.code
                resp.close()
                throw AppUpdateException.HttpStatusException(
                    code,
                    if (code == 429) "GitHub API 请求过于频繁（HTTP 429），请稍后重试"
                    else "GitHub API 暂时受限（HTTP 403），可直接打开 GitHub 发布页查看",
                )
            }
            if (!resp.isSuccessful) {
                val code = resp.code
                resp.close()
                throw AppUpdateException.HttpStatusException(code, "GitHub 请求失败（HTTP $code）")
            }
            return resp
        }
        throw AppUpdateException.UntrustedHostException("下载重定向次数超过安全限制")
    }

    private fun validateRequestUrl(url: HttpUrl) {
        if (requireTrustedGitHubHost && !isAllowedGitHubDownloadUrl(url)) {
            throw AppUpdateException.UntrustedHostException("已阻断非受信 GitHub 域名请求：${url.host}")
        }
        if (url.username.isNotEmpty() || url.password.isNotEmpty()) {
            throw AppUpdateException.UntrustedHostException("URL 不允许包含凭据信息")
        }
    }

    private suspend fun Call.awaitResponse(): Response = suspendCancellableCoroutine { cont ->
        cont.invokeOnCancellation { cancel() }
        enqueue(
            object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) cont.resumeWithException(e)
                }

                override fun onResponse(call: Call, response: Response) {
                    if (cont.isActive) cont.resume(response) else response.close()
                }
            },
        )
    }

    companion object {
        const val GITHUB_OWNER = "Wenpiner"
        const val GITHUB_REPO = "NitrokeyHSM2-Wallet"
        const val RELEASES_PAGE_URL = "https://github.com/$GITHUB_OWNER/$GITHUB_REPO/releases"
        const val LATEST_RELEASE_API_URL =
            "https://api.github.com/repos/$GITHUB_OWNER/$GITHUB_REPO/releases/latest"
        const val RELEASE_APK_NAME = "nitrokey-hsm2-wallet-arm64-v8a-release.apk"
        const val DEBUG_APK_NAME = "nitrokey-hsm2-wallet-arm64-v8a-debug.apk"
        const val SHA256SUMS_NAME = "SHA256SUMS.txt"

        private val SEMVER_REGEX = Regex("""^(?:android-)?[vV]?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?$""")
        private val SHA256_LINE_REGEX = Regex("""^([0-9a-fA-F]{64})\s+\*?(.+)$""")
        private const val EACCES = 13
        private const val EPERM = 1

        fun defaultOkHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()

        fun parseSemVer(raw: String): SemVer? {
            val match = SEMVER_REGEX.matchEntire(raw.trim()) ?: return null
            val major = match.groupValues[1].toIntOrNull() ?: return null
            val minor = match.groupValues[2].toIntOrNull() ?: return null
            val patch = match.groupValues[3].takeIf { it.isNotEmpty() }?.toIntOrNull() ?: 0
            return SemVer(major, minor, patch)
        }

        fun isRemoteNewer(currentVersion: String, remoteTag: String): Boolean {
            val cur = parseSemVer(currentVersion) ?: return false
            val rem = parseSemVer(remoteTag) ?: return false
            return rem > cur
        }

        fun parseSha256Sums(content: String): Map<String, String> {
            val out = linkedMapOf<String, String>()
            for (line in content.lineSequence()) {
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                val match = SHA256_LINE_REGEX.matchEntire(trimmed) ?: continue
                val hash = match.groupValues[1].lowercase()
                val fileName = match.groupValues[2].trim().removePrefix("./")
                if (fileName.isNotEmpty()) {
                    out[fileName] = hash
                }
            }
            return out
        }

        fun isAllowedGitHubDownloadUrl(url: HttpUrl): Boolean {
            if (!url.isHttps) return false
            if (url.username.isNotEmpty() || url.password.isNotEmpty()) return false
            val host = url.host.lowercase()
            return host == "github.com" ||
                host == "api.github.com" ||
                host.endsWith(".githubusercontent.com")
        }

        fun sanitizeReleaseHtmlUrl(raw: String?): String {
            val trimmed = raw?.trim().orEmpty()
            val expectedPrefix = "https://github.com/$GITHUB_OWNER/$GITHUB_REPO/"
            return if (trimmed.startsWith(expectedPrefix)) trimmed else RELEASES_PAGE_URL
        }

        fun selectApkAsset(
            assets: List<GitHubReleaseAssetDto>,
            isDebugBuild: Boolean,
        ): AppUpdateAsset? {
            val targetExact = if (isDebugBuild) DEBUG_APK_NAME else RELEASE_APK_NAME
            val chosen = assets.firstOrNull { it.name == targetExact }
                ?: if (isDebugBuild) {
                    assets.firstOrNull { it.name.endsWith("-debug.apk") }
                } else {
                    assets.firstOrNull {
                        it.name.endsWith("-release.apk") &&
                            !it.name.contains("unsigned", ignoreCase = true) &&
                            !it.name.contains("debug", ignoreCase = true)
                    }
                }
                ?: return null
            val url = chosen.browserDownloadUrl.trim()
            if (url.isEmpty()) return null
            return AppUpdateAsset(
                name = chosen.name,
                sizeBytes = chosen.size,
                downloadUrl = url,
            )
        }

        private fun classifyNetworkFailure(t: Throwable): AppUpdateException {
            var cur: Throwable? = t
            while (cur != null) {
                if (isPermissionDeniedThrowable(cur)) {
                    return AppUpdateException.NetworkPermissionDeniedException(cause = t)
                }
                cur = cur.cause
            }
            return AppUpdateException.NetworkIoException(t.message ?: "网络请求失败", t)
        }

        private fun isPermissionDeniedThrowable(t: Throwable): Boolean {
            if (t is SecurityException) return true
            if (t.javaClass.name == "android.system.ErrnoException") {
                val errno = runCatching { t.javaClass.getField("errno").getInt(t) }.getOrNull()
                if (errno == EACCES || errno == EPERM) return true
            }
            val msg = t.message.orEmpty()
            return msg.contains("EACCES", ignoreCase = true) ||
                msg.contains("EPERM", ignoreCase = true) ||
                msg.contains("Permission denied", ignoreCase = true) ||
                msg.contains("Operation not permitted", ignoreCase = true)
        }
    }
}
