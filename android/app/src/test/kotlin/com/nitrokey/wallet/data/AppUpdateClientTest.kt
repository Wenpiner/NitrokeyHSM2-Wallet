package com.nitrokey.wallet.data

import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class AppUpdateClientTest {

    private lateinit var server: MockWebServer
    private lateinit var tempDir: File

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        tempDir = Files.createTempDirectory("nitrokey-update-test").toFile()
    }

    @After
    fun tearDown() {
        server.shutdown()
        tempDir.deleteRecursively()
    }

    @Test
    fun `parseSemVer and isRemoteNewer handle android-v tags cleanly`() {
        assertEquals(SemVer(0, 1, 3), AppUpdateClient.parseSemVer("android-v0.1.3"))
        assertEquals(SemVer(1, 2, 0), AppUpdateClient.parseSemVer("v1.2"))
        assertNull(AppUpdateClient.parseSemVer("android-build-42"))

        assertTrue(AppUpdateClient.isRemoteNewer("0.1.3", "android-v0.1.4"))
        assertTrue(AppUpdateClient.isRemoteNewer("0.1.3", "v0.2.0"))
        assertFalse(AppUpdateClient.isRemoteNewer("0.1.3", "android-v0.1.3"))
        assertFalse(AppUpdateClient.isRemoteNewer("0.1.4", "android-v0.1.3"))
    }

    @Test
    fun `parseSha256Sums parses GNU coreutils format`() {
        val text = """
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  nitrokey-hsm2-wallet-arm64-v8a-debug.apk
            bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *./nitrokey-hsm2-wallet-arm64-v8a-release.apk
        """.trimIndent()
        val map = AppUpdateClient.parseSha256Sums(text)
        assertEquals("a".repeat(64), map["nitrokey-hsm2-wallet-arm64-v8a-debug.apk"])
        assertEquals("b".repeat(64), map["nitrokey-hsm2-wallet-arm64-v8a-release.apk"])
    }

    @Test
    fun `isAllowedGitHubDownloadUrl and sanitizeReleaseHtmlUrl enforce fixed GitHub repo`() {
        assertTrue(
            AppUpdateClient.isAllowedGitHubDownloadUrl(
                "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/download/android-v0.1.3/app.apk".toHttpUrl(),
            ),
        )
        assertTrue(
            AppUpdateClient.isAllowedGitHubDownloadUrl(
                "https://objects.githubusercontent.com/github-production-release-asset-123/app.apk".toHttpUrl(),
            ),
        )
        assertFalse(
            AppUpdateClient.isAllowedGitHubDownloadUrl(
                "http://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases".toHttpUrl(),
            ),
        )
        assertFalse(
            AppUpdateClient.isAllowedGitHubDownloadUrl(
                "https://evil.example.com/app.apk".toHttpUrl(),
            ),
        )

        assertEquals(
            "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/tag/android-v0.1.4",
            AppUpdateClient.sanitizeReleaseHtmlUrl(
                "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/tag/android-v0.1.4",
            ),
        )
        assertEquals(
            AppUpdateClient.RELEASES_PAGE_URL,
            AppUpdateClient.sanitizeReleaseHtmlUrl("https://evil.example.com/phish"),
        )
    }

    @Test
    fun `checkLatestRelease detects newer release and selects release or debug APK`() = runBlocking {
        val releaseJson = """
            {
              "tag_name": "android-v0.1.4",
              "name": "android-v0.1.4",
              "body": "Bug fixes and scanner support",
              "draft": false,
              "prerelease": false,
              "html_url": "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/tag/android-v0.1.4",
              "published_at": "2026-12-07T08:00:00Z",
              "assets": [
                {
                  "name": "nitrokey-hsm2-wallet-arm64-v8a-debug.apk",
                  "size": 1000,
                  "browser_download_url": "${server.url("/debug.apk")}"
                },
                {
                  "name": "nitrokey-hsm2-wallet-arm64-v8a-release-unsigned.apk",
                  "size": 500,
                  "browser_download_url": "${server.url("/unsigned.apk")}"
                },
                {
                  "name": "nitrokey-hsm2-wallet-arm64-v8a-release.apk",
                  "size": 600,
                  "browser_download_url": "${server.url("/release.apk")}"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 120,
                  "browser_download_url": "${server.url("/SHA256SUMS.txt")}"
                }
              ]
            }
        """.trimIndent()

        server.enqueue(MockResponse().setResponseCode(200).setBody(releaseJson))
        val client = AppUpdateClient(
            latestReleaseUrl = server.url("/releases/latest").toString(),
            requireTrustedGitHubHost = false,
        )

        val releaseResult = client.checkLatestRelease("0.1.3", isDebugBuild = false)
        assertTrue(releaseResult is AppUpdateCheckResult.UpdateAvailable)
        val release = (releaseResult as AppUpdateCheckResult.UpdateAvailable).release
        assertEquals("android-v0.1.4", release.tagName)
        assertEquals(AppUpdateClient.RELEASE_APK_NAME, release.apkAsset?.name)
        assertNotNull(release.sha256SumsUrl)

        server.enqueue(MockResponse().setResponseCode(200).setBody(releaseJson))
        val debugResult = client.checkLatestRelease("0.1.3", isDebugBuild = true)
        assertEquals(
            AppUpdateClient.DEBUG_APK_NAME,
            (debugResult as AppUpdateCheckResult.UpdateAvailable).release.apkAsset?.name,
        )

        server.enqueue(MockResponse().setResponseCode(200).setBody(releaseJson))
        val upToDate = client.checkLatestRelease("0.1.4", isDebugBuild = false)
        assertTrue(upToDate is AppUpdateCheckResult.UpToDate)
    }

    @Test
    fun `downloadAndVerifyApk follows redirect, verifies SHA-256, and rejects tampered APK`() = runBlocking {
        val apkBytes = "mock-signed-apk-payload".toByteArray(Charsets.UTF_8)
        val expectedSha = MessageDigest.getInstance("SHA-256")
            .digest(apkBytes)
            .joinToString("") { "%02x".format(it) }

        val release = AppUpdateRelease(
            tagName = "android-v0.1.4",
            title = "android-v0.1.4",
            releaseNotes = "",
            publishedAt = null,
            htmlUrl = AppUpdateClient.RELEASES_PAGE_URL,
            apkAsset = AppUpdateAsset(
                name = AppUpdateClient.RELEASE_APK_NAME,
                sizeBytes = apkBytes.size.toLong(),
                downloadUrl = server.url("/download/release.apk").toString(),
            ),
            sha256SumsUrl = server.url("/download/SHA256SUMS.txt").toString(),
        )

        // 1. Valid checksum + 302 redirect
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setBody("$expectedSha  ${AppUpdateClient.RELEASE_APK_NAME}\n"),
        )
        server.enqueue(
            MockResponse().setResponseCode(302)
                .addHeader("Location", server.url("/cdn/release.apk").toString()),
        )
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setBody(String(apkBytes, Charsets.UTF_8)),
        )

        val client = AppUpdateClient(
            latestReleaseUrl = server.url("/releases/latest").toString(),
            requireTrustedGitHubHost = false,
        )
        val verified = client.downloadAndVerifyApk(release, tempDir)
        assertEquals(expectedSha, verified.sha256Hex)
        assertTrue(verified.file.exists())

        // 2. Tampered APK fails checksum and deletes .part file
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setBody("$expectedSha  ${AppUpdateClient.RELEASE_APK_NAME}\n"),
        )
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setBody("tampered-apk-payload"),
        )
        var mismatchThrown = false
        try {
            client.downloadAndVerifyApk(release, tempDir)
        } catch (_: AppUpdateException.ChecksumMismatchException) {
            mismatchThrown = true
        }
        assertTrue(mismatchThrown)
        assertFalse(File(tempDir, "${AppUpdateClient.RELEASE_APK_NAME}.part").exists())

        // 3. Missing entry in SHA256SUMS.txt throws ChecksumMissingException
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setBody("$expectedSha  other-file.apk\n"),
        )
        var missingThrown = false
        try {
            client.downloadAndVerifyApk(release, tempDir)
        } catch (_: AppUpdateException.ChecksumMissingException) {
            missingThrown = true
        }
        assertTrue(missingThrown)
    }
}
