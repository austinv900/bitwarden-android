package com.x8bit.bitwarden.data.credentials.manager

import android.content.pm.Signature
import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.util.asFailure
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.network.model.DigitalAssetLinkCheckResponseJson
import com.bitwarden.network.service.DigitalAssetLinkService
import com.x8bit.bitwarden.data.credentials.model.ValidateOriginResult
import com.x8bit.bitwarden.data.credentials.repository.PrivilegedAppRepository
import com.x8bit.bitwarden.data.platform.manager.AssetManager
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.io.IOException
import java.security.MessageDigest

class OriginManagerTest {

    private val mockAssetManager = mockk<AssetManager>()
    private val mockDigitalAssetLinkService = mockk<DigitalAssetLinkService>()
    private val mockPrivilegedAppInfo = mockk<CallingAppInfo> {
        every { isOriginPopulated() } returns true
        every { packageName } returns DEFAULT_PACKAGE_NAME
        every { getOrigin(any()) } returns DEFAULT_ORIGIN
    }
    private val mockNonPrivilegedAppInfo = mockk<CallingAppInfo> {
        every { isOriginPopulated() } returns false
        every { packageName } returns DEFAULT_PACKAGE_NAME
        every { getOrigin(any()) } returns null
        every { signingInfo } returns mockk {
            every { apkContentsSigners } returns arrayOf(Signature(DEFAULT_APP_SIGNATURE))
            every { hasMultipleSigners() } returns false
        }
    }
    private val mockPrivilegedAppRepository = mockk<PrivilegedAppRepository>()
    private val mockMessageDigest = mockk<MessageDigest> {
        every { digest(any()) } returns DEFAULT_APP_SIGNATURE.toByteArray()
    }
    private var assetLinksHandler: (Request) -> Response = { request ->
        error("Unexpected asset links request: ${request.url}")
    }
    private val okHttpClient = OkHttpClient.Builder()
        .addInterceptor { chain -> assetLinksHandler(chain.request()) }
        .build()

    private val originManager = OriginManagerImpl(
        assetManager = mockAssetManager,
        digitalAssetLinkService = mockDigitalAssetLinkService,
        privilegedAppRepository = mockPrivilegedAppRepository,
        dispatcherManager = FakeDispatcherManager(),
        okHttpClient = okHttpClient,
    )

    @BeforeEach
    fun setUp() {
        assetLinksHandler = { request ->
            error("Unexpected asset links request: ${request.url}")
        }
        mockkStatic(
            MessageDigest::class,
            Base64::class,
        )
        every { MessageDigest.getInstance(any()) } returns mockMessageDigest
    }

    @AfterEach
    fun tearDown() {
        unmockkStatic(
            MessageDigest::class,
            Base64::class,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return Success when calling app is Privileged and is in Google allow list`() =
        runTest {
            coEvery {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            } returns DEFAULT_ALLOW_LIST.asSuccess()

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_ORIGIN,
                callingAppInfo = mockPrivilegedAppInfo,
                bypassAssetLinksValidation = false,
            )
            coVerify(exactly = 1) {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            }
            assertEquals(
                ValidateOriginResult.Success("https://$DEFAULT_ORIGIN"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return Success when calling app is Privileged and is in the Community allow list but not the Google allow list`() =
        runTest {
            coEvery {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            } returns FAIL_ALLOW_LIST.asSuccess()
            coEvery {
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
            } returns DEFAULT_ALLOW_LIST.asSuccess()

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_ORIGIN,
                callingAppInfo = mockPrivilegedAppInfo,
                bypassAssetLinksValidation = false,
            )
            coVerify(exactly = 1) {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
            }
            assertEquals(
                ValidateOriginResult.Success(DEFAULT_ORIGIN),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return Success when calling app is Privileged and is in the User Trust list`() =
        runTest {
            coEvery {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            } returns FAIL_ALLOW_LIST.asSuccess()
            coEvery {
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
            } returns FAIL_ALLOW_LIST.asSuccess()
            coEvery {
                mockPrivilegedAppRepository.getUserTrustedAllowListJson()
            } returns DEFAULT_ALLOW_LIST

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_ORIGIN,
                callingAppInfo = mockPrivilegedAppInfo,
                bypassAssetLinksValidation = false,
            )
            coVerify(exactly = 1) {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
                mockPrivilegedAppRepository.getUserTrustedAllowListJson()
            }
            assertEquals(
                ValidateOriginResult.Success("https://$DEFAULT_ORIGIN"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return ApplicationNotFound when calling app is Privileged but not present in an allow list`() =
        runTest {
            coEvery {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            } returns FAIL_ALLOW_LIST.asSuccess()
            coEvery {
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
            } returns FAIL_ALLOW_LIST.asSuccess()
            coEvery {
                mockPrivilegedAppRepository.getUserTrustedAllowListJson()
            } returns FAIL_ALLOW_LIST

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_ORIGIN,
                callingAppInfo = mockPrivilegedAppInfo,
                bypassAssetLinksValidation = false,
            )

            coVerify(exactly = 1) {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
                mockAssetManager.readAsset(COMMUNITY_ALLOW_LIST_FILENAME)
            }
            assertEquals(
                ValidateOriginResult.Error.PrivilegedAppNotAllowed,
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return Success when calling app is NonPrivileged and has a valid asset link entry`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns DEFAULT_ASSET_LINKS_CHECK_RESPONSE.asSuccess()

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_RELYING_PARTY_ID,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = false,
            )

            assertEquals(
                ValidateOriginResult.Success(null),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return PasskeysNotSupportedForApp when calling app is NonPrivileged but signature does not match asset link entry`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns DEFAULT_ASSET_LINKS_CHECK_RESPONSE
                .copy(linked = false)
                .asSuccess()

            assertEquals(
                ValidateOriginResult.Error.PasskeyNotSupportedForApp,
                originManager.validateOrigin(
                    relyingPartyId = DEFAULT_RELYING_PARTY_ID,
                    callingAppInfo = mockNonPrivilegedAppInfo,
                    bypassAssetLinksValidation = false,
                ),
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return AssetLinkNotFound when calling app is NonPrivileged and asset link does not exist`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns RuntimeException().asFailure()

            assertEquals(
                ValidateOriginResult.Error.AssetLinkNotFound,
                originManager.validateOrigin(
                    relyingPartyId = DEFAULT_RELYING_PARTY_ID,
                    callingAppInfo = mockNonPrivilegedAppInfo,
                    bypassAssetLinksValidation = false,
                ),
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return Success with a null origin when asset links pass and bypass is set`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns DEFAULT_ASSET_LINKS_CHECK_RESPONSE.asSuccess()

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_RELYING_PARTY_ID,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(ValidateOriginResult.Success(null), result)
            coVerify(exactly = 1) {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return the web origin when the signature does not match and bypass is set`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns DEFAULT_ASSET_LINKS_CHECK_RESPONSE
                .copy(linked = false)
                .asSuccess()
            stubResolvedAssetLinksUrl(
                finalUrl = "https://$DEFAULT_RELYING_PARTY_ID/.well-known/assetlinks.json",
            )

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_RELYING_PARTY_ID,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://$DEFAULT_RELYING_PARTY_ID"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should return the web origin when asset links are missing and bypass is set`() =
        runTest {
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$DEFAULT_RELYING_PARTY_ID",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns RuntimeException().asFailure()
            stubResolvedAssetLinksUrl(
                finalUrl = "https://$DEFAULT_RELYING_PARTY_ID/.well-known/assetlinks.json",
            )

            val result = originManager.validateOrigin(
                relyingPartyId = "https://$DEFAULT_RELYING_PARTY_ID",
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://$DEFAULT_RELYING_PARTY_ID"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should use the redirected asset links host when the check fails and bypass is set`() =
        runTest {
            val relyingPartyId = "statefarm.com"
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$relyingPartyId",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns RuntimeException().asFailure()
            assetLinksHandler = { request ->
                assertEquals(
                    "https://$relyingPartyId/.well-known/assetlinks.json",
                    request.url.toString(),
                )
                assertEquals("GET", request.method)
                assetLinksResponse(
                    request = request,
                    finalUrl = "https://www.statefarm.com/.well-known/assetlinks.json",
                )
            }

            val result = originManager.validateOrigin(
                relyingPartyId = relyingPartyId,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://www.statefarm.com"),
                result,
            )
        }

    @Test
    fun `validateOrigin should keep a non-default port from the redirected asset links host`() =
        runTest {
            val relyingPartyId = "example.com"
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$relyingPartyId",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns DEFAULT_ASSET_LINKS_CHECK_RESPONSE
                .copy(linked = false)
                .asSuccess()
            stubResolvedAssetLinksUrl(
                finalUrl = "https://auth.example.com:8443/.well-known/assetlinks.json",
            )

            val result = originManager.validateOrigin(
                relyingPartyId = relyingPartyId,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://auth.example.com:8443"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should keep the relying party origin when the asset links redirect cannot be resolved`() =
        runTest {
            val relyingPartyId = "statefarm.com"
            coEvery {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = "https://$relyingPartyId",
                    targetPackageName = DEFAULT_PACKAGE_NAME,
                    targetCertificateFingerprint = DEFAULT_CERT_FINGERPRINT,
                    relations = listOf("delegate_permission/common.handle_all_urls"),
                )
            } returns RuntimeException().asFailure()
            assetLinksHandler = { throw IOException("network down") }

            val result = originManager.validateOrigin(
                relyingPartyId = relyingPartyId,
                callingAppInfo = mockNonPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://$relyingPartyId"),
                result,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `validateOrigin should still validate privileged app signatures when bypass is set`() =
        runTest {
            coEvery {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            } returns DEFAULT_ALLOW_LIST.asSuccess()

            val result = originManager.validateOrigin(
                relyingPartyId = DEFAULT_ORIGIN,
                callingAppInfo = mockPrivilegedAppInfo,
                bypassAssetLinksValidation = true,
            )

            assertEquals(
                ValidateOriginResult.Success("https://$DEFAULT_ORIGIN"),
                result,
            )
            coVerify(exactly = 1) {
                mockAssetManager.readAsset(GOOGLE_ALLOW_LIST_FILENAME)
            }
            coVerify(exactly = 0) {
                mockDigitalAssetLinkService.checkDigitalAssetLinksRelations(
                    sourceWebSite = any(),
                    targetPackageName = any(),
                    targetCertificateFingerprint = any(),
                    relations = any(),
                )
            }
        }

    private fun stubResolvedAssetLinksUrl(finalUrl: String) {
        assetLinksHandler = { request ->
            assetLinksResponse(request = request, finalUrl = finalUrl)
        }
    }

    private fun assetLinksResponse(
        request: Request,
        finalUrl: String,
    ): Response =
        Response.Builder()
            .request(request.newBuilder().url(finalUrl).build())
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .body(ByteArray(0).toResponseBody(null))
            .build()
}

private const val DEFAULT_PACKAGE_NAME = "com.x8bit.bitwarden"
private const val DEFAULT_APP_SIGNATURE = "0987654321ABCDEF"
private const val DEFAULT_CERT_FINGERPRINT = "30:39:38:37:36:35:34:33:32:31:41:42:43:44:45:46"
private const val DEFAULT_ORIGIN = "bitwarden.com"
private const val DEFAULT_RELYING_PARTY_ID = "www.bitwarden.com"
private const val GOOGLE_ALLOW_LIST_FILENAME = "fido2_privileged_google.json"
private const val COMMUNITY_ALLOW_LIST_FILENAME = "fido2_privileged_community.json"
private const val DEFAULT_ALLOW_LIST = """
{
  "apps": [
    {
      "type": "android",
      "info": {
        "package_name": "com.x8bit.bitwarden",
        "signatures": [
          {
            "build": "release",
            "cert_fingerprint_sha256": "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
          },
          {
            "build": "userdebug",
            "cert_fingerprint_sha256": "19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00"
          }
        ]
      }
    }
  ]
}
"""
private const val FAIL_ALLOW_LIST = """
{
  "apps": [
    {
      "type": "android",
      "info": {
        "package_name": "com.not.bitwarden",
        "signatures": [
          {
            "build": "release",
            "cert_fingerprint_sha256": "FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF"
          },
          {
            "build": "userdebug",
            "cert_fingerprint_sha256": "FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF"
          }
        ]
      }
    }
  ]
}
"""
private val DEFAULT_ASSET_LINKS_CHECK_RESPONSE =
    DigitalAssetLinkCheckResponseJson(
        linked = true,
        maxAge = "30s",
        debugString = null,
    )
