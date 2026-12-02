package com.x8bit.bitwarden.data.credentials.manager

import androidx.credentials.provider.CallingAppInfo
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.network.service.DigitalAssetLinkService
import com.bitwarden.ui.platform.base.util.prefixHttpsIfNecessary
import com.x8bit.bitwarden.data.credentials.model.ValidateOriginResult
import com.x8bit.bitwarden.data.credentials.repository.PrivilegedAppRepository
import com.x8bit.bitwarden.data.platform.manager.AssetManager
import com.x8bit.bitwarden.data.platform.util.getSignatureFingerprintAsHexString
import com.x8bit.bitwarden.data.platform.util.validatePrivilegedApp
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import timber.log.Timber
import java.io.IOException

private const val GOOGLE_ALLOW_LIST_FILE_NAME = "fido2_privileged_google.json"
private const val COMMUNITY_ALLOW_LIST_FILE_NAME = "fido2_privileged_community.json"
private const val DELEGATE_PERMISSION_HANDLE_ALL_URLS = "delegate_permission/common.handle_all_urls"
private const val ASSET_LINKS_WELL_KNOWN_PATH = "/.well-known/assetlinks.json"
private const val HTTPS_DEFAULT_PORT = 443
private const val HTTP_DEFAULT_PORT = 80

/**
 * Primary implementation of [OriginManager].
 */
class OriginManagerImpl(
    private val assetManager: AssetManager,
    private val digitalAssetLinkService: DigitalAssetLinkService,
    private val privilegedAppRepository: PrivilegedAppRepository,
    private val dispatcherManager: DispatcherManager,
    private val okHttpClient: OkHttpClient,
) : OriginManager {

    override suspend fun validateOrigin(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
        bypassAssetLinksValidation: Boolean,
    ): ValidateOriginResult {
        if (callingAppInfo.isOriginPopulated()) {
            // Privileged apps are validated against the signing-certificate allow lists; this path
            // is unaffected by the Digital Asset Links bypass.
            return validatePrivilegedAppOrigin(relyingPartyId, callingAppInfo)
        }

        val assetLinkResult = validateCallingApplicationAssetLinks(
            relyingPartyId = relyingPartyId,
            callingAppInfo = callingAppInfo,
        )
        // A linked app keeps the signing-certificate origin even when the cipher opts into the
        // fallback. The web origin is only for a failed check, where that certificate hash no
        // longer matches the relying party's asset links.
        if (assetLinkResult is ValidateOriginResult.Success || !bypassAssetLinksValidation) {
            return assetLinkResult
        }

        val canonicalOrigin = resolveCanonicalWebOrigin(relyingPartyId)
        Timber.w(
            "Bypassing Digital Asset Links validation for calling app %s; " +
                "canonical web origin %s.",
            callingAppInfo.packageName,
            canonicalOrigin,
        )
        return ValidateOriginResult.Success(origin = canonicalOrigin)
    }

    /**
     * Web origin used when asset-link validation failed and the cipher bypass is on.
     *
     * Google's hosted verifier does not follow redirects. A relying party that redirects
     * `https://<rpId>/.well-known/assetlinks.json` (State Farm sends the apex host to `www`)
     * registers passkeys under that final host. A network failure, or a response that does
     * not change the origin, keeps `https://<rpId>`.
     */
    private suspend fun resolveCanonicalWebOrigin(relyingPartyId: String): String {
        val fallbackOrigin = relyingPartyId.prefixHttpsIfNecessary()
        val assetLinksUrl = fallbackOrigin
            .toHttpUrlOrNull()
            ?.newBuilder()
            ?.encodedPath(ASSET_LINKS_WELL_KNOWN_PATH)
            ?.query(null)
            ?.fragment(null)
            ?.build()
            ?: return fallbackOrigin

        val resolvedOrigin = try {
            withContext(dispatcherManager.io) {
                val request = Request.Builder()
                    .url(assetLinksUrl)
                    .get()
                    .build()
                okHttpClient.newCall(request).execute().use { response ->
                    response.request.url.webOriginOrNull()
                }
            }
        } catch (error: IOException) {
            Timber.w(
                error,
                "Could not resolve asset links redirect for %s; using %s.",
                relyingPartyId,
                fallbackOrigin,
            )
            null
        }

        return resolvedOrigin
            ?.takeUnless { it.equals(fallbackOrigin, ignoreCase = true) }
            ?: fallbackOrigin
    }

    /**
     * `scheme://host` of this URL, including a non-default port. Null for other schemes.
     */
    private fun HttpUrl.webOriginOrNull(): String? {
        if (scheme != "https" && scheme != "http") {
            return null
        }
        val formattedHost = if (':' in host) "[$host]" else host
        val defaultPort = if (scheme == "https") HTTPS_DEFAULT_PORT else HTTP_DEFAULT_PORT
        val authority = if (port == defaultPort) formattedHost else "$formattedHost:$port"
        return "$scheme://$authority"
    }

    private suspend fun validateCallingApplicationAssetLinks(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
    ): ValidateOriginResult {
        return digitalAssetLinkService
            .checkDigitalAssetLinksRelations(
                sourceWebSite = relyingPartyId.prefixHttpsIfNecessary(),
                targetPackageName = callingAppInfo.packageName,
                targetCertificateFingerprint = callingAppInfo
                    .getSignatureFingerprintAsHexString()
                    .orEmpty(),
                relations = listOf(DELEGATE_PERMISSION_HANDLE_ALL_URLS),
            )
            .fold(
                onSuccess = {
                    Timber.d("Digital asset link validation result: linked = ${it.linked}")
                    if (it.linked) {
                        ValidateOriginResult.Success(null)
                    } else {
                        ValidateOriginResult.Error.PasskeyNotSupportedForApp
                    }
                },
                onFailure = {
                    Timber.e("Failed to validate origin for calling app")
                    ValidateOriginResult.Error.AssetLinkNotFound
                },
            )
    }

    private suspend fun validatePrivilegedAppOrigin(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
    ): ValidateOriginResult =
        validatePrivilegedAppSignatureWithGoogleList(relyingPartyId, callingAppInfo)
            .takeUnless { it is ValidateOriginResult.Error.PrivilegedAppNotAllowed }
            ?: validatePrivilegedAppSignatureWithCommunityList(relyingPartyId, callingAppInfo)
                .takeUnless { it is ValidateOriginResult.Error.PrivilegedAppNotAllowed }
            ?: validatePrivilegedAppSignatureWithUserTrustList(relyingPartyId, callingAppInfo)

    private suspend fun validatePrivilegedAppSignatureWithGoogleList(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
    ): ValidateOriginResult =
        validatePrivilegedAppSignatureWithAllowList(
            relyingPartyId = relyingPartyId,
            callingAppInfo = callingAppInfo,
            fileName = GOOGLE_ALLOW_LIST_FILE_NAME,
            isVerifiedSource = true,
        )

    private suspend fun validatePrivilegedAppSignatureWithCommunityList(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
    ): ValidateOriginResult = validatePrivilegedAppSignatureWithAllowList(
        relyingPartyId = relyingPartyId,
        callingAppInfo = callingAppInfo,
        fileName = COMMUNITY_ALLOW_LIST_FILE_NAME,
        isVerifiedSource = false,
    )

    private suspend fun validatePrivilegedAppSignatureWithUserTrustList(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
    ): ValidateOriginResult = callingAppInfo.validatePrivilegedApp(
        relyingPartyId = relyingPartyId,
        allowList = privilegedAppRepository.getUserTrustedAllowListJson(),
        isVerifiedSource = true,
    )

    private suspend fun validatePrivilegedAppSignatureWithAllowList(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
        fileName: String,
        isVerifiedSource: Boolean,
    ): ValidateOriginResult =
        assetManager
            .readAsset(fileName)
            .mapCatching { allowList ->
                callingAppInfo.validatePrivilegedApp(
                    relyingPartyId = relyingPartyId,
                    allowList = allowList,
                    isVerifiedSource = isVerifiedSource,
                )
            }
            .fold(
                onSuccess = { it },
                onFailure = {
                    Timber.e(it, "Failed to validate calling app is privileged.")
                    ValidateOriginResult.Error.Unknown
                },
            )
}
