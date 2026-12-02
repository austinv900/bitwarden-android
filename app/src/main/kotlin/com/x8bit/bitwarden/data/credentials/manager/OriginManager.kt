package com.x8bit.bitwarden.data.credentials.manager

import androidx.credentials.provider.CallingAppInfo
import com.x8bit.bitwarden.data.credentials.model.ValidateOriginResult

/**
 * Responsible for managing FIDO2 origin validation.
 */
interface OriginManager {

    /**
     * Validates the origin of a calling app.
     *
     * @param relyingPartyId The ID of the relying party that sent the request.
     * @param callingAppInfo The calling app info.
     * @param bypassAssetLinksValidation When `true`, an unprivileged calling app whose Digital
     * Asset Links check fails may continue with a null origin, the same result as a passing
     * check. The SDK then uses that app's `android:apk-key-hash` origin. A check that
     * succeeds still returns [ValidateOriginResult.Success] with a null origin. This is an
     * intentional per-cipher override and defaults to `false`. Privileged-app validation is
     * unaffected.
     *
     * @return The result of the validation.
     */
    suspend fun validateOrigin(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
        bypassAssetLinksValidation: Boolean = false,
    ): ValidateOriginResult
}
