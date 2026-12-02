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
     * Asset Links check fails may continue with the relying party's canonical https origin.
     * That origin is the host of the asset links file after HTTP redirects, or `https://<rpId>`
     * when the redirect cannot be resolved. A check that succeeds still returns
     * [ValidateOriginResult.Success] with a null origin. This is an intentional per-cipher
     * override and defaults to `false`. Privileged-app validation is unaffected.
     *
     * @return The result of the validation.
     */
    suspend fun validateOrigin(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
        bypassAssetLinksValidation: Boolean = false,
    ): ValidateOriginResult
}
