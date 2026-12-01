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
     * @param bypassAssetLinksValidation When `true`, Google's Digital Asset Links (app-origin)
     * verification is skipped for an unprivileged calling app. This is an intentional per-cipher
     * override and defaults to `false`, keeping Digital Asset Links verification enabled. All other
     * origin validation (including the privileged-app allow lists) is unaffected.
     *
     * @return The result of the validation.
     */
    suspend fun validateOrigin(
        relyingPartyId: String,
        callingAppInfo: CallingAppInfo,
        bypassAssetLinksValidation: Boolean = false,
    ): ValidateOriginResult
}
