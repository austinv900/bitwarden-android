package com.x8bit.bitwarden.data.credentials.model

import androidx.credentials.CredentialManager

/**
 * Models the result of validating the origin of a [CredentialManager] request.
 */
sealed class ValidateOriginResult {

    /**
     * Represents a successful origin validation.
     *
     * @param origin The web origin to use for the FIDO 2 ceremony, or null to select the calling
     * app's signing-certificate origin. Null when an unprivileged app's Digital Asset Links check
     * succeeded. An https origin is supplied for a privileged app, and for an unprivileged app
     * whose Digital Asset Links check failed while bypass was enabled.
     */
    data class Success(val origin: String?) : ValidateOriginResult()

    /**
     * Represents a validation error.
     */
    sealed class Error : ValidateOriginResult() {

        /**
         * Indicates the digital asset links file could not be located.
         */
        data object AssetLinkNotFound : Error()

        /**
         * Indicates the calling application is privileged but its package name is not found within
         * the privileged app allow list.
         */
        data object PrivilegedAppNotAllowed : Error()

        /**
         * Indicates the calling app is privileged but but no matching signing certificate signature
         * is present in the allow list.
         */
        data object PrivilegedAppSignatureNotFound : Error()

        /**
         * Indicates passkeys are not supported for the requesting application.
         */
        data object PasskeyNotSupportedForApp : Error()

        /**
         * Indicates an unknown error was encountered while validating the origin.
         */
        data object Unknown : Error()
    }
}
