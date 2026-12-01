package com.x8bit.bitwarden.data.credentials.util

import com.bitwarden.vault.CipherView
import com.bitwarden.vault.FieldType

/**
 * The name of the custom boolean field that, when present on a cipher and set to `true`, instructs
 * the Credential Manager / FIDO2 flows to bypass Google's Digital Asset Links (app-origin)
 * verification for that specific cipher.
 *
 * This is an intentional, per-cipher opt-out for apps that have not adopted Android's dynamic
 * signing-certificate fingerprinting. It weakens passkey anti-phishing guarantees for the opted-in
 * cipher only; verification remains enabled by default everywhere else.
 */
const val ANDROID_BYPASS_DIGITAL_ASSET_LINKS_FIELD_NAME: String =
    "ANDROID_BYPASS_DIGITALASSETSLINK"

/**
 * Returns `true` only when this cipher carries a boolean custom field named
 * [ANDROID_BYPASS_DIGITAL_ASSET_LINKS_FIELD_NAME] whose value is `true`.
 *
 * When this returns `false` (field absent, not a boolean, or `false`), Digital Asset Links
 * verification behaves exactly as it does by default.
 */
fun CipherView.shouldBypassDigitalAssetLinksValidation(): Boolean =
    fields
        ?.any { field ->
            field.type == FieldType.BOOLEAN &&
                field.name == ANDROID_BYPASS_DIGITAL_ASSET_LINKS_FIELD_NAME &&
                field.value.equals(other = "true", ignoreCase = true)
        }
        ?: false
