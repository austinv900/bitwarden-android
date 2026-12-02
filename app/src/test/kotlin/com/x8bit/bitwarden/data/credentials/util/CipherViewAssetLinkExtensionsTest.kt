package com.x8bit.bitwarden.data.credentials.util

import com.bitwarden.vault.FieldType
import com.bitwarden.vault.FieldView
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.createMockCipherView
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CipherViewAssetLinkExtensionsTest {

    @Test
    fun `shouldBypassDigitalAssetLinksValidation should be true when the boolean field is true`() {
        val cipherView = createMockCipherView(
            number = 1,
            fields = listOf(bypassField(value = "true")),
        )

        assertTrue(cipherView.shouldBypassDigitalAssetLinksValidation())
    }

    @Suppress("MaxLineLength")
    @Test
    fun `shouldBypassDigitalAssetLinksValidation should ignore the case of a true boolean field`() {
        val cipherView = createMockCipherView(
            number = 1,
            fields = listOf(bypassField(value = "TRUE")),
        )

        assertTrue(cipherView.shouldBypassDigitalAssetLinksValidation())
    }

    @Suppress("MaxLineLength")
    @Test
    fun `shouldBypassDigitalAssetLinksValidation should be false when the boolean field is false`() {
        val cipherView = createMockCipherView(
            number = 1,
            fields = listOf(bypassField(value = "false")),
        )

        assertFalse(cipherView.shouldBypassDigitalAssetLinksValidation())
    }

    @Suppress("MaxLineLength")
    @Test
    fun `shouldBypassDigitalAssetLinksValidation should be false when the field is not a boolean`() {
        val cipherView = createMockCipherView(
            number = 1,
            fields = listOf(
                bypassField(value = "true", type = FieldType.TEXT),
            ),
        )

        assertFalse(cipherView.shouldBypassDigitalAssetLinksValidation())
    }

    @Test
    fun `shouldBypassDigitalAssetLinksValidation should be false when the field is absent`() {
        assertFalse(
            createMockCipherView(number = 1).shouldBypassDigitalAssetLinksValidation(),
        )
        assertFalse(
            createMockCipherView(number = 1, fields = null)
                .shouldBypassDigitalAssetLinksValidation(),
        )
    }
}

private fun bypassField(
    value: String,
    type: FieldType = FieldType.BOOLEAN,
): FieldView =
    FieldView(
        name = ANDROID_BYPASS_DIGITAL_ASSET_LINKS_FIELD_NAME,
        value = value,
        type = type,
        linkedId = null,
    )
