package ai.hai.jacs.platform

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private fun rejects(code: JacsVaultException.Code, operation: () -> Unit) {
    try { operation(); error("Expected $code") }
    catch (error: JacsVaultException) { check(error.code == code) }
}

/** Real descriptor, readback and state functions; no Android authentication claims. */
fun main() {
    val descriptor = byteArrayOf(2) + ByteArray(32) { it.toByte() }
    val input = JacsKeystore.derivationInput("test.vault", descriptor)
    // Independently computed with Python hashlib/hmac over the documented format.
    val vector = Mac.getInstance("HmacSHA256").apply {
        init(SecretKeySpec(ByteArray(32) { it.toByte() }, "HmacSHA256"))
    }.doFinal(input).joinToString("") { "%02x".format(it.toInt() and 255) }
    check(vector == "a203b1ab90c3dd1ccabadc0821e0e168f85e67f664bc5955e1bb326511e59bf0")
    check(!input.contentEquals(JacsKeystore.derivationInput("test.other", descriptor)))
    val changed = descriptor.copyOf().also { it[32] = 99 }
    check(!input.contentEquals(JacsKeystore.derivationInput("test.vault", changed)))
    for (bad in listOf(byteArrayOf(), byteArrayOf(2), ByteArray(33), byteArrayOf(3) + ByteArray(32), descriptor + 0)) {
        rejects(JacsVaultException.Code.INVALID_RECORD) { JacsKeystore.derivationInput("test.vault", bad) }
        rejects(JacsVaultException.Code.INVALID_RECORD) { JacsKeystore.validateDescriptor(bad) }
    }
    JacsKeystore.validateDescriptor(byteArrayOf(1) + ByteArray(28))
    JacsKeystore.validateDescriptor(descriptor)
    rejects(JacsVaultException.Code.INVALID_RECORD) { JacsKeystore.derivationInput("", descriptor) }

    // A public descriptor cannot be changed through caller-owned byte arrays.
    val mac = Mac.getInstance("HmacSHA256")
    val auth = JacsKeystore.Authentication.Derive(mac, descriptor)
    descriptor[1] = 99
    val frozen = auth.descriptor()
    check(frozen[1] == 0.toByte())
    auth.descriptor().fill(99)
    auth.requireDescriptor(frozen)
    rejects(JacsVaultException.Code.INTEGRITY) { auth.requireDescriptor(descriptor) }
    val expected = JacsKeystore.WrappedMaterial("ciphertext", frozen)
    requireProvisionReadback(expected, expected.copy(wrappedSecret = frozen.copyOf()))
    for (actual in listOf(expected.copy(materialJson = "other"), expected.copy(wrappedSecret = descriptor),
        expected.copy(pendingMaterialJson = "unrequested staged rotation"))) {
        rejects(JacsVaultException.Code.INTEGRITY) { requireProvisionReadback(expected, actual) }
    }

    val state = JacsVaultState<String>()
    val ticket = state.begin(false, true)
    check(state.bindOperation(ticket, mac))
    check(!state.authenticate(ticket, Mac.getInstance("HmacSHA256")))
    check(!state.authenticate(ticket, null))
    check(state.authenticate(ticket, mac))
    check(!state.authenticate(ticket, mac))
    state.invalidate()
    check(!state.install(ticket, "late persisted import"))

    // Every key a vault creates (AES at its alias, HMAC at its root alias) has exactly one
    // owner, even where application aliases extend each other by ".hmac-v2". Deletion and
    // provisioning repair act only on owned keys, so neither can reach another vault's key.
    val vaults = listOf("v", "w.x").flatMap { base -> (0..4).map { base + ".hmac-v2".repeat(it) } }
    var ownership = 0
    for (owner in vaults) {
        for ((entry, algorithm) in listOf(owner to "AES", JacsKeystore.rootAlias(owner) to "HmacSHA256")) {
            for (vault in vaults) {
                check(JacsKeystore.ownsKey(vault, entry, algorithm) == (vault == owner)) { "$vault owns $entry ($algorithm)" }
                ownership++
            }
        }
    }
    check(JacsKeystore.rootAlias("v") == "v.hmac-v2")
    for (other in listOf("EC", "HmacSHA512", "aes", null)) {
        check(!JacsKeystore.ownsKey("v", "v", other) && !JacsKeystore.ownsKey("v", "v.hmac-v2", other))
    }
    check(isVaultPQAlgorithm(ai.hai.jacs.MobileAlgorithm.PQ2025))
    check(isVaultPQAlgorithm(ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384))
    check(!isVaultPQAlgorithm(ai.hai.jacs.MobileAlgorithm.ED25519))
    check(!isVaultPQAlgorithm(ai.hai.jacs.MobileAlgorithm.ES256))
    validatePinnedVaultAlgorithm(ai.hai.jacs.MobileAlgorithm.PQ2025, ai.hai.jacs.MobileAlgorithm.PQ2025)
    validatePinnedVaultAlgorithm(
        ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
        ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
    )
    rejects(JacsVaultException.Code.IDENTITY_MISMATCH) {
        validatePinnedVaultAlgorithm(
            ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
            ai.hai.jacs.MobileAlgorithm.PQ2025,
        )
    }
    rejects(JacsVaultException.Code.UNSUPPORTED_ALGORITHM) {
        validatePinnedVaultAlgorithm(
            ai.hai.jacs.MobileAlgorithm.ED25519,
            ai.hai.jacs.MobileAlgorithm.PQ2025,
        )
    }
    rejects(JacsVaultException.Code.UNSUPPORTED_ALGORITHM) {
        validatePinnedVaultAlgorithm(
            ai.hai.jacs.MobileAlgorithm.PQ2025,
            ai.hai.jacs.MobileAlgorithm.ES256,
        )
    }
    validateRotationAlgorithmContinuity(
        ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
        ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
    )
    rejects(JacsVaultException.Code.IDENTITY_MISMATCH) {
        validateRotationAlgorithmContinuity(
            ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
            ai.hai.jacs.MobileAlgorithm.PQ2025,
        )
    }
    rejects(JacsVaultException.Code.UNSUPPORTED_ALGORITHM) {
        validateRotationAlgorithmContinuity(
            ai.hai.jacs.MobileAlgorithm.COMPOSITE_MLDSA87_P384,
            ai.hai.jacs.MobileAlgorithm.ED25519,
        )
    }
    check(
        JacsBiometricVault.mapError(
            ai.hai.jacs.MobileException.Core("UnsupportedAlgorithm", "detail")
        ).code == JacsVaultException.Code.UNSUPPORTED_ALGORITHM
    )

    // Verify stored RFC 10073 composite compatibility fixture & encrypted test key envelope shape.
    val compatDir = java.io.File("tests/fixtures/native_compat/wasm_compat")
    if (compatDir.isDirectory) {
        val pubBytes = java.io.File(compatDir, "mldsa87-ecdsa-p384-sha512.public.bin").readBytes()
        check(pubBytes.size == 2689) { "composite public key fixture must be 2689 bytes" }
        val pubPem = java.io.File(compatDir, "mldsa87-ecdsa-p384-sha512.public.pem").readText()
        check(pubPem.startsWith("-----BEGIN PUBLIC KEY-----\n")) { "composite PEM fixture must be PUBLIC KEY SPKI" }
        val docText = java.io.File(compatDir, "mldsa87-ecdsa-p384-sha512.document.json").readText()
        check(docText.contains("\"signingAlgorithm\": \"mldsa87-ecdsa-p384-sha512\"") ||
            docText.contains("\"signingAlgorithm\":\"mldsa87-ecdsa-p384-sha512\"")) {
            "composite document fixture must declare mldsa87-ecdsa-p384-sha512"
        }
        val encEnvelope = java.io.File(compatDir, "mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json").readText()
        check(
            encEnvelope.contains("\"jacsEncryptedPrivateKeyVersion\":2") &&
                encEnvelope.contains("\"Argon2id\"") &&
                !encEnvelope.contains("BEGIN PRIVATE KEY"),
        ) {
            "composite encrypted test key fixture must be Argon2id V2 encrypted JSON without plaintext PEM"
        }
    }

    println("PASS: provisioning descriptor isolation, persisted readback corruption, MAC callback ownership, " +
        "vault PQ algorithm policy, and $ownership Keystore ownership cases across .hmac-v2 alias chains")
}
