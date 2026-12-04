# Android biometric vault

`JacsBiometricVault` is the ready-to-use Android library boundary for transferable
PQ2025 (ML-DSA-87) identities, with explicit opt-in support for IETF RFC 10073
hybrid (`MobileAlgorithm.COMPOSITE_MLDSA87_P384` / `mldsa87-ecdsa-p384-sha512`,
current source). It owns the unlocked Rust agent, prompts with the
platform `BiometricPrompt`, and stores an atomic encrypted record in the app's
`noBackupFilesDir`. Neither a raw private key nor the local wrapping password is
returned to the app. Android API 30 or later and enrolled **strong** biometrics
are required. There is no device-credential, user-password, or server fallback.

Create one vault per application-owned alias, on the main thread (normally in
`Activity.onCreate`). Call operations after the activity resumes. Do not share
one alias between concurrent vault instances or application processes: a
per-alias OS file lock rejects a second owner with `BUSY` until the first vault
closes and its worker drains. Crypto,
Argon2, and file operations run on a serial worker; prompts and callbacks run on
the main thread.

```kotlin
val vault = JacsBiometricVault(activity, "com.example.identity.primary")
val request = vault.create("Create your private identity", object : JacsVaultCallback<JacsVaultIdentity> {
    override fun onSuccess(identity: JacsVaultIdentity) {
        // Public signed identity and public key only; vault now owns the session.
    }
    override fun onError(error: JacsVaultException) {
        // Present an appropriate retry/enrollment/recovery UI for error.code.
    }
})
// Optional: request.cancel() is thread-safe and idempotent.
```

- `create(title, callback)` authenticates one exact HMAC `CryptoObject`, creates
  a `PQ2025` key, persists encrypted material, clears the original signer, reads the
  exact persisted record back and imports it with the original public identity
  pinned. Only that independently reopened session is returned. Existing records
  are never replaced.
- `create(algorithm: MobileAlgorithm, title, callback)` selects either
  `MobileAlgorithm.PQ2025` or opt-in `MobileAlgorithm.COMPOSITE_MLDSA87_P384`
  (classical algorithms fail closed with `UNSUPPORTED_ALGORITHM` before
  prompting; OS hardware does not perform native atomic composite signing).
- `unlock(title, callback)` reloads the record, validates its existing root key's
  full authentication policy, prompts, then imports the encrypted PQ or
  composite identity.
- `signMessageJson(...)` and `buildRequestAuthHeader(...)` use the owned session.
  No method exposes an unlocked `MobileAgent` that can escape lifecycle locking.
- `createTransfer(callback)` generates the six-word transfer code in Rust,
  exports encrypted material, and by default locks **before** returning code and
  ciphertext. Display the code locally; upload only ciphertext. No transport is
  included.
- `createRecovery(callback)` exports a 128-bit recovery code and its encrypted
  material from the session, and by default also locks before the callback.
- `createRecovery(callback, keepOpen = true)` and `createTransfer(callback,
  keepOpen = true)` opt out of that relock: the session stays installed, so
  the export and the signatures that follow share one biometric prompt.
  Kept-open exports reuse the existing authorization: further exports and
  signatures need no prompt until `lock()`. Call `lock()` on the main thread
  from the callback of the last of those operations, on success and failure
  alike. Never call it in a `finally` around the call that starts the export:
  `lock()` cancels a pending request, so the export fails `CANCELLED`. Activity
  stop, destruction and cancelling a pending request still invalidate the
  session as they do by default. Java callers keep the one-argument methods,
  which relock.
- `receive(materialJson, transferCode, expectedAgentId, expectedPublicKey, title,
  callback)` verifies the authenticated registration's identity/key pin strictly
  against `PQ2025` and stores it behind a fresh biometric-protected local secret.
  Use the explicit pinned overloads `receive(..., expectedAlgorithm, ...)` and
  `receiveRecovery(..., expectedAlgorithm, ...)` (and `verifyRecovery(...,
  expectedAlgorithm, ...)`) with `MobileAlgorithm.COMPOSITE_MLDSA87_P384` for
  hybrid transfers/recoveries; classical algorithms are rejected.
- `lock()` is the logout/relock operation. It retains ciphertext for future
  unlocks. `delete(callback)` explicitly erases the encrypted record, then the
  Keystore key its scheme uses or, if no record is readable, this vault's own
  orphan keys (see below). `close()` is terminal and releases the activity
  registration and worker.

The owner activity stopping automatically locks and cancels pending operations;
destruction closes the vault. Recreate it for a new activity. Cancellation,
backgrounding, and logout invalidate pending generations: a late biometric
success or completed worker import is discarded and its secrets cleared. A
prompt mismatch or duplicate authorization cannot reuse a `CryptoObject`.
Cancellation cannot roll back a ciphertext file commit already in progress, but
it never publishes the resulting unlocked session. Cancellation of a completed
request has no effect on later sessions.

`JacsVaultException.Code` distinguishes `CANCELLED`, `BACKGROUNDED`, `CLOSED`,
`BUSY`, `LOCKED`, `UNAVAILABLE`, `NOT_ENROLLED`, `LOCKOUT`, `PERMANENT_LOCKOUT`,
`KEY_INVALIDATED`, `KEY_POLICY`, `MISSING_RECORD`, `ALREADY_EXISTS`,
`INVALID_RECORD`, `INTEGRITY`, `IDENTITY_MISMATCH`, `UNSUPPORTED_ALGORITHM`,
`STORAGE`, and `CRYPTO`. Authentication failures
that the platform permits retrying are nonterminal; lockout and cancellation
finish the request. Enrollment changes or device lock changes may invalidate
the wrapping key. Recover from a separately authorized encrypted transfer;
never silently replace that key and pretend the old ciphertext was recovered.

New records use a non-exportable HMAC-SHA256 root generated in AndroidKeyStore,
under the application alias with `.hmac-v2` appended. The root requires a fresh
strong-biometric operation each time, has no authentication time window, and is
invalidated by biometric enrollment changes. Validation additionally requires
Keystore-generated provenance; an imported or weaker existing key is rejected
without replacement. There is no claim that every Android implementation is
hardware-backed or StrongBox-backed.

The public descriptor is byte `2` followed by 32 random salt bytes. The MAC input
is the ASCII domain `JACS-ANDROID-VAULT-PASSWORD-V2` plus a zero byte, a four-byte
big-endian UTF-8 alias byte length, the alias bytes, and the complete descriptor.
Standard Base64 of the 32-byte MAC output is the ephemeral password for the
existing JACS encrypted-agent envelope. Neither identity nor ciphertext enters
this derivation, so staged identity rotation retains its existing password.
Creation uses that password only within one authenticated operation to export,
persist, and independently reopen. Exact persisted record equality also checks
the descriptor: silently accepting a changed salt would break the next unlock.
Subsequent unlocks use a new authenticated MAC operation. No raw root key bytes
enter application memory.

Version 1 AES-256/GCM records and their original alias remain readable and
rotatable without migration or fallback. AES AAD is sent only after authorization.
Both formats require strong-biometric-only, per-use authentication and enrollment
invalidation. Policy validation accepts exactly `-1` (documented `KeyInfo`) or `0`
(the Android 15 Keystore2 representation when the timeout tag is absent); positive
authentication windows and other negative values are rejected. Unknown descriptor
versions fail closed. Committed ciphertext remains after cancellation or readback
failure, but no unlocked session is published.

Interrupted creation can leave an orphan root with no record. Provisioning runs
only while no record exists; it validates and reuses that root, and rejects a
weaker or imported one without replacing it. If Keystore reports the orphan
permanently invalidated, as after a biometric enrollment change, it protects no
ciphertext and can never authorize again: provisioning deletes it and generates a
fresh root once, before the same single prompt. Transient failures such as a
cancelled prompt, lockout or an unavailable sensor never replace a root.

A vault creates AES keys only at its alias and HMAC roots only at its alias plus
`.hmac-v2`. An application alias can extend another by `.hmac-v2`, so deletion
checks each key's alias and algorithm together, which have exactly one owner.
With a readable record, `delete` removes only the persisted scheme's key and fails
with `KEY_POLICY` if another algorithm occupies its alias. With a missing or
unreadable record, it removes the AES key at the alias and the HMAC root at its
`.hmac-v2` alias where each holds that algorithm, and keeps any other entry. Keys
are removed only after the record is erased; a storage failure leaves them.

The portable PQ key is unlocked in Rust memory. JVM/FFI strings cannot be reliably
zeroed; envelope password copies remain scoped to import/export, and mutable MAC
outputs and Base64 password buffers are wiped. The descriptor and salt are public.

## Verification

The existing `check-android-source.py` compiles all vault/adaptor source against
Android API classes and runs independent DER checks plus 255 state cases,
including 250 cancellation/completion races, and nine authentication-duration
policy cases, plus descriptor isolation, independent HMAC vectors, persisted
readback corruption, MAC callback ownership and Keystore key ownership across
`.hmac-v2` alias chains. It also checks that Java keeps the one-argument
`createRecovery` and `createTransfer` overloads. The package script also compiles
an instrumentation APK from `tests/android-instrumented`, using test-only
AndroidX runner dependencies. On an already provisioned API 30+ emulator/device:

```sh
gradle --project-dir jacs-mobile/generated/android-project :library:connectedDebugAndroidTest
```

These device tests exercise fresh wrapping-key policy acceptance when strong
biometrics are enrolled (otherwise that check skips), real AndroidKeyStore rejection of weak aliases,
missing-key failure, orphan-key deletion that keeps suffixed owners' keys, real
Rust PQ material and Android atomic-record persistence.
To test what follows an unlock without enrolled biometrics, `RecoveryVaultLifecycleTest`
installs a live Rust session through the vault's own state machine, with no prompt,
Keystore key or authentication token. It checks that default exports relock before
their callback, from Kotlin and through the Java overloads. It also checks that
`keepOpen = true` exports keep the same session signing until `lock()`, and that
cancelling a pending kept-open export ends the session.
The tests do not forge biometric authorization or claim to verify a real sensor.

Replacing an invalidated orphan root needs a real enrollment change, which CI
cannot make. Two opt-in phases cover it on an emulator or device with enrolled
strong biometrics. The connected Gradle task uninstalls the test APK afterwards,
and its Keystore keys with it, so install the APK once and run both phases:

```sh
adb install -r -t jacs-mobile/generated/android-project/library/build/outputs/apk/androidTest/debug/library-debug-androidTest.apk
test=ai.hai.jacs.platform.ProvisioningKeystoreTest
runner=ai.hai.jacs.test/androidx.test.runner.AndroidJUnitRunner
adb shell am instrument -w -e jacsEnrollmentChangePhase 1 \
    -e class "$test#enrollmentChangePhase1CancelledCreateLeavesRoot" "$runner"
# Enroll another fingerprint, then authenticate once when phase 2 prompts.
adb shell am instrument -w -e jacsEnrollmentChangePhase 2 \
    -e class "$test#enrollmentChangePhase2ReplacesInvalidatedRootBeforeOnePrompt" "$runner"
```

Phase 1 cancels a public create, which leaves a valid root and no record. Phase 2
fails unless that root is now permanently invalidated, then expects create to
succeed after exactly one prompt, sign, and delete the new root.

The exports also need a run with real authorization. With the same APK installed,
run this test and supply the fingerprint at each of its three prompts
(`adb -e emu finger touch 1` on an emulator):

```sh
adb shell am instrument -w -e jacsSyntheticBiometric true \
    -e class "$test#authorizedExportsRelockByDefaultAndKeepTheSessionOnlyWhenAsked" "$runner"
```

It expects each default export, recovery and then transfer, to relock, so signing
fails `LOCKED` until the next unlock. It expects both `keepOpen = true` exports to
keep the session signing until `lock()`, and every export to verify against the
created identity.

For sensor acceptance on a device with enrolled strong biometrics: create,
relock/unlock, cancel and background during each prompt, cancel during Argon2
work, change enrollment then unlock (expect invalidation), cancel setup, change
enrollment and set up again (expect one prompt and success), verify signing
fails after logout, and complete a pinned encrypted transfer into another runtime.
Keep any emulator enrollment automation separate from assertions about physical
sensor behavior. No HAI API or app integration is required or included.
