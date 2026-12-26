/**
 * JACS Simplified API for TypeScript/JavaScript
 *
 * v0.7.0: Async-first API. All functions that call native JACS operations
 * return Promises by default. Use `*Sync` variants when you need synchronous
 * execution (e.g., CLI scripts, initialization code).
 *
 * @example
 * ```typescript
 * import * as jacs from '@hai.ai/jacs/simple';
 *
 * // Load agent (async, default)
 * const agent = await jacs.load('./jacs.config.json');
 *
 * // Sign a message
 * const signed = await jacs.signMessage({ action: 'approve', amount: 100 });
 *
 * // Verify it
 * const result = await jacs.verify(signed.raw);
 * console.log(`Valid: ${result.valid}`);
 *
 * // Sync variants also available
 * const hash = jacs.hashString('data to hash');
 * ```
 */
import { JacsAgent, JacsSimpleAgent, hashString, createConfig } from './index';
export { JacsAgent, hashString, createConfig };
export interface AgentInfo {
    agentId: string;
    name: string;
    publicKeyPath: string;
    configPath: string;
    version?: string;
    algorithm?: string;
    privateKeyPath?: string;
    dataDirectory?: string;
    keyDirectory?: string;
    domain?: string;
    /**
     * The DNS TXT record to publish, when the agent was created with a domain, as
     * a whole zone-file line. It does not belong in the value field of a DNS
     * provider: use the next two there.
     */
    dnsRecord?: string;
    /** Name of that record, e.g. `_v1.agent.jacs.example.com`. */
    dnsRecordName?: string;
    /** Bare TXT value of that record, without quotation marks. */
    dnsRecordValue?: string;
}
export interface SignedDocument {
    raw: string;
    documentId: string;
    agentId: string;
    timestamp: string;
}
export interface VerificationResult {
    valid: boolean;
    /** Local enrollment only, not Current/purpose authorization. Missing means unavailable. */
    identityBindingStatus?: 'unavailable' | 'locally_enrolled';
    identityBound?: boolean;
    data?: any;
    signerId: string;
    signerName?: string;
    timestamp: string;
    attachments: Attachment[];
    errors: string[];
    /**
     * Top-level sections of a valid document that its signature does not cover,
     * such as `jacsAgreement` and `jacsRegistration`: others can add or change
     * them. An agreement has its own signatures: see `checkAgreement`.
     */
    unsignedSections?: string[];
}
export type SignedEventReplayErrorCode = 'replay_duplicate' | 'replay_store_unavailable' | 'replay_store_timeout' | 'replay_store_invalid_result' | 'replay_store_not_shared' | 'signed_event_expired';
export type SignedEventReplayPreparer = JacsAgent | JacsSimpleAgent;
export interface SharedReplayStore {
    readonly scope: 'shared';
    /** Stable operational label; must be a nonblank string. */
    readonly name: string;
    /**
     * Must be declared with `async`, perform nonblocking I/O, and honor the
     * AbortSignal. Synchronous work blocks JavaScript's event loop and therefore
     * cannot be preempted by any Promise-based timeout.
     */
    consume(key: string, ttlSeconds: number, signal: AbortSignal): Promise<boolean>;
}
export interface SignedEventReplayOptions {
    /** Freshness window passed to native cryptographic verification. Default 300. */
    maxAgeSeconds?: number;
    /** Application replay-store deadline in milliseconds. Default 5000, maximum 30000. */
    timeoutMs?: number;
}
export interface SignedEventReplayPreparation {
    contractVersion: 1;
    status: 'crypto_verified_replay_pending';
    cryptographicallyVerified: true;
    freshnessVerified: true;
    replayConsumed: false;
    signerId: string;
    timestamp: string;
    algorithm: string;
    documentId: string;
    eventSha256: string;
    replayKey: string;
    replayTtlSeconds: number;
    expiresAtUnixSeconds: number;
}
export interface VerifiedSignedEvent<T = unknown> {
    status: 'verified';
    verified: true;
    replayConsumed: true;
    data: T;
    signerId: string;
    timestamp: string;
    algorithm: string;
    documentId: string;
}
export interface SignedEventReplaySecurityEvent {
    level: 'warn';
    event: 'jacs_security_outcome';
    operation: 'signed_event_replay';
    outcome: 'rejected';
    error_code: SignedEventReplayErrorCode;
}
/** Node diagnostics_channel name for structured JACS security outcomes. */
export declare const JACS_SECURITY_DIAGNOSTICS_CHANNEL = "jacs.security";
export declare class SignedEventReplayError extends Error {
    readonly code: SignedEventReplayErrorCode;
    constructor(code: SignedEventReplayErrorCode, message: string);
}
export interface Attachment {
    filename: string;
    mimeType: string;
    content?: Buffer;
    hash: string;
    embedded: boolean;
}
export interface AttestationCryptoVerificationResult {
    signatureValid: boolean;
    hashValid: boolean;
    signerId: string;
    algorithm: string;
}
export interface AttestationEvidenceVerificationResult {
    kind: string;
    digestValid: boolean;
    freshnessValid: boolean;
    detail: string;
}
export interface AttestationChainLink {
    documentId: string;
    valid: boolean;
    detail: string;
}
export interface AttestationChainVerificationResult {
    valid: boolean;
    depth: number;
    maxDepth: number;
    links: AttestationChainLink[];
}
export interface AttestationVerificationResult {
    valid: boolean;
    crypto: AttestationCryptoVerificationResult;
    evidence: AttestationEvidenceVerificationResult[];
    chain?: AttestationChainVerificationResult | null;
    errors: string[];
}
export interface DsseEnvelope {
    payloadType: string;
    payload: string;
    signatures: Array<{
        keyid?: string;
        sig: string;
    }>;
}
export interface LoadOptions {
    strict?: boolean;
}
export declare function isStrict(): boolean;
export interface QuickstartOptions {
    name: string;
    domain: string;
    description?: string;
    algorithm?: string;
    strict?: boolean;
    configPath?: string;
}
export interface QuickstartInfo {
    agentId: string;
    name: string;
    version: string;
    algorithm: string;
    configPath: string;
    keyDirectory: string;
    dataDirectory: string;
    publicKeyPath: string;
    privateKeyPath: string;
    domain: string;
    /**
     * The DNS record to publish, if this call created the agent: as a whole zone-file
     * line, and its name and bare value for the form of a DNS provider.
     * `getSetupInstructions()` gives it at any later time.
     */
    dnsRecord?: string;
    dnsRecordName?: string;
    dnsRecordValue?: string;
}
/**
 * Quickstart: loads or creates a persistent agent.
 * @returns Promise<QuickstartInfo>
 */
export declare function quickstart(options: QuickstartOptions): Promise<QuickstartInfo>;
/**
 * Quickstart (sync variant, blocks event loop).
 */
export declare function quickstartSync(options: QuickstartOptions): QuickstartInfo;
export interface CreateAgentOptions {
    name: string;
    password?: string;
    algorithm?: string;
    dataDirectory?: string;
    keyDirectory?: string;
    configPath?: string;
    agentType?: string;
    description?: string;
    domain?: string;
    defaultStorage?: string;
}
/**
 * Creates a new JACS agent with cryptographic keys.
 */
export declare function create(options: CreateAgentOptions): Promise<AgentInfo>;
/**
 * Creates a new JACS agent (sync, blocks event loop).
 */
export declare function createSync(options: CreateAgentOptions): AgentInfo;
/**
 * Loads an existing agent from a configuration file.
 */
export declare function load(configPath?: string, options?: LoadOptions): Promise<AgentInfo>;
/**
 * Loads an existing agent (sync, blocks event loop).
 */
export declare function loadSync(configPath?: string, options?: LoadOptions): AgentInfo;
/**
 * Verifies the currently loaded agent's integrity.
 */
export declare function verifySelf(): Promise<VerificationResult>;
/**
 * Verifies the currently loaded agent's integrity (sync).
 */
export declare function verifySelfSync(): VerificationResult;
/**
 * Signs arbitrary data with the legacy signed-message type label.
 */
export declare function signMessage(data: any): Promise<SignedDocument>;
/**
 * Signs arbitrary data (sync, blocks event loop).
 */
export declare function signMessageSync(data: any): SignedDocument;
/**
 * Updates the agent document with new data and re-signs it.
 */
export declare function updateAgent(newAgentData: any): Promise<string>;
/**
 * Updates the agent document (sync, blocks event loop).
 */
export declare function updateAgentSync(newAgentData: any): string;
/**
 * Updates an existing document with new data and re-signs it.
 */
export declare function updateDocument(documentId: string, newDocumentData: any, attachments?: string[], embed?: boolean): Promise<SignedDocument>;
/**
 * Updates an existing document (sync, blocks event loop).
 */
export declare function updateDocumentSync(documentId: string, newDocumentData: any, attachments?: string[], embed?: boolean): SignedDocument;
/**
 * Signs a file with optional content embedding.
 */
export declare function signFile(filePath: string, embed?: boolean): Promise<SignedDocument>;
/**
 * Signs a file (sync, blocks event loop).
 */
export declare function signFileSync(filePath: string, embed?: boolean): SignedDocument;
export interface SignTextOpts {
    noBackup?: boolean;
}
export interface VerifyTextOpts {
    /** C1: missing-signature throws when true. Default false. */
    strict?: boolean;
    /** PRD §4.1.5. */
    keyDir?: string;
}
/**
 * What `verifyText` answers. Check `valid`, and the `signer_id` of the entries
 * in `signatures`: see `JacsClient.verifyText`.
 */
export interface VerifyTextResult {
    /** True when every signature is valid for the text as it is now. */
    valid: boolean;
    status: 'signed' | 'hash_mismatch' | 'invalid_signature' | 'missing_signature' | 'malformed';
    /** One entry for each signature block. Absent when there is none to report. */
    signatures?: Array<{
        signer_id: string;
        algorithm: string;
        timestamp: string;
        status: 'valid' | 'invalid_signature' | 'hash_mismatch' | 'key_not_found' | 'unsupported_algorithm' | 'malformed';
        error?: string;
    }>;
    /** Why the file is malformed. */
    error?: string;
}
export interface SignImageOpts {
    /**
     * Hide the signature in the pixels of a PNG, where it survives a metadata
     * strip. A JPEG gets a standard signature, and the result says
     * `robust: false`. Default false.
     */
    robust?: boolean;
    format?: string;
    /** PRD §4.2.2 single-signer guard. */
    refuseOverwrite?: boolean;
}
export interface VerifyImageOpts {
    /**
     * A missing signature is an error, and data that a robust signature does not
     * cover is refused.
     */
    strict?: boolean;
    keyDir?: string;
    /** PRD §4.2.4 LSB scan fallback. */
    robust?: boolean;
}
/** Result of [verifyImage]. */
export interface VerifyImageResult {
    /**
     * `valid`, `invalid_signature`, `hash_mismatch`, `missing_signature`,
     * `key_not_found` or `unsupported_format`. For a malformed signature an
     * object with the reason.
     */
    status: string | {
        malformed: string;
    };
    signer_id?: string | null;
    algorithm?: string | null;
    format?: string | null;
    embedding_channels?: string | null;
    /**
     * Names of what the file shows or holds and a robust signature does not
     * cover: `color`, `orientation`, `pixel_shape`, `chunk:` with the type of a
     * PNG chunk, or `trailing_data`. With the status `valid` the pixels are the
     * signed ones, and others can have added this data. With `hash_mismatch` it
     * can be the reason: it was added or changed after signing.
     */
    unsigned_display_data?: string[];
    /**
     * Names of signed data that the file does not have any more. Services that
     * strip metadata remove it.
     */
    missing_display_data?: string[];
}
export interface ExtractMediaOpts {
    /** PRD §3.2 wire form. */
    rawPayload?: boolean;
}
/**
 * Named roles accepted by {@link signAgreementV2}. The methods still accept the
 * raw lowercase strings; these symbols document the allowed values.
 */
export type AgreementV2Role = 'signer' | 'witness' | 'notary';
/** Constant accessor for the {@link AgreementV2Role} values. */
export declare const AgreementV2Role: {
    readonly SIGNER: "signer";
    readonly WITNESS: "witness";
    readonly NOTARY: "notary";
};
/**
 * Shape of the JSON object returned (as a string, or parsed for the `verify*`
 * variants) by {@link verifyAgreementV2}. Field names are camelCase to match
 * the wire format emitted by the Rust verifier.
 */
export interface AgreementV2VerificationReport {
    /** Always false: consent-signature inspection is not policy acceptance. */
    valid: boolean;
    /** Mathematical and structural checks only; not authorization. */
    mathematicalChecksValid: boolean;
    policyAccepted: false;
    overallScope: 'consent_signatures_only';
    status: string;
    expectedStatus: string;
    recomputedAgreementHash: string;
    recomputedTranscriptHash: string;
    signerCount: number;
    witnessCount: number;
    notaryCount: number;
    verifiedChainDepth?: number;
    chainFullyVerified?: boolean;
    errors?: string[];
    notes?: string[];
}
/**
 * Shape of the branch/merge analysis returned by
 * {@link detectAgreementV2BranchConflict}.
 */
export interface AgreementV2MergeAnalysis {
    sameDocument: boolean;
    sameParent: boolean;
    autoMergeable: boolean;
    conflictFields?: string[];
    leftChangedFields?: string[];
    rightChangedFields?: string[];
    leftTranscriptAdditions: number;
    rightTranscriptAdditions: number;
    errors?: string[];
}
export declare function createAgreementV2(input: any): Promise<string>;
export declare function createAgreementV2Sync(input: any): string;
export declare function applyAgreementV2(document: any, mutation: any): Promise<string>;
export declare function applyAgreementV2Sync(document: any, mutation: any): string;
export declare function signAgreementV2(document: any, role?: string): Promise<string>;
export declare function signAgreementV2Sync(document: any, role?: string): string;
export declare function verifyAgreementV2(document: any): Promise<any>;
export declare function verifyAgreementV2Sync(document: any): any;
/**
 * Convenience wrapper over {@link verifyAgreementV2} that types the parsed
 * report. Identical runtime behaviour; only the static type is narrowed.
 */
export declare function verifyAgreementV2Typed(document: any): Promise<AgreementV2VerificationReport>;
/** Sync variant of {@link verifyAgreementV2Typed}. */
export declare function verifyAgreementV2TypedSync(document: any): AgreementV2VerificationReport;
export declare function detectAgreementV2BranchConflict(base: any, left: any, right: any): Promise<any>;
export declare function detectAgreementV2BranchConflictSync(base: any, left: any, right: any): any;
/**
 * Convenience wrapper over {@link detectAgreementV2BranchConflict} that types
 * the parsed analysis. Identical runtime behaviour.
 */
export declare function detectAgreementV2BranchConflictTyped(base: any, left: any, right: any): Promise<AgreementV2MergeAnalysis>;
/** Sync variant of {@link detectAgreementV2BranchConflictTyped}. */
export declare function detectAgreementV2BranchConflictTypedSync(base: any, left: any, right: any): AgreementV2MergeAnalysis;
export declare function mergeAgreementV2TranscriptBranches(base: any, left: any, right: any): Promise<string>;
export declare function mergeAgreementV2TranscriptBranchesSync(base: any, left: any, right: any): string;
export declare function resolveAgreementV2BranchConflict(base: any, previous: any, side: any, mutation: any): Promise<string>;
export declare function resolveAgreementV2BranchConflictSync(base: any, previous: any, side: any, mutation: any): string;
export declare function signText(filePath: string, opts?: SignTextOpts): Promise<any>;
export declare function signTextSync(filePath: string, opts?: SignTextOpts): any;
/**
 * Verify inline JACS signatures in a text/markdown file. Check `valid` on the
 * result, a `VerifyTextResult`, and who signed, not only `status`: see
 * `JacsClient.verifyText`.
 */
export declare function verifyText(filePath: string, opts?: VerifyTextOpts): Promise<any>;
export declare function verifyTextSync(filePath: string, opts?: VerifyTextOpts): any;
export declare function signImage(inputPath: string, outputPath: string, opts?: SignImageOpts): Promise<any>;
export declare function signImageSync(inputPath: string, outputPath: string, opts?: SignImageOpts): any;
export declare function verifyImage(filePath: string, opts?: VerifyImageOpts): Promise<any>;
export declare function verifyImageSync(filePath: string, opts?: VerifyImageOpts): any;
export declare function extractMediaSignature(filePath: string, opts?: ExtractMediaOpts): Promise<string | null>;
export declare function extractMediaSignatureSync(filePath: string, opts?: ExtractMediaOpts): string | null;
export declare function unwrapSignedEventWithReplayStore<T = unknown>(agent: SignedEventReplayPreparer, eventJson: string, serverKeysJson: string, store: SharedReplayStore, options?: SignedEventReplayOptions): Promise<VerifiedSignedEvent<T>>;
/**
 * Verifies a signed document and extracts its content.
 */
export declare function verify(signedDocument: string): Promise<VerificationResult>;
/**
 * Verifies a signed document (sync, blocks event loop).
 */
export declare function verifySync(signedDocument: string): VerificationResult;
/**
 * Verify a signed JACS document without loading an agent.
 */
export declare function verifyStandalone(signedDocument: string, options?: {
    keyResolution?: string;
    dataDirectory?: string;
    keyDirectory?: string;
}): VerificationResult;
/**
 * Verifies a document by its storage ID.
 */
export declare function verifyById(documentId: string): Promise<VerificationResult>;
/**
 * Verifies a document by its storage ID (sync, blocks event loop).
 */
export declare function verifyByIdSync(documentId: string): VerificationResult;
/**
 * Re-encrypt the agent's private key with a new password.
 */
export declare function reencryptKey(oldPassword: string, newPassword: string): Promise<void>;
/**
 * Re-encrypt the agent's private key (sync, blocks event loop).
 */
export declare function reencryptKeySync(oldPassword: string, newPassword: string): void;
/**
 * Convert a JSON string to YAML (async).
 */
export declare function toYaml(jsonStr: string): Promise<string>;
/**
 * Convert a JSON string to YAML (sync).
 */
export declare function toYamlSync(jsonStr: string): string;
/**
 * Convert a YAML string to pretty-printed JSON (async).
 */
export declare function fromYaml(yamlStr: string): Promise<string>;
/**
 * Convert a YAML string to pretty-printed JSON (sync).
 */
export declare function fromYamlSync(yamlStr: string): string;
/**
 * Convert a JSON string to a self-contained HTML document (async).
 */
export declare function toHtml(jsonStr: string): Promise<string>;
/**
 * Convert a JSON string to a self-contained HTML document (sync).
 */
export declare function toHtmlSync(jsonStr: string): string;
/**
 * Extract JSON from an HTML document produced by toHtml() (async).
 */
export declare function fromHtml(htmlStr: string): Promise<string>;
/**
 * Extract JSON from an HTML document produced by toHtml() (sync).
 */
export declare function fromHtmlSync(htmlStr: string): string;
/**
 * Convert YAML to JSON and verify the resulting document (async).
 */
export declare function verifyYaml(yamlStr: string): Promise<boolean>;
/**
 * Convert YAML to JSON and verify the resulting document (sync).
 */
export declare function verifyYamlSync(yamlStr: string): boolean;
export declare function getPublicKey(): string;
export declare function exportAgent(): string;
/** @deprecated Use getPublicKey() instead. */
export declare function sharePublicKey(): string;
/** @deprecated Use exportAgent() instead. */
export declare function shareAgent(): string;
export declare function getAgentInfo(): AgentInfo | null;
export declare function isLoaded(): boolean;
export declare function debugInfo(): Record<string, unknown>;
export declare function reset(): void;
/**
 * Wipe the unlocked private key of the loaded agent from memory at once.
 *
 * There is one only after `setKeepKeyUnlocked(true)` or with
 * `JACS_KEEP_KEY_UNLOCKED=true`. The next signature unlocks the key from the
 * password again.
 */
export declare function forgetUnlockedKey(): void;
/**
 * Keep the unlocked private key in memory between signatures, or not.
 *
 * It is off by default: the key is unlocked for each signature and wiped right
 * after it. On, signing is much faster, but whoever can read the memory of the
 * process can find the key there at any time. The password is still needed for
 * every signature.
 *
 * It applies to the loaded agent and to those loaded later, until `reset()`.
 * `JACS_KEEP_KEY_UNLOCKED=true` switches it on for all agents of the process;
 * any other value of that variable forbids it for all of them.
 */
export declare function setKeepKeyUnlocked(keep: boolean): void;
/**
 * The DNS TXT record of the loaded agent as one zone-file line. The form of a DNS
 * provider wants the name and the value separately: `getSetupInstructionsSync()`
 * returns them as `dns_owner` and `dns_record_value`.
 */
export declare function getDnsRecord(domain: string, ttl?: number): string;
/**
 * The public key document to serve at `/.well-known/jacs-pubkey.json`. It describes
 * the current version of the loaded agent: serve a new copy after every change of
 * the agent, for example a key rotation. `algorithm` is the signing algorithm.
 */
export declare function getWellKnownJson(): {
    publicKey: string;
    publicKeyHash: string;
    algorithm: string;
    agentId: string;
    agentVersion: string;
    timestamp: string;
};
export declare function getSetupInstructions(domain: string, ttl?: number): Promise<Record<string, unknown>>;
export declare function getSetupInstructionsSync(domain: string, ttl?: number): Record<string, unknown>;
export interface AgreementStatus {
    complete: boolean;
    signers: Array<{
        agentId: string;
        signed: boolean;
        signedAt?: string;
    }>;
    pending: string[];
}
export declare function createAgreement(document: any, agentIds: string[], question?: string, context?: string, fieldName?: string): Promise<SignedDocument>;
export declare function createAgreementSync(document: any, agentIds: string[], question?: string, context?: string, fieldName?: string): SignedDocument;
export declare function signAgreement(document: any, fieldName?: string): Promise<SignedDocument>;
export declare function signAgreementSync(document: any, fieldName?: string): SignedDocument;
export declare function checkAgreement(document: any, fieldName?: string): Promise<AgreementStatus>;
export declare function checkAgreementSync(document: any, fieldName?: string): AgreementStatus;
export declare function trustAgent(agentJson: string): string;
export declare function trustAgentWithKey(agentJson: string, publicKeyPem: string): string;
export declare function listTrustedAgents(): string[];
export declare function untrustAgent(agentId: string): void;
export declare function isTrusted(agentId: string): boolean;
export declare function getTrustedAgent(agentId: string): string;
export interface AuditOptions {
    configPath?: string;
    recentN?: number;
}
export declare function audit(options?: AuditOptions): Promise<Record<string, unknown>>;
export declare function auditSync(options?: AuditOptions): Record<string, unknown>;
/**
 * Create a signed attestation document (async).
 *
 * Requires the native module to be built with the `attestation` feature.
 * Throws if attestation is not available or if the claims are invalid.
 *
 * @param params - Object with subject, claims, and optional evidence/derivation/policyContext.
 * @returns The signed attestation as a SignedDocument.
 */
export declare function createAttestation(params: {
    subject: Record<string, unknown>;
    claims: Record<string, unknown>[];
    evidence?: Record<string, unknown>[];
    derivation?: Record<string, unknown>;
    policyContext?: Record<string, unknown>;
}): Promise<SignedDocument>;
/**
 * Create a signed attestation document (sync).
 *
 * @param params - Object with subject, claims, and optional evidence/derivation/policyContext.
 * @returns The signed attestation as a SignedDocument.
 */
export declare function createAttestationSync(params: {
    subject: Record<string, unknown>;
    claims: Record<string, unknown>[];
    evidence?: Record<string, unknown>[];
    derivation?: Record<string, unknown>;
    policyContext?: Record<string, unknown>;
}): SignedDocument;
/**
 * Verify an attestation document -- local tier (async).
 *
 * The returned object preserves the canonical wire-format field names from the
 * attestation/DSSE JSON contracts, which use camelCase.
 *
 * @param attestationJson - Raw JSON string of the attestation document. The given document itself
 *   is checked, whether or not it is stored. An object with only `jacsId` and `jacsVersion` names
 *   an attestation that is stored by this agent.
 * @param opts - Optional. Set full: true for full-tier verification.
 * @returns Verification result object.
 */
export declare function verifyAttestation(attestationJson: string, opts?: {
    full?: boolean;
}): Promise<AttestationVerificationResult>;
/**
 * Verify an attestation document -- local tier (sync).
 *
 * The returned object preserves the canonical wire-format field names from the
 * attestation/DSSE JSON contracts, which use camelCase.
 *
 * @param attestationJson - Raw JSON string of the attestation document. The given document itself
 *   is checked, whether or not it is stored. An object with only `jacsId` and `jacsVersion` names
 *   an attestation that is stored by this agent.
 * @param opts - Optional. Set full: true for full-tier verification.
 * @returns Verification result object.
 */
export declare function verifyAttestationSync(attestationJson: string, opts?: {
    full?: boolean;
}): AttestationVerificationResult;
/**
 * Lift a signed document into an attestation (async).
 *
 * @param signedDocJson - Raw JSON string of the signed document.
 * @param claims - Array of claim objects.
 * @returns The lifted attestation as a SignedDocument.
 */
export declare function liftToAttestation(signedDocJson: string, claims: Record<string, unknown>[]): Promise<SignedDocument>;
/**
 * Lift a signed document into an attestation (sync).
 *
 * @param signedDocJson - Raw JSON string of the signed document.
 * @param claims - Array of claim objects.
 * @returns The lifted attestation as a SignedDocument.
 */
export declare function liftToAttestationSync(signedDocJson: string, claims: Record<string, unknown>[]): SignedDocument;
/**
 * Export an attestation as a DSSE (Dead Simple Signing Envelope) (async).
 *
 * @param attestationJson - Raw JSON string of the attestation document.
 * @returns The DSSE envelope as a parsed object.
 */
export declare function exportAttestationDsse(attestationJson: string): Promise<DsseEnvelope>;
/**
 * Export an attestation as a DSSE (Dead Simple Signing Envelope) (sync).
 *
 * @param attestationJson - Raw JSON string of the attestation document.
 * @returns The DSSE envelope as a parsed object.
 */
export declare function exportAttestationDsseSync(attestationJson: string): DsseEnvelope;
