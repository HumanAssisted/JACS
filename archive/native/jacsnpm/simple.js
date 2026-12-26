"use strict";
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
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) __createBinding(result, mod, k);
    __setModuleDefault(result, mod);
    return result;
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.extractMediaSignature = exports.verifyImageSync = exports.verifyImage = exports.signImageSync = exports.signImage = exports.verifyTextSync = exports.verifyText = exports.signTextSync = exports.signText = exports.resolveAgreementV2BranchConflictSync = exports.resolveAgreementV2BranchConflict = exports.mergeAgreementV2TranscriptBranchesSync = exports.mergeAgreementV2TranscriptBranches = exports.detectAgreementV2BranchConflictTypedSync = exports.detectAgreementV2BranchConflictTyped = exports.detectAgreementV2BranchConflictSync = exports.detectAgreementV2BranchConflict = exports.verifyAgreementV2TypedSync = exports.verifyAgreementV2Typed = exports.verifyAgreementV2Sync = exports.verifyAgreementV2 = exports.signAgreementV2Sync = exports.signAgreementV2 = exports.applyAgreementV2Sync = exports.applyAgreementV2 = exports.createAgreementV2Sync = exports.createAgreementV2 = exports.AgreementV2Role = exports.signFileSync = exports.signFile = exports.updateDocumentSync = exports.updateDocument = exports.updateAgentSync = exports.updateAgent = exports.signMessageSync = exports.signMessage = exports.verifySelfSync = exports.verifySelf = exports.loadSync = exports.load = exports.createSync = exports.create = exports.quickstartSync = exports.quickstart = exports.isStrict = exports.SignedEventReplayError = exports.JACS_SECURITY_DIAGNOSTICS_CHANNEL = exports.createConfig = exports.hashString = exports.JacsAgent = void 0;
exports.verifyAttestation = exports.createAttestationSync = exports.createAttestation = exports.auditSync = exports.audit = exports.getTrustedAgent = exports.isTrusted = exports.untrustAgent = exports.listTrustedAgents = exports.trustAgentWithKey = exports.trustAgent = exports.checkAgreementSync = exports.checkAgreement = exports.signAgreementSync = exports.signAgreement = exports.createAgreementSync = exports.createAgreement = exports.getSetupInstructionsSync = exports.getSetupInstructions = exports.getWellKnownJson = exports.getDnsRecord = exports.setKeepKeyUnlocked = exports.forgetUnlockedKey = exports.reset = exports.debugInfo = exports.isLoaded = exports.getAgentInfo = exports.shareAgent = exports.sharePublicKey = exports.exportAgent = exports.getPublicKey = exports.verifyYamlSync = exports.verifyYaml = exports.fromHtmlSync = exports.fromHtml = exports.toHtmlSync = exports.toHtml = exports.fromYamlSync = exports.fromYaml = exports.toYamlSync = exports.toYaml = exports.reencryptKeySync = exports.reencryptKey = exports.verifyByIdSync = exports.verifyById = exports.verifyStandalone = exports.verifySync = exports.verify = exports.unwrapSignedEventWithReplayStore = exports.extractMediaSignatureSync = void 0;
exports.exportAttestationDsseSync = exports.exportAttestationDsse = exports.liftToAttestationSync = exports.liftToAttestation = exports.verifyAttestationSync = void 0;
const node_diagnostics_channel_1 = require("node:diagnostics_channel");
const index_1 = require("./index");
Object.defineProperty(exports, "JacsAgent", { enumerable: true, get: function () { return index_1.JacsAgent; } });
Object.defineProperty(exports, "hashString", { enumerable: true, get: function () { return index_1.hashString; } });
Object.defineProperty(exports, "createConfig", { enumerable: true, get: function () { return index_1.createConfig; } });
const path = __importStar(require("path"));
const fs = __importStar(require("fs"));
const crypto_1 = require("crypto");
const deprecation_1 = require("./deprecation");
const verification_1 = require("./verification");
/** Node diagnostics_channel name for structured JACS security outcomes. */
exports.JACS_SECURITY_DIAGNOSTICS_CHANNEL = 'jacs.security';
const jacsSecurityChannel = (0, node_diagnostics_channel_1.channel)(exports.JACS_SECURITY_DIAGNOSTICS_CHANNEL);
class SignedEventReplayError extends Error {
    constructor(code, message) {
        super(`${code}: ${message}`);
        this.name = 'SignedEventReplayError';
        this.code = code;
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
exports.SignedEventReplayError = SignedEventReplayError;
// =============================================================================
// Global State
// =============================================================================
let globalAgent = null;
/**
 * Auxiliary global JacsSimpleAgent used by the inline-text / image
 * module-level helpers (signText / verifyText / signImage / verifyImage /
 * extractMediaSignature). See JacsClient for the same pattern.
 */
let globalSimpleAgent = null;
let agentInfo = null;
let strictMode = false;
/** What `setKeepKeyUnlocked` was last called with, if it was. */
let keepKeyUnlocked = null;
/** Monotonic lifecycle epoch used to reject stale async load/quickstart completions. */
let lifecycleEpoch = 0;
/**
 * The agents are not used any more. They forget their keys now, and not only
 * when the garbage collector frees them, and calls that still run keep none.
 */
function discardKeys() {
    globalAgent?.setKeepKeyUnlocked(false);
    globalSimpleAgent?.setKeepKeyUnlocked(false);
}
function adoptClientState(client, expectedEpoch) {
    const state = client;
    if (expectedEpoch !== undefined && expectedEpoch !== lifecycleEpoch) {
        state.agent?.setKeepKeyUnlocked(false);
        state.simpleAgent?.setKeepKeyUnlocked(false);
        try {
            state.agent?.setPrivateKeyPassword(null);
        }
        catch {
            // Best-effort cleanup for a stale async completion.
        }
        throw new Error('Operation cancelled: superseded by a newer lifecycle operation');
    }
    if (expectedEpoch === undefined) {
        lifecycleEpoch += 1;
    }
    discardKeys();
    globalAgent = state.agent ?? null;
    globalSimpleAgent = state.simpleAgent ?? null;
    if (keepKeyUnlocked !== null) {
        globalAgent?.setKeepKeyUnlocked(keepKeyUnlocked);
        globalSimpleAgent?.setKeepKeyUnlocked(keepKeyUnlocked);
    }
    agentInfo = state.info ? { ...state.info } : null;
    strictMode = state._strict ?? strictMode;
    if (!agentInfo) {
        throw new Error('No agent loaded. Call quickstart({ name, domain }) for zero-config setup, or load() for a persistent agent.');
    }
    return agentInfo;
}
function resolveStrict(explicit) {
    if (explicit !== undefined) {
        return explicit;
    }
    const envStrict = process.env.JACS_STRICT_MODE;
    return envStrict === 'true' || envStrict === '1';
}
function isStrict() {
    return strictMode;
}
exports.isStrict = isStrict;
function resolveCreatePaths(configPath, dataDirectory, keyDirectory) {
    const resolvedConfigPath = configPath ?? './jacs.config.json';
    const configDir = path.dirname(path.resolve(resolvedConfigPath));
    const cwd = path.resolve(process.cwd());
    return {
        configPath: resolvedConfigPath,
        dataDirectory: dataDirectory ?? (configDir === cwd ? './jacs_data' : path.join(configDir, 'jacs_data')),
        keyDirectory: keyDirectory ?? (configDir === cwd ? './jacs_keys' : path.join(configDir, 'jacs_keys')),
    };
}
function resolvePrivateKeyPassword(configPath, keyDirectory, explicitPassword) {
    return (0, index_1.resolvePrivateKeyPassword)(configPath ? path.resolve(configPath) : null, keyDirectory ?? null, explicitPassword ?? null);
}
function normalizeDocumentInput(document) {
    if (typeof document === 'string') {
        return document;
    }
    if (document && typeof document === 'object') {
        if (typeof document.raw === 'string') {
            return document.raw;
        }
        if (typeof document.raw_json === 'string') {
            return document.raw_json;
        }
    }
    return JSON.stringify(document);
}
function normalizeJsonInput(value) {
    return typeof value === 'string' ? value : JSON.stringify(value);
}
const DEFAULT_SIGNED_EVENT_MAX_AGE_SECONDS = 300;
const DEFAULT_REPLAY_STORE_TIMEOUT_MS = 5000;
const MAX_REPLAY_STORE_TIMEOUT_MS = 30000;
const MAX_NAPI_U32 = 4294967295;
const MAX_SIGNED_EVENT_FUTURE_SKEW_SECONDS = 300;
const SIGNED_EVENT_REPLAY_PREPARATION_FIELDS = Object.freeze([
    'contractVersion',
    'status',
    'cryptographicallyVerified',
    'freshnessVerified',
    'replayConsumed',
    'signerId',
    'timestamp',
    'algorithm',
    'documentId',
    'eventSha256',
    'replayKey',
    'replayTtlSeconds',
    'expiresAtUnixSeconds',
]);
const SIGNED_EVENT_REPLAY_PREPARATION_FIELD_SET = new Set(SIGNED_EVENT_REPLAY_PREPARATION_FIELDS);
const NATIVE_JACS_AGENT_DIAGNOSTICS = index_1.JacsAgent.prototype.diagnostics;
const NATIVE_JACS_SIMPLE_AGENT_DIAGNOSTICS = index_1.JacsSimpleAgent.prototype.diagnostics;
function replayFailure(code, message) {
    return new SignedEventReplayError(code, message);
}
function publishReplayRejection(error) {
    const event = {
        level: 'warn',
        event: 'jacs_security_outcome',
        operation: 'signed_event_replay',
        outcome: 'rejected',
        error_code: error.code,
    };
    jacsSecurityChannel.publish(event);
}
function hasOwn(value, field) {
    return Object.prototype.hasOwnProperty.call(value, field);
}
function requirePositiveSafeInteger(value, name, maximum = Number.MAX_SAFE_INTEGER) {
    if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
        throw replayFailure('replay_store_invalid_result', `${name} must be a positive safe integer no greater than ${maximum}`);
    }
    return value;
}
function isWellFormedUtf16(value) {
    for (let index = 0; index < value.length; index += 1) {
        const codeUnit = value.charCodeAt(index);
        if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
            const next = value.charCodeAt(index + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff)) {
                return false;
            }
            index += 1;
        }
        else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
            return false;
        }
    }
    return true;
}
function requireWellFormedUtf16(value, name) {
    if (typeof value !== 'string' || !isWellFormedUtf16(value)) {
        throw replayFailure('replay_store_invalid_result', `${name} must be a well-formed UTF-16 string`);
    }
}
function advanceJsonString(raw, start) {
    let index = start + 1;
    while (index < raw.length) {
        const codeUnit = raw.charCodeAt(index);
        if (codeUnit === 0x22) {
            return index + 1;
        }
        if (codeUnit === 0x5c) {
            index += 2;
            continue;
        }
        index += 1;
    }
    return raw.length;
}
function skipJsonWhitespace(raw, start) {
    let index = start;
    while (index < raw.length && /\s/.test(raw[index])) {
        index += 1;
    }
    return index;
}
// JSON.parse overwrites duplicate object names. Native preparation is a flat
// object, so scan its top-level names as written before trusting the parsed
// value. Decoding each name also catches escaped aliases such as st\u0061tus.
function topLevelJsonObjectKeys(raw) {
    const keys = [];
    const seen = new Set();
    let index = skipJsonWhitespace(raw, 0);
    if (raw[index] !== '{') {
        return keys;
    }
    index += 1;
    while (index < raw.length) {
        index = skipJsonWhitespace(raw, index);
        if (raw[index] === '}') {
            return keys;
        }
        if (raw[index] !== '"') {
            return keys;
        }
        const keyStart = index;
        index = advanceJsonString(raw, index);
        const key = JSON.parse(raw.slice(keyStart, index));
        if (seen.has(key)) {
            throw replayFailure('replay_store_invalid_result', `native replay preparation contains duplicate field ${key}`);
        }
        seen.add(key);
        keys.push(key);
        index = skipJsonWhitespace(raw, index);
        if (raw[index] !== ':') {
            return keys;
        }
        index = skipJsonWhitespace(raw, index + 1);
        let nesting = 0;
        while (index < raw.length) {
            const character = raw[index];
            if (character === '"') {
                index = advanceJsonString(raw, index);
                continue;
            }
            if (character === '{' || character === '[') {
                nesting += 1;
            }
            else if (character === '}' || character === ']') {
                if (nesting === 0) {
                    break;
                }
                nesting -= 1;
            }
            else if (character === ',' && nesting === 0) {
                break;
            }
            index += 1;
        }
        if (raw[index] === ',') {
            index += 1;
            continue;
        }
        return keys;
    }
    return keys;
}
function daysInUtcMonth(year, month) {
    if (month === 2) {
        const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
        return leap ? 29 : 28;
    }
    return [4, 6, 9, 11].includes(month) ? 30 : 31;
}
function parseStrictRfc3339UnixSeconds(value) {
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(value);
    if (!match) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation timestamp must be strict RFC 3339');
    }
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const hour = Number(match[4]);
    const minute = Number(match[5]);
    const second = Number(match[6]);
    const offsetHour = match[8] === 'Z' ? 0 : Number(match[10]);
    const offsetMinute = match[8] === 'Z' ? 0 : Number(match[11]);
    if (year < 1970
        || month < 1 || month > 12
        || day < 1 || day > daysInUtcMonth(year, month)
        || hour > 23 || minute > 59 || second > 59
        || offsetHour > 23 || offsetMinute > 59) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation timestamp is not a valid RFC 3339 instant');
    }
    const instant = new Date(0);
    instant.setUTCFullYear(year, month - 1, day);
    instant.setUTCHours(hour, minute, second, 0);
    let unixSeconds = Math.floor(instant.getTime() / 1000);
    if (match[8] !== 'Z') {
        const offsetSeconds = offsetHour * 3600 + offsetMinute * 60;
        unixSeconds += match[9] === '+' ? -offsetSeconds : offsetSeconds;
    }
    if (!Number.isSafeInteger(unixSeconds) || unixSeconds < 0) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation timestamp is outside the supported range');
    }
    return unixSeconds;
}
function isNativeReplayAgent(agent) {
    try {
        if (agent instanceof index_1.JacsAgent) {
            NATIVE_JACS_AGENT_DIAGNOSTICS.call(agent);
            return true;
        }
        if (agent instanceof index_1.JacsSimpleAgent) {
            NATIVE_JACS_SIMPLE_AGENT_DIAGNOSTICS.call(agent);
            return true;
        }
        return false;
    }
    catch {
        return false;
    }
}
function isAsyncFunction(value) {
    try {
        const source = Function.prototype.toString.call(value);
        return Object.prototype.toString.call(value) === '[object AsyncFunction]'
            && /^\s*async(?:\s+function\b|\s*\(|\s+[A-Za-z_$])/.test(source);
    }
    catch {
        return false;
    }
}
function validateSharedReplayStore(store) {
    if (!store || (typeof store !== 'object' && typeof store !== 'function')) {
        throw replayFailure('replay_store_not_shared', 'signed-event delivery requires a shared replay store');
    }
    let scope;
    let name;
    let consume;
    try {
        const runtimeStore = store;
        scope = runtimeStore.scope;
        name = runtimeStore.name;
        consume = runtimeStore.consume;
    }
    catch {
        throw replayFailure('replay_store_unavailable', 'shared replay store metadata could not be read');
    }
    if (scope !== 'shared') {
        throw replayFailure('replay_store_not_shared', 'signed-event delivery requires store.scope === "shared"');
    }
    if (typeof name !== 'string' || name.trim().length === 0) {
        throw replayFailure('replay_store_invalid_result', 'shared replay store must provide a nonblank string name');
    }
    if (typeof consume !== 'function') {
        throw replayFailure('replay_store_unavailable', 'shared replay store must provide consume(key, ttlSeconds, signal)');
    }
    if (!isAsyncFunction(consume)) {
        throw replayFailure('replay_store_invalid_result', 'shared replay store consume must be declared async');
    }
    return {
        receiver: store,
        consume: consume,
    };
}
function parseReplayPreparation(rawPreparation, immutableEventJson, maxAgeSeconds) {
    let parsed;
    try {
        parsed = JSON.parse(rawPreparation);
    }
    catch {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation was not valid JSON');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation must be a JSON object');
    }
    const preparation = parsed;
    const rawFields = topLevelJsonObjectKeys(rawPreparation);
    const parsedFields = Object.keys(preparation);
    if (rawFields.length !== SIGNED_EVENT_REPLAY_PREPARATION_FIELDS.length
        || parsedFields.length !== SIGNED_EVENT_REPLAY_PREPARATION_FIELDS.length
        || rawFields.some((field) => !SIGNED_EVENT_REPLAY_PREPARATION_FIELD_SET.has(field))
        || parsedFields.some((field) => !SIGNED_EVENT_REPLAY_PREPARATION_FIELD_SET.has(field))) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation fields do not exactly match contract version 1');
    }
    if (preparation.contractVersion !== 1
        || preparation.status !== 'crypto_verified_replay_pending'
        || preparation.cryptographicallyVerified !== true
        || preparation.freshnessVerified !== true
        || preparation.replayConsumed !== false) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation did not satisfy the fixed contract values');
    }
    for (const field of [
        'signerId',
        'timestamp',
        'algorithm',
        'documentId',
        'eventSha256',
        'replayKey',
    ]) {
        const value = preparation[field];
        if (typeof value !== 'string' || value.length === 0 || !isWellFormedUtf16(value)) {
            throw replayFailure('replay_store_invalid_result', `native replay preparation field ${field} must be a non-empty well-formed string`);
        }
    }
    const expectedSha256 = (0, crypto_1.createHash)('sha256')
        .update(immutableEventJson, 'utf8')
        .digest('hex');
    if (!/^[0-9a-f]{64}$/.test(preparation.eventSha256)
        || preparation.eventSha256 !== expectedSha256) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation did not bind the exact signed-event UTF-8 bytes');
    }
    const signerId = preparation.signerId;
    const documentId = preparation.documentId;
    const replayScope = `signed-event:${signerId}`;
    const expectedReplayKey = `jacs-replay-v1:${Buffer.byteLength(replayScope, 'utf8')}:${replayScope}:${documentId}`;
    if (preparation.replayKey !== expectedReplayKey) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation replay key does not match signer and document');
    }
    const maximumReplayTtlSeconds = maxAgeSeconds + MAX_SIGNED_EVENT_FUTURE_SKEW_SECONDS + 1;
    const replayTtlSeconds = requirePositiveSafeInteger(preparation.replayTtlSeconds, 'replayTtlSeconds', maximumReplayTtlSeconds);
    const expiresAtUnixSeconds = requirePositiveSafeInteger(preparation.expiresAtUnixSeconds, 'expiresAtUnixSeconds');
    const issuedAtUnixSeconds = parseStrictRfc3339UnixSeconds(preparation.timestamp);
    const nowUnixSeconds = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(nowUnixSeconds) || nowUnixSeconds < 0) {
        throw replayFailure('replay_store_invalid_result', 'system clock is outside the supported range');
    }
    if (issuedAtUnixSeconds > nowUnixSeconds + MAX_SIGNED_EVENT_FUTURE_SKEW_SECONDS) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation timestamp exceeds allowed future skew');
    }
    const expectedExpiry = issuedAtUnixSeconds + maxAgeSeconds;
    if (!Number.isSafeInteger(expectedExpiry) || expectedExpiry !== expiresAtUnixSeconds) {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation expiry does not match timestamp plus maxAgeSeconds');
    }
    if (nowUnixSeconds > expiresAtUnixSeconds) {
        throw replayFailure('signed_event_expired', 'signed event expired before replay consumption');
    }
    const minimumSafeTtl = expiresAtUnixSeconds - nowUnixSeconds + 1;
    if (replayTtlSeconds < minimumSafeTtl) {
        throw replayFailure('replay_store_invalid_result', 'native replay TTL ends before the signed event absolute expiry');
    }
    return preparation;
}
async function consumeReplayWithTimeout(store, replayKey, replayTtlSeconds, timeoutMs) {
    const controller = new AbortController();
    let timedOut = false;
    let timer;
    const timeoutError = replayFailure('replay_store_timeout', `shared replay store did not respond within ${timeoutMs}ms`);
    const timeout = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            timedOut = true;
            controller.abort();
            reject(timeoutError);
        }, timeoutMs);
    });
    const consumption = Promise.resolve().then(() => store.consume.call(store.receiver, replayKey, replayTtlSeconds, controller.signal));
    try {
        return await Promise.race([consumption, timeout]);
    }
    catch (error) {
        if (timedOut || error === timeoutError) {
            throw timeoutError;
        }
        throw replayFailure('replay_store_unavailable', 'shared replay store consume failed');
    }
    finally {
        if (timer !== undefined) {
            clearTimeout(timer);
        }
    }
}
function requireQuickstartIdentity(options) {
    if (!options || typeof options !== 'object') {
        throw new Error('quickstart() requires options.name and options.domain.');
    }
    const name = typeof options.name === 'string' ? options.name.trim() : '';
    const domain = typeof options.domain === 'string' ? options.domain.trim() : '';
    if (!name) {
        throw new Error('quickstart() requires options.name.');
    }
    if (!domain) {
        throw new Error('quickstart() requires options.domain.');
    }
    return {
        name,
        domain,
        description: options.description?.trim() || '',
    };
}
function toQuickstartInfo(info) {
    return {
        agentId: info.agentId,
        name: info.name || '',
        version: info.version || '',
        algorithm: info.algorithm || '',
        configPath: info.configPath || '',
        keyDirectory: info.keyDirectory || '',
        dataDirectory: info.dataDirectory || '',
        publicKeyPath: info.publicKeyPath || '',
        privateKeyPath: info.privateKeyPath || '',
        domain: info.domain || '',
        dnsRecord: info.dnsRecord || '',
        dnsRecordName: info.dnsRecordName || '',
        dnsRecordValue: info.dnsRecordValue || '',
    };
}
function createRawDocumentPayload(jacsType, extra) {
    return JSON.stringify({
        jacsType,
        jacsLevel: 'raw',
        ...extra,
    });
}
function createDocumentImpl(agent, docContent, filePath, embed, isSync) {
    if (isSync) {
        return agent.createDocumentSync(docContent, null, null, true, filePath, embed);
    }
    return agent.createDocument(docContent, null, null, true, filePath, embed);
}
function makeVerificationSuccess(signerId = '') {
    return {
        valid: true,
        signerId,
        timestamp: '',
        attachments: [],
        errors: [],
    };
}
function makeVerificationFailure(e, strictPrefix, signerId = '') {
    if (strictMode) {
        throw new Error(`${strictPrefix} (strict mode): ${e}`);
    }
    return {
        valid: false,
        signerId,
        timestamp: '',
        attachments: [],
        errors: [String(e)],
    };
}
function invalidDocumentIdResult(documentId) {
    return {
        valid: false,
        signerId: '',
        timestamp: '',
        attachments: [],
        errors: [
            `Document ID must be in 'uuid:version' format, got '${documentId}'. Use verify() with the full JSON string instead.`
        ],
    };
}
function extractAttachmentsFromDocument(doc) {
    return (doc.jacsFiles || []).map((f) => ({
        filename: f.path || f.filename || '',
        mimeType: f.mimetype || f.mimeType || 'application/octet-stream',
        hash: f.sha256 || '',
        embedded: f.embed || false,
        content: (f.contents || f.content) ? Buffer.from(f.contents || f.content, 'base64') : undefined,
    }));
}
function parseCreateResult(resultJson, options) {
    const info = JSON.parse(resultJson);
    const configPath = info.config_path || options.configPath || './jacs.config.json';
    const dataDirectory = info.data_directory || options.dataDirectory || './jacs_data';
    const keyDirectory = info.key_directory || options.keyDirectory || './jacs_keys';
    return {
        agentId: info.agent_id || '',
        name: info.name || options.name,
        publicKeyPath: info.public_key_path || '',
        configPath,
        version: info.version || '',
        algorithm: info.algorithm || options.algorithm || 'pq2025',
        privateKeyPath: info.private_key_path || '',
        dataDirectory,
        keyDirectory,
        domain: info.domain || options.domain || '',
        dnsRecord: info.dns_record || '',
        dnsRecordName: info.dns_record_name || '',
        dnsRecordValue: info.dns_record_value || '',
    };
}
function parseSignedResult(result) {
    const doc = JSON.parse(result);
    return {
        raw: result,
        documentId: doc.jacsId || '',
        agentId: doc.jacsSignature?.agentID || '',
        timestamp: doc.jacsSignature?.date || '',
    };
}
function requireAgent() {
    if (!globalAgent) {
        throw new Error('No agent loaded. Call quickstart({ name, domain }) for zero-config setup, or load() for a persistent agent.');
    }
    return globalAgent;
}
async function withAgentPassword(operation) {
    const agent = requireAgent();
    return operation(agent);
}
function withAgentPasswordSync(operation) {
    const agent = requireAgent();
    return operation(agent);
}
function verifyImpl(signedDocument, agent, isSync) {
    const trimmed = signedDocument.trim();
    if (trimmed.length > 0 && !trimmed.startsWith('{') && !trimmed.startsWith('[')) {
        const result = {
            valid: false,
            signerId: '',
            timestamp: '',
            attachments: [],
            errors: [
                `Input does not appear to be a JSON document. If you have a document ID (e.g., 'uuid:version'), use verifyById() instead. Received: '${trimmed.substring(0, 50)}${trimmed.length > 50 ? '...' : ''}'`
            ],
        };
        return isSync ? result : Promise.resolve(result);
    }
    let doc;
    try {
        doc = JSON.parse(signedDocument);
    }
    catch (e) {
        const result = {
            valid: false,
            signerId: '',
            timestamp: '',
            attachments: [],
            errors: [`Invalid JSON: ${e}`],
        };
        return isSync ? result : Promise.resolve(result);
    }
    const extractAttachments = () => extractAttachmentsFromDocument(doc);
    const signatureMetadata = (0, verification_1.authenticatedSignatureMetadata)(doc);
    const makeSuccess = () => ({
        valid: true,
        data: doc.content,
        signerId: signatureMetadata.signerId,
        timestamp: signatureMetadata.timestamp,
        attachments: extractAttachments(),
        errors: [],
        ...(0, verification_1.unsignedSections)(doc),
    });
    const makeFailure = (e) => {
        if (strictMode) {
            throw new Error(`Verification failed (strict mode): ${e}`);
        }
        return {
            valid: false,
            signerId: '',
            timestamp: '',
            attachments: [],
            errors: [String(e)],
        };
    };
    if (isSync) {
        try {
            const verified = agent.verifyDocumentSync(signedDocument);
            (0, verification_1.requireLiteralTrueVerification)(verified, 'Native document verification');
            return makeSuccess();
        }
        catch (e) {
            return makeFailure(e);
        }
    }
    else {
        return agent.verifyDocument(signedDocument)
            .then((verified) => {
            (0, verification_1.requireLiteralTrueVerification)(verified, 'Native document verification');
            return makeSuccess();
        })
            .catch((e) => makeFailure(e));
    }
}
function ensurePassword(configPath, keyDirectory) {
    return (0, index_1.quickstartPrivateKeyPassword)(configPath ? path.resolve(configPath) : null, keyDirectory ?? null);
}
/**
 * Quickstart: loads or creates a persistent agent.
 * @returns Promise<QuickstartInfo>
 */
async function quickstart(options) {
    const epoch = ++lifecycleEpoch;
    const { JacsClient } = require('./client');
    const client = await JacsClient.quickstart(options);
    return toQuickstartInfo(adoptClientState(client, epoch));
}
exports.quickstart = quickstart;
/**
 * Quickstart (sync variant, blocks event loop).
 */
function quickstartSync(options) {
    const { JacsClient } = require('./client');
    const client = JacsClient.quickstartSync(options);
    return toQuickstartInfo(adoptClientState(client));
}
exports.quickstartSync = quickstartSync;
function resolveCreatePassword(options) {
    const p = resolvePrivateKeyPassword(options.configPath ?? null, options.keyDirectory ?? null, options.password ?? null);
    if (!p) {
        throw new Error('Missing private key password. Pass options.password or set JACS_PRIVATE_KEY_PASSWORD.');
    }
    return p;
}
function createNativeArgs(options, password) {
    return [
        options.name,
        password,
        options.algorithm ?? null,
        options.dataDirectory ?? null,
        options.keyDirectory ?? null,
        options.configPath ?? null,
        options.agentType ?? null,
        options.description ?? null,
        options.domain ?? null,
        options.defaultStorage ?? null,
    ];
}
/**
 * Creates a new JACS agent with cryptographic keys.
 */
async function create(options) {
    const password = resolveCreatePassword(options);
    const normalizedOptions = {
        ...options,
        ...resolveCreatePaths(options.configPath ?? null, options.dataDirectory ?? null, options.keyDirectory ?? null),
    };
    const resultJson = await (0, index_1.createAgent)(...createNativeArgs(normalizedOptions, password));
    return parseCreateResult(resultJson, normalizedOptions);
}
exports.create = create;
/**
 * Creates a new JACS agent (sync, blocks event loop).
 */
function createSync(options) {
    const password = resolveCreatePassword(options);
    const normalizedOptions = {
        ...options,
        ...resolveCreatePaths(options.configPath ?? null, options.dataDirectory ?? null, options.keyDirectory ?? null),
    };
    const resultJson = (0, index_1.createAgentSync)(...createNativeArgs(normalizedOptions, password));
    return parseCreateResult(resultJson, normalizedOptions);
}
exports.createSync = createSync;
/**
 * Loads an existing agent from a configuration file.
 */
async function load(configPath, options) {
    const epoch = ++lifecycleEpoch;
    const { JacsClient } = require('./client');
    const client = new JacsClient({ strict: options?.strict });
    await client.load(configPath, options);
    return adoptClientState(client, epoch);
}
exports.load = load;
/**
 * Loads an existing agent (sync, blocks event loop).
 */
function loadSync(configPath, options) {
    const { JacsClient } = require('./client');
    const client = new JacsClient({ strict: options?.strict });
    client.loadSync(configPath, options);
    return adoptClientState(client);
}
exports.loadSync = loadSync;
/**
 * Verifies the currently loaded agent's integrity.
 */
async function verifySelf() {
    const agent = requireAgent();
    try {
        const verified = await agent.verifyAgent();
        (0, verification_1.requireLiteralTrueVerification)(verified, 'Native agent verification');
        return makeVerificationSuccess(agentInfo?.agentId || '');
    }
    catch (e) {
        return makeVerificationFailure(e, 'Self-verification failed');
    }
}
exports.verifySelf = verifySelf;
/**
 * Verifies the currently loaded agent's integrity (sync).
 */
function verifySelfSync() {
    const agent = requireAgent();
    try {
        const verified = agent.verifyAgentSync();
        (0, verification_1.requireLiteralTrueVerification)(verified, 'Native agent verification');
        return makeVerificationSuccess(agentInfo?.agentId || '');
    }
    catch (e) {
        return makeVerificationFailure(e, 'Self-verification failed');
    }
}
exports.verifySelfSync = verifySelfSync;
/**
 * Signs arbitrary data with the legacy signed-message type label.
 */
async function signMessage(data) {
    const docContent = createRawDocumentPayload('message', { content: data });
    return withAgentPassword(async (agent) => {
        const result = await createDocumentImpl(agent, docContent, null, null, false);
        return parseSignedResult(result);
    });
}
exports.signMessage = signMessage;
/**
 * Signs arbitrary data (sync, blocks event loop).
 */
function signMessageSync(data) {
    const docContent = createRawDocumentPayload('message', { content: data });
    return withAgentPasswordSync((agent) => {
        const result = createDocumentImpl(agent, docContent, null, null, true);
        return parseSignedResult(result);
    });
}
exports.signMessageSync = signMessageSync;
/**
 * Updates the agent document with new data and re-signs it.
 */
async function updateAgent(newAgentData) {
    return withAgentPassword((agent) => agent.updateAgent(normalizeJsonInput(newAgentData)));
}
exports.updateAgent = updateAgent;
/**
 * Updates the agent document (sync, blocks event loop).
 */
function updateAgentSync(newAgentData) {
    return withAgentPasswordSync((agent) => agent.updateAgentSync(normalizeJsonInput(newAgentData)));
}
exports.updateAgentSync = updateAgentSync;
/**
 * Updates an existing document with new data and re-signs it.
 */
async function updateDocument(documentId, newDocumentData, attachments, embed) {
    const dataString = normalizeJsonInput(newDocumentData);
    return withAgentPassword(async (agent) => {
        const result = await agent.updateDocument(documentId, dataString, attachments || null, embed ?? null);
        return parseSignedResult(result);
    });
}
exports.updateDocument = updateDocument;
/**
 * Updates an existing document (sync, blocks event loop).
 */
function updateDocumentSync(documentId, newDocumentData, attachments, embed) {
    const dataString = normalizeJsonInput(newDocumentData);
    return withAgentPasswordSync((agent) => {
        const result = agent.updateDocumentSync(documentId, dataString, attachments || null, embed ?? null);
        return parseSignedResult(result);
    });
}
exports.updateDocumentSync = updateDocumentSync;
/**
 * Signs a file with optional content embedding.
 */
async function signFile(filePath, embed = false) {
    requireAgent();
    if (!fs.existsSync(filePath)) {
        throw new Error(`File not found: ${filePath}`);
    }
    const docContent = createRawDocumentPayload('file', {
        filename: path.basename(filePath),
    });
    return withAgentPassword(async (agent) => {
        const result = await createDocumentImpl(agent, docContent, filePath, embed, false);
        return parseSignedResult(result);
    });
}
exports.signFile = signFile;
/**
 * Signs a file (sync, blocks event loop).
 */
function signFileSync(filePath, embed = false) {
    requireAgent();
    if (!fs.existsSync(filePath)) {
        throw new Error(`File not found: ${filePath}`);
    }
    const docContent = createRawDocumentPayload('file', {
        filename: path.basename(filePath),
    });
    return withAgentPasswordSync((agent) => {
        const result = createDocumentImpl(agent, docContent, filePath, embed, true);
        return parseSignedResult(result);
    });
}
exports.signFileSync = signFileSync;
function requireSimpleAgent() {
    if (!globalSimpleAgent && agentInfo?.configPath) {
        const loaded = index_1.JacsSimpleAgent.load(agentInfo.configPath, strictMode);
        if (keepKeyUnlocked !== null) {
            loaded.setKeepKeyUnlocked(keepKeyUnlocked);
        }
        globalSimpleAgent = loaded;
    }
    if (!globalSimpleAgent) {
        throw new Error('No agent loaded. Call quickstart({ name, domain }), load(), or create() first.');
    }
    return globalSimpleAgent;
}
/** Constant accessor for the {@link AgreementV2Role} values. */
exports.AgreementV2Role = {
    SIGNER: 'signer',
    WITNESS: 'witness',
    NOTARY: 'notary',
};
async function createAgreementV2(input) {
    return requireSimpleAgent().createAgreementV2(normalizeJsonInput(input));
}
exports.createAgreementV2 = createAgreementV2;
function createAgreementV2Sync(input) {
    return requireSimpleAgent().createAgreementV2Sync(normalizeJsonInput(input));
}
exports.createAgreementV2Sync = createAgreementV2Sync;
async function applyAgreementV2(document, mutation) {
    return requireSimpleAgent().applyAgreementV2(normalizeDocumentInput(document), normalizeJsonInput(mutation));
}
exports.applyAgreementV2 = applyAgreementV2;
function applyAgreementV2Sync(document, mutation) {
    return requireSimpleAgent().applyAgreementV2Sync(normalizeDocumentInput(document), normalizeJsonInput(mutation));
}
exports.applyAgreementV2Sync = applyAgreementV2Sync;
async function signAgreementV2(document, role = 'signer') {
    return requireSimpleAgent().signAgreementV2(normalizeDocumentInput(document), role);
}
exports.signAgreementV2 = signAgreementV2;
function signAgreementV2Sync(document, role = 'signer') {
    return requireSimpleAgent().signAgreementV2Sync(normalizeDocumentInput(document), role);
}
exports.signAgreementV2Sync = signAgreementV2Sync;
async function verifyAgreementV2(document) {
    return requireSimpleAgent().verifyAgreementV2(normalizeDocumentInput(document));
}
exports.verifyAgreementV2 = verifyAgreementV2;
function verifyAgreementV2Sync(document) {
    return requireSimpleAgent().verifyAgreementV2Sync(normalizeDocumentInput(document));
}
exports.verifyAgreementV2Sync = verifyAgreementV2Sync;
/**
 * Convenience wrapper over {@link verifyAgreementV2} that types the parsed
 * report. Identical runtime behaviour; only the static type is narrowed.
 */
async function verifyAgreementV2Typed(document) {
    return (await verifyAgreementV2(document));
}
exports.verifyAgreementV2Typed = verifyAgreementV2Typed;
/** Sync variant of {@link verifyAgreementV2Typed}. */
function verifyAgreementV2TypedSync(document) {
    return verifyAgreementV2Sync(document);
}
exports.verifyAgreementV2TypedSync = verifyAgreementV2TypedSync;
async function detectAgreementV2BranchConflict(base, left, right) {
    return requireSimpleAgent().detectAgreementV2BranchConflict(normalizeDocumentInput(base), normalizeDocumentInput(left), normalizeDocumentInput(right));
}
exports.detectAgreementV2BranchConflict = detectAgreementV2BranchConflict;
function detectAgreementV2BranchConflictSync(base, left, right) {
    return requireSimpleAgent().detectAgreementV2BranchConflictSync(normalizeDocumentInput(base), normalizeDocumentInput(left), normalizeDocumentInput(right));
}
exports.detectAgreementV2BranchConflictSync = detectAgreementV2BranchConflictSync;
/**
 * Convenience wrapper over {@link detectAgreementV2BranchConflict} that types
 * the parsed analysis. Identical runtime behaviour.
 */
async function detectAgreementV2BranchConflictTyped(base, left, right) {
    return (await detectAgreementV2BranchConflict(base, left, right));
}
exports.detectAgreementV2BranchConflictTyped = detectAgreementV2BranchConflictTyped;
/** Sync variant of {@link detectAgreementV2BranchConflictTyped}. */
function detectAgreementV2BranchConflictTypedSync(base, left, right) {
    return detectAgreementV2BranchConflictSync(base, left, right);
}
exports.detectAgreementV2BranchConflictTypedSync = detectAgreementV2BranchConflictTypedSync;
async function mergeAgreementV2TranscriptBranches(base, left, right) {
    return requireSimpleAgent().mergeAgreementV2TranscriptBranches(normalizeDocumentInput(base), normalizeDocumentInput(left), normalizeDocumentInput(right));
}
exports.mergeAgreementV2TranscriptBranches = mergeAgreementV2TranscriptBranches;
function mergeAgreementV2TranscriptBranchesSync(base, left, right) {
    return requireSimpleAgent().mergeAgreementV2TranscriptBranchesSync(normalizeDocumentInput(base), normalizeDocumentInput(left), normalizeDocumentInput(right));
}
exports.mergeAgreementV2TranscriptBranchesSync = mergeAgreementV2TranscriptBranchesSync;
async function resolveAgreementV2BranchConflict(base, previous, side, mutation) {
    return requireSimpleAgent().resolveAgreementV2BranchConflict(normalizeDocumentInput(base), normalizeDocumentInput(previous), normalizeDocumentInput(side), normalizeJsonInput(mutation));
}
exports.resolveAgreementV2BranchConflict = resolveAgreementV2BranchConflict;
function resolveAgreementV2BranchConflictSync(base, previous, side, mutation) {
    return requireSimpleAgent().resolveAgreementV2BranchConflictSync(normalizeDocumentInput(base), normalizeDocumentInput(previous), normalizeDocumentInput(side), normalizeJsonInput(mutation));
}
exports.resolveAgreementV2BranchConflictSync = resolveAgreementV2BranchConflictSync;
async function signText(filePath, opts) {
    return requireSimpleAgent().signText(filePath, opts?.noBackup ?? false);
}
exports.signText = signText;
function signTextSync(filePath, opts) {
    return requireSimpleAgent().signTextSync(filePath, opts?.noBackup ?? false);
}
exports.signTextSync = signTextSync;
/**
 * Verify inline JACS signatures in a text/markdown file. Check `valid` on the
 * result, a `VerifyTextResult`, and who signed, not only `status`: see
 * `JacsClient.verifyText`.
 */
async function verifyText(filePath, opts) {
    return requireSimpleAgent().verifyText(filePath, {
        strict: opts?.strict ?? false,
        keyDir: opts?.keyDir,
    });
}
exports.verifyText = verifyText;
function verifyTextSync(filePath, opts) {
    return requireSimpleAgent().verifyTextSync(filePath, {
        strict: opts?.strict ?? false,
        keyDir: opts?.keyDir,
    });
}
exports.verifyTextSync = verifyTextSync;
async function signImage(inputPath, outputPath, opts) {
    return requireSimpleAgent().signImage(inputPath, outputPath, {
        robust: opts?.robust ?? false,
        format: opts?.format,
        refuseOverwrite: opts?.refuseOverwrite ?? false,
    });
}
exports.signImage = signImage;
function signImageSync(inputPath, outputPath, opts) {
    return requireSimpleAgent().signImageSync(inputPath, outputPath, {
        robust: opts?.robust ?? false,
        format: opts?.format,
        refuseOverwrite: opts?.refuseOverwrite ?? false,
    });
}
exports.signImageSync = signImageSync;
async function verifyImage(filePath, opts) {
    return requireSimpleAgent().verifyImage(filePath, {
        strict: opts?.strict ?? false,
        keyDir: opts?.keyDir,
        robust: opts?.robust ?? false,
    });
}
exports.verifyImage = verifyImage;
function verifyImageSync(filePath, opts) {
    return requireSimpleAgent().verifyImageSync(filePath, {
        strict: opts?.strict ?? false,
        keyDir: opts?.keyDir,
        robust: opts?.robust ?? false,
    });
}
exports.verifyImageSync = verifyImageSync;
async function extractMediaSignature(filePath, opts) {
    return requireSimpleAgent().extractMediaSignature(filePath, {
        rawPayload: opts?.rawPayload ?? false,
    });
}
exports.extractMediaSignature = extractMediaSignature;
function extractMediaSignatureSync(filePath, opts) {
    return requireSimpleAgent().extractMediaSignatureSync(filePath, {
        rawPayload: opts?.rawPayload ?? false,
    });
}
exports.extractMediaSignatureSync = extractMediaSignatureSync;
/**
 * Verify an exact signed-event JSON string, atomically consume its replay key
 * in an application-owned shared store, and only then release its data.
 *
 * The native preparation step runs on the NAPI worker pool. The application
 * store must implement a cross-replica atomic consume operation where literal
 * `true` means this was the first accepted delivery and literal `false` means
 * a duplicate.
 */
async function unwrapSignedEventWithReplayStoreImpl(agent, eventJson, serverKeysJson, store, options = {}) {
    requireWellFormedUtf16(eventJson, 'eventJson');
    requireWellFormedUtf16(serverKeysJson, 'serverKeysJson');
    if (!isNativeReplayAgent(agent)) {
        throw replayFailure('replay_store_invalid_result', 'agent must be a native JacsAgent or JacsSimpleAgent instance');
    }
    const validatedStore = validateSharedReplayStore(store);
    const maxAgeSeconds = requirePositiveSafeInteger(options.maxAgeSeconds ?? DEFAULT_SIGNED_EVENT_MAX_AGE_SECONDS, 'maxAgeSeconds', MAX_NAPI_U32);
    const requestedTimeoutMs = requirePositiveSafeInteger(options.timeoutMs ?? DEFAULT_REPLAY_STORE_TIMEOUT_MS, 'timeoutMs');
    const timeoutMs = Math.min(requestedTimeoutMs, MAX_REPLAY_STORE_TIMEOUT_MS);
    const immutableEventJson = eventJson;
    // Do not parse the event or inspect its data before native cryptographic and
    // freshness verification produces a no-payload preparation claim.
    const rawPreparation = await agent.prepareSignedEventReplay(immutableEventJson, serverKeysJson, maxAgeSeconds);
    if (typeof rawPreparation !== 'string') {
        throw replayFailure('replay_store_invalid_result', 'native replay preparation must be returned as a JSON string');
    }
    const preparation = parseReplayPreparation(rawPreparation, immutableEventJson, maxAgeSeconds);
    const consumed = await consumeReplayWithTimeout(validatedStore, preparation.replayKey, preparation.replayTtlSeconds, timeoutMs);
    if (consumed === false) {
        throw replayFailure('replay_duplicate', 'signed event replay key was already consumed');
    }
    if (consumed !== true) {
        throw replayFailure('replay_store_invalid_result', 'shared replay store consume must return literal true or false');
    }
    if (Math.floor(Date.now() / 1000) > preparation.expiresAtUnixSeconds) {
        throw replayFailure('signed_event_expired', 'signed event expired during replay consumption');
    }
    // The string passed to native verification is immutable. Parse that same
    // value only after atomic replay consumption succeeds.
    let event;
    try {
        event = JSON.parse(immutableEventJson);
    }
    catch {
        throw replayFailure('replay_store_invalid_result', 'verified signed-event JSON could not be parsed after replay consumption');
    }
    if (!event || typeof event !== 'object' || Array.isArray(event) || !hasOwn(event, 'data')) {
        throw replayFailure('replay_store_invalid_result', 'verified signed event did not contain data');
    }
    return {
        status: 'verified',
        verified: true,
        replayConsumed: true,
        data: event.data,
        signerId: preparation.signerId,
        timestamp: preparation.timestamp,
        algorithm: preparation.algorithm,
        documentId: preparation.documentId,
    };
}
async function unwrapSignedEventWithReplayStore(agent, eventJson, serverKeysJson, store, options = {}) {
    try {
        return await unwrapSignedEventWithReplayStoreImpl(agent, eventJson, serverKeysJson, store, options);
    }
    catch (error) {
        if (error instanceof SignedEventReplayError) {
            publishReplayRejection(error);
        }
        throw error;
    }
}
exports.unwrapSignedEventWithReplayStore = unwrapSignedEventWithReplayStore;
/**
 * Verifies a signed document and extracts its content.
 */
async function verify(signedDocument) {
    const agent = requireAgent();
    return verifyImpl(signedDocument, agent, false);
}
exports.verify = verify;
/**
 * Verifies a signed document (sync, blocks event loop).
 */
function verifySync(signedDocument) {
    const agent = requireAgent();
    return verifyImpl(signedDocument, agent, true);
}
exports.verifySync = verifySync;
/**
 * Verify a signed JACS document without loading an agent.
 */
function verifyStandalone(signedDocument, options) {
    const doc = typeof signedDocument === 'string' ? signedDocument : JSON.stringify(signedDocument);
    const r = (0, index_1.verifyDocumentStandalone)(doc, options?.keyResolution ?? undefined, options?.dataDirectory ?? undefined, options?.keyDirectory ?? undefined);
    const valid = r?.valid === true;
    return {
        valid,
        identityBindingStatus: valid && r.identityBindingStatus === 'locally_enrolled' ? 'locally_enrolled' : 'unavailable',
        identityBound: valid && r.identityBindingStatus === 'locally_enrolled',
        signerId: valid && typeof r.signerId === 'string' ? r.signerId : '',
        timestamp: valid && typeof r.timestamp === 'string' ? r.timestamp : '',
        attachments: [],
        errors: valid ? [] : ['Native standalone verification did not return literal true'],
        ...(valid && r.unsignedSections ? { unsignedSections: r.unsignedSections } : {}),
    };
}
exports.verifyStandalone = verifyStandalone;
/**
 * Verifies a document by its storage ID.
 */
async function verifyById(documentId) {
    const agent = requireAgent();
    if (!documentId.includes(':')) {
        return invalidDocumentIdResult(documentId);
    }
    try {
        // Read it once, so that the result is about the document that was verified.
        const storedJson = await agent.getDocumentById(documentId);
        const verified = await agent.verifyDocument(storedJson);
        (0, verification_1.requireLiteralTrueVerification)(verified, 'Native stored-document verification');
        const stored = JSON.parse(storedJson);
        const metadata = (0, verification_1.authenticatedSignatureMetadata)(stored);
        return {
            ...makeVerificationSuccess(metadata.signerId),
            timestamp: metadata.timestamp,
            attachments: extractAttachmentsFromDocument(stored || {}),
            ...(0, verification_1.unsignedSections)(stored),
        };
    }
    catch (e) {
        return makeVerificationFailure(e, 'Verification failed');
    }
}
exports.verifyById = verifyById;
/**
 * Verifies a document by its storage ID (sync, blocks event loop).
 */
function verifyByIdSync(documentId) {
    const agent = requireAgent();
    if (!documentId.includes(':')) {
        return invalidDocumentIdResult(documentId);
    }
    try {
        // Read it once, so that the result is about the document that was verified.
        const storedJson = agent.getDocumentByIdSync(documentId);
        const verified = agent.verifyDocumentSync(storedJson);
        (0, verification_1.requireLiteralTrueVerification)(verified, 'Native stored-document verification');
        const stored = JSON.parse(storedJson);
        const metadata = (0, verification_1.authenticatedSignatureMetadata)(stored);
        return {
            ...makeVerificationSuccess(metadata.signerId),
            timestamp: metadata.timestamp,
            attachments: extractAttachmentsFromDocument(stored || {}),
            ...(0, verification_1.unsignedSections)(stored),
        };
    }
    catch (e) {
        return makeVerificationFailure(e, 'Verification failed');
    }
}
exports.verifyByIdSync = verifyByIdSync;
/**
 * Re-encrypt the agent's private key with a new password.
 */
async function reencryptKey(oldPassword, newPassword) {
    const agent = requireAgent();
    await agent.reencryptKey(oldPassword, newPassword);
    // Drop the auxiliary SimpleAgent so it cannot retain the old unlocked/encrypted key.
    globalSimpleAgent?.setKeepKeyUnlocked(false);
    globalSimpleAgent = null;
}
exports.reencryptKey = reencryptKey;
/**
 * Re-encrypt the agent's private key (sync, blocks event loop).
 */
function reencryptKeySync(oldPassword, newPassword) {
    const agent = requireAgent();
    agent.reencryptKeySync(oldPassword, newPassword);
    globalSimpleAgent?.setKeepKeyUnlocked(false);
    globalSimpleAgent = null;
}
exports.reencryptKeySync = reencryptKeySync;
// =============================================================================
// Format Conversion (YAML / HTML)
// =============================================================================
/**
 * Convert a JSON string to YAML (async).
 */
async function toYaml(jsonStr) {
    return requireAgent().toYaml(jsonStr);
}
exports.toYaml = toYaml;
/**
 * Convert a JSON string to YAML (sync).
 */
function toYamlSync(jsonStr) {
    return requireAgent().toYamlSync(jsonStr);
}
exports.toYamlSync = toYamlSync;
/**
 * Convert a YAML string to pretty-printed JSON (async).
 */
async function fromYaml(yamlStr) {
    return requireAgent().fromYaml(yamlStr);
}
exports.fromYaml = fromYaml;
/**
 * Convert a YAML string to pretty-printed JSON (sync).
 */
function fromYamlSync(yamlStr) {
    return requireAgent().fromYamlSync(yamlStr);
}
exports.fromYamlSync = fromYamlSync;
/**
 * Convert a JSON string to a self-contained HTML document (async).
 */
async function toHtml(jsonStr) {
    return requireAgent().toHtml(jsonStr);
}
exports.toHtml = toHtml;
/**
 * Convert a JSON string to a self-contained HTML document (sync).
 */
function toHtmlSync(jsonStr) {
    return requireAgent().toHtmlSync(jsonStr);
}
exports.toHtmlSync = toHtmlSync;
/**
 * Extract JSON from an HTML document produced by toHtml() (async).
 */
async function fromHtml(htmlStr) {
    return requireAgent().fromHtml(htmlStr);
}
exports.fromHtml = fromHtml;
/**
 * Extract JSON from an HTML document produced by toHtml() (sync).
 */
function fromHtmlSync(htmlStr) {
    return requireAgent().fromHtmlSync(htmlStr);
}
exports.fromHtmlSync = fromHtmlSync;
/**
 * Convert YAML to JSON and verify the resulting document (async).
 */
async function verifyYaml(yamlStr) {
    return requireAgent().verifyYaml(yamlStr);
}
exports.verifyYaml = verifyYaml;
/**
 * Convert YAML to JSON and verify the resulting document (sync).
 */
function verifyYamlSync(yamlStr) {
    return requireAgent().verifyYamlSync(yamlStr);
}
exports.verifyYamlSync = verifyYamlSync;
// =============================================================================
// Pure sync helpers (no NAPI calls, stay sync-only)
// =============================================================================
function getPublicKey() {
    return requireAgent().getPublicKeyPem();
}
exports.getPublicKey = getPublicKey;
function exportAgent() {
    return requireAgent().exportAgent();
}
exports.exportAgent = exportAgent;
/** @deprecated Use getPublicKey() instead. */
function sharePublicKey() {
    (0, deprecation_1.warnDeprecated)('sharePublicKey', 'getPublicKey');
    return getPublicKey();
}
exports.sharePublicKey = sharePublicKey;
/** @deprecated Use exportAgent() instead. */
function shareAgent() {
    (0, deprecation_1.warnDeprecated)('shareAgent', 'exportAgent');
    return exportAgent();
}
exports.shareAgent = shareAgent;
function getAgentInfo() {
    return agentInfo;
}
exports.getAgentInfo = getAgentInfo;
function isLoaded() {
    return globalAgent !== null;
}
exports.isLoaded = isLoaded;
function debugInfo() {
    if (!globalAgent) {
        return { jacs_version: 'unknown', agent_loaded: false };
    }
    try {
        return JSON.parse(globalAgent.diagnostics());
    }
    catch {
        return { jacs_version: 'unknown', agent_loaded: false };
    }
}
exports.debugInfo = debugInfo;
function reset() {
    lifecycleEpoch += 1;
    if (globalAgent) {
        try {
            globalAgent.setPrivateKeyPassword(null);
        }
        catch {
            // Best-effort cleanup; the instance is being discarded anyway.
        }
    }
    discardKeys();
    globalAgent = null;
    globalSimpleAgent = null;
    agentInfo = null;
    strictMode = false;
    keepKeyUnlocked = null;
}
exports.reset = reset;
/**
 * Wipe the unlocked private key of the loaded agent from memory at once.
 *
 * There is one only after `setKeepKeyUnlocked(true)` or with
 * `JACS_KEEP_KEY_UNLOCKED=true`. The next signature unlocks the key from the
 * password again.
 */
function forgetUnlockedKey() {
    requireAgent().forgetUnlockedKey();
    globalSimpleAgent?.forgetUnlockedKey();
}
exports.forgetUnlockedKey = forgetUnlockedKey;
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
function setKeepKeyUnlocked(keep) {
    requireAgent().setKeepKeyUnlocked(keep);
    globalSimpleAgent?.setKeepKeyUnlocked(keep);
    keepKeyUnlocked = keep;
}
exports.setKeepKeyUnlocked = setKeepKeyUnlocked;
/**
 * The DNS TXT record of the loaded agent as one zone-file line. The form of a DNS
 * provider wants the name and the value separately: `getSetupInstructionsSync()`
 * returns them as `dns_owner` and `dns_record_value`.
 */
function getDnsRecord(domain, ttl = 3600) {
    return getSetupInstructionsSync(domain, ttl).dns_record_bind;
}
exports.getDnsRecord = getDnsRecord;
/**
 * The public key document to serve at `/.well-known/jacs-pubkey.json`. It describes
 * the current version of the loaded agent: serve a new copy after every change of
 * the agent, for example a key rotation. `algorithm` is the signing algorithm.
 */
function getWellKnownJson() {
    return JSON.parse(requireAgent().getWellKnownJson());
}
exports.getWellKnownJson = getWellKnownJson;
// =============================================================================
// Setup Instructions
// =============================================================================
async function getSetupInstructions(domain, ttl = 3600) {
    const agent = requireAgent();
    const json = await agent.getSetupInstructions(domain, ttl);
    return JSON.parse(json);
}
exports.getSetupInstructions = getSetupInstructions;
function getSetupInstructionsSync(domain, ttl = 3600) {
    const agent = requireAgent();
    const json = agent.getSetupInstructionsSync(domain, ttl);
    return JSON.parse(json);
}
exports.getSetupInstructionsSync = getSetupInstructionsSync;
async function createAgreement(document, agentIds, question, context, fieldName) {
    const docString = normalizeDocumentInput(document);
    return withAgentPassword(async (agent) => {
        const result = await agent.createAgreement(docString, agentIds, question || null, context || null, fieldName || null);
        return parseSignedResult(result);
    });
}
exports.createAgreement = createAgreement;
function createAgreementSync(document, agentIds, question, context, fieldName) {
    const docString = normalizeDocumentInput(document);
    return withAgentPasswordSync((agent) => {
        const result = agent.createAgreementSync(docString, agentIds, question || null, context || null, fieldName || null);
        return parseSignedResult(result);
    });
}
exports.createAgreementSync = createAgreementSync;
async function signAgreement(document, fieldName) {
    const docString = normalizeDocumentInput(document);
    return withAgentPassword(async (agent) => {
        const result = await agent.signAgreement(docString, fieldName || null);
        return parseSignedResult(result);
    });
}
exports.signAgreement = signAgreement;
function signAgreementSync(document, fieldName) {
    const docString = normalizeDocumentInput(document);
    return withAgentPasswordSync((agent) => {
        const result = agent.signAgreementSync(docString, fieldName || null);
        return parseSignedResult(result);
    });
}
exports.signAgreementSync = signAgreementSync;
async function checkAgreement(document, fieldName) {
    const agent = requireAgent();
    const docString = normalizeDocumentInput(document);
    const result = await agent.checkAgreement(docString, fieldName || null);
    return (0, verification_1.normalizeAgreementStatus)(JSON.parse(result));
}
exports.checkAgreement = checkAgreement;
function checkAgreementSync(document, fieldName) {
    const agent = requireAgent();
    const docString = normalizeDocumentInput(document);
    const result = agent.checkAgreementSync(docString, fieldName || null);
    return (0, verification_1.normalizeAgreementStatus)(JSON.parse(result));
}
exports.checkAgreementSync = checkAgreementSync;
// =============================================================================
// Trust Store Functions (sync-only — fast local file lookups)
// =============================================================================
function trustAgent(agentJson) {
    return (0, index_1.trustAgent)(agentJson);
}
exports.trustAgent = trustAgent;
function trustAgentWithKey(agentJson, publicKeyPem) {
    if (!publicKeyPem || !publicKeyPem.trim()) {
        throw new Error('publicKeyPem cannot be empty');
    }
    return (0, index_1.trustAgentWithKey)(agentJson, publicKeyPem);
}
exports.trustAgentWithKey = trustAgentWithKey;
function listTrustedAgents() {
    return (0, index_1.listTrustedAgents)();
}
exports.listTrustedAgents = listTrustedAgents;
function untrustAgent(agentId) {
    (0, index_1.untrustAgent)(agentId);
}
exports.untrustAgent = untrustAgent;
function isTrusted(agentId) {
    return (0, index_1.isTrusted)(agentId);
}
exports.isTrusted = isTrusted;
function getTrustedAgent(agentId) {
    return (0, index_1.getTrustedAgent)(agentId);
}
exports.getTrustedAgent = getTrustedAgent;
async function audit(options) {
    const json = await (0, index_1.audit)(options?.configPath ?? undefined, options?.recentN ?? undefined);
    return JSON.parse(json);
}
exports.audit = audit;
function auditSync(options) {
    const json = (0, index_1.auditSync)(options?.configPath ?? undefined, options?.recentN ?? undefined);
    return JSON.parse(json);
}
exports.auditSync = auditSync;
// =============================================================================
// Attestation (requires native module built with `attestation` feature)
// =============================================================================
/**
 * Create a signed attestation document (async).
 *
 * Requires the native module to be built with the `attestation` feature.
 * Throws if attestation is not available or if the claims are invalid.
 *
 * @param params - Object with subject, claims, and optional evidence/derivation/policyContext.
 * @returns The signed attestation as a SignedDocument.
 */
async function createAttestation(params) {
    return withAgentPassword(async (agent) => {
        const raw = await agent.createAttestation(JSON.stringify(params));
        const doc = JSON.parse(raw);
        return {
            raw,
            documentId: doc.jacsId || '',
            agentId: doc.jacsSignature?.agentID || '',
            timestamp: doc.jacsSignature?.date || '',
        };
    });
}
exports.createAttestation = createAttestation;
/**
 * Create a signed attestation document (sync).
 *
 * @param params - Object with subject, claims, and optional evidence/derivation/policyContext.
 * @returns The signed attestation as a SignedDocument.
 */
function createAttestationSync(params) {
    return withAgentPasswordSync((agent) => {
        const raw = agent.createAttestationSync(JSON.stringify(params));
        const doc = JSON.parse(raw);
        return {
            raw,
            documentId: doc.jacsId || '',
            agentId: doc.jacsSignature?.agentID || '',
            timestamp: doc.jacsSignature?.date || '',
        };
    });
}
exports.createAttestationSync = createAttestationSync;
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
async function verifyAttestation(attestationJson, opts) {
    const agent = requireAgent();
    const attestation = String(attestationJson);
    JSON.parse(attestation); // malformed JSON is a SyntaxError
    let resultJson;
    if (opts?.full) {
        resultJson = await agent.verifyAttestationFull(attestation);
    }
    else {
        resultJson = await agent.verifyAttestation(attestation);
    }
    return (0, verification_1.normalizeAttestationVerificationResult)(JSON.parse(resultJson));
}
exports.verifyAttestation = verifyAttestation;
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
function verifyAttestationSync(attestationJson, opts) {
    const agent = requireAgent();
    const attestation = String(attestationJson);
    JSON.parse(attestation); // malformed JSON is a SyntaxError
    let resultJson;
    if (opts?.full) {
        resultJson = agent.verifyAttestationFullSync(attestation);
    }
    else {
        resultJson = agent.verifyAttestationSync(attestation);
    }
    return (0, verification_1.normalizeAttestationVerificationResult)(JSON.parse(resultJson));
}
exports.verifyAttestationSync = verifyAttestationSync;
/**
 * Lift a signed document into an attestation (async).
 *
 * @param signedDocJson - Raw JSON string of the signed document.
 * @param claims - Array of claim objects.
 * @returns The lifted attestation as a SignedDocument.
 */
async function liftToAttestation(signedDocJson, claims) {
    return withAgentPassword(async (agent) => {
        const raw = await agent.liftToAttestation(signedDocJson, JSON.stringify(claims));
        const doc = JSON.parse(raw);
        return {
            raw,
            documentId: doc.jacsId || '',
            agentId: doc.jacsSignature?.agentID || '',
            timestamp: doc.jacsSignature?.date || '',
        };
    });
}
exports.liftToAttestation = liftToAttestation;
/**
 * Lift a signed document into an attestation (sync).
 *
 * @param signedDocJson - Raw JSON string of the signed document.
 * @param claims - Array of claim objects.
 * @returns The lifted attestation as a SignedDocument.
 */
function liftToAttestationSync(signedDocJson, claims) {
    return withAgentPasswordSync((agent) => {
        const raw = agent.liftToAttestationSync(signedDocJson, JSON.stringify(claims));
        const doc = JSON.parse(raw);
        return {
            raw,
            documentId: doc.jacsId || '',
            agentId: doc.jacsSignature?.agentID || '',
            timestamp: doc.jacsSignature?.date || '',
        };
    });
}
exports.liftToAttestationSync = liftToAttestationSync;
/**
 * Export an attestation as a DSSE (Dead Simple Signing Envelope) (async).
 *
 * @param attestationJson - Raw JSON string of the attestation document.
 * @returns The DSSE envelope as a parsed object.
 */
async function exportAttestationDsse(attestationJson) {
    return withAgentPassword(async (agent) => {
        const raw = await agent.exportAttestationDsse(attestationJson);
        return JSON.parse(raw);
    });
}
exports.exportAttestationDsse = exportAttestationDsse;
/**
 * Export an attestation as a DSSE (Dead Simple Signing Envelope) (sync).
 *
 * @param attestationJson - Raw JSON string of the attestation document.
 * @returns The DSSE envelope as a parsed object.
 */
function exportAttestationDsseSync(attestationJson) {
    return withAgentPasswordSync((agent) => {
        const raw = agent.exportAttestationDsseSync(attestationJson);
        return JSON.parse(raw);
    });
}
exports.exportAttestationDsseSync = exportAttestationDsseSync;
//# sourceMappingURL=simple.js.map