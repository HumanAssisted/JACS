"use strict";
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
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.JACSTransportProxy = exports.JACS_MCP_SIGNED_CARRIER_VERSION = exports.JACS_MCP_SIGNED_CARRIER_METHOD = void 0;
exports.createJACSTransportProxy = createJACSTransportProxy;
exports.createJACSTransportProxyAsync = createJACSTransportProxyAsync;
exports.getJacsMcpToolDefinitions = getJacsMcpToolDefinitions;
exports.handleJacsMcpToolCall = handleJacsMcpToolCall;
exports.registerJacsTools = registerJacsTools;
const types_js_1 = require("@modelcontextprotocol/sdk/types.js");
const node_crypto_1 = require("node:crypto");
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const index_js_1 = require("./index.js");
const output_policy_js_1 = require("./output-policy.js");
// PRD §4.2.6 / Issue 022 — single source of truth for MCP file-path
// validation across Rust + Python + Node. Every Wave-3 MCP tool below
// delegates to the Rust `jacs_mcp::path_policy::resolve` via this NAPI
// helper so policy enforcement stays byte-identical across languages. The
// client's info names the agent's own files, which no tool may touch.
function resolveMcpPath(client, raw, kind = 'input') {
    return (0, index_js_1.jacsMcpResolveInputPath)(raw, kind, client.info ?? {});
}
// Keys in a caller's directory count before the trust store, so a caller may
// only choose one when the operator allows it (`JACS_MCP_ALLOW_KEY_DIR=true`).
function resolveMcpKeyDir(raw) {
    return (0, index_js_1.jacsMcpResolveKeyDir)(raw);
}
/**
 * `success` of a verify tool: a valid signature, or no signature at all, which
 * `strict` turns into an error. A changed file is no success.
 */
function verifySucceeded(valid, status) {
    return valid || status === 'missing_signature';
}
/** Path of an existing `file` below `folder`, however the two are spelled. */
function pathBelow(folder, file) {
    const target = fs.statSync(folder, { bigint: true });
    for (let parent = path.dirname(file);; parent = path.dirname(parent)) {
        const found = fs.statSync(parent, { bigint: true });
        if (found.dev === target.dev && found.ino === target.ino)
            return path.relative(parent, file);
        if (parent === path.dirname(parent))
            return undefined;
    }
}
/**
 * Check the file for `jacs_sign_file` and return the path to sign.
 *
 * Unlike the other tools, this one has always taken absolute paths, and has
 * started relative ones at the folder of the configuration. Both still work
 * for a file inside the base directory.
 */
function resolveFileToSign(client, raw) {
    const { configPath, keyDirectory, dataDirectory } = client.info ?? {};
    const base = process.env.JACS_MCP_BASE_DIR?.trim() || process.cwd();
    const home = configPath ? path.dirname(configPath) : base;
    for (const folder of [home, base]) {
        const named = path.resolve(folder, raw);
        const relative = fs.existsSync(named) ? pathBelow(base, named) : undefined;
        if (relative === undefined)
            continue;
        const file = resolveMcpPath(client, relative);
        // The signed document records a relative path as it is given. The native
        // layer starts it at the configuration's folder too, unless the agent
        // keeps its keys or data elsewhere, and it does not resolve `..`.
        const nativeFindsIt = folder === home && !path.isAbsolute(raw)
            && !raw.split(/[\\/]/).includes('..')
            && [keyDirectory, dataDirectory].every((dir) => dir?.startsWith(home + path.sep));
        // A folder stands for every file in it, and none may be the agent's own.
        return (0, index_js_1.jacsMcpResolveAnywhere)(nativeFindsIt ? raw : file, client.info ?? {});
    }
    throw new Error(`MCP path policy rejected '${raw}': no such file inside the base directory`);
}
// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const isStdioTransport = (transport) => {
    return transport.constructor.name === 'StdioServerTransport' ||
        transport.constructor.name === 'StdioClientTransport';
};
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);
/** Reserved JSON-RPC notification carrying one serialized JACS envelope. */
exports.JACS_MCP_SIGNED_CARRIER_METHOD = 'notifications/jacs/signed';
/** Wire version for the reserved signed-envelope carrier. */
exports.JACS_MCP_SIGNED_CARRIER_VERSION = 1;
function isRecord(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
}
function hasExactKeys(value, expected) {
    const actual = Object.keys(value).sort();
    const wanted = [...expected].sort();
    return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
}
function createSignedCarrier(envelope) {
    return {
        jsonrpc: '2.0',
        method: exports.JACS_MCP_SIGNED_CARRIER_METHOD,
        params: {
            version: exports.JACS_MCP_SIGNED_CARRIER_VERSION,
            envelope,
        },
    };
}
function parseSignedCarrier(value) {
    if (!isRecord(value)
        || !hasExactKeys(value, ['jsonrpc', 'method', 'params'])
        || value.jsonrpc !== '2.0'
        || value.method !== exports.JACS_MCP_SIGNED_CARRIER_METHOD
        || !isRecord(value.params)
        || !hasExactKeys(value.params, ['version', 'envelope'])
        || value.params.version !== exports.JACS_MCP_SIGNED_CARRIER_VERSION
        || typeof value.params.envelope !== 'string'
        || value.params.envelope.trim().length === 0) {
        throw new TypeError('Malformed JACS MCP signed-envelope carrier');
    }
    return value;
}
function parseJsonRpcMessage(value, context) {
    try {
        return types_js_1.JSONRPCMessageSchema.parse(value);
    }
    catch (error) {
        throw new TypeError(`${context} did not contain a valid JSON-RPC message: ${String(error)}`);
    }
}
function recoverVerifiedJsonRpcMessage(result) {
    const candidate = isRecord(result) && Object.prototype.hasOwnProperty.call(result, 'payload')
        ? result.payload
        : result;
    return parseJsonRpcMessage(candidate, 'Verified JACS MCP envelope');
}
const MAX_PENDING_REQUESTS = 1024;
const PENDING_REQUEST_TTL_MS = 5 * 60 * 1000;
function requireExactNonEmptyString(value, optionName) {
    if (typeof value !== 'string' || value.length === 0 || value !== value.trim()) {
        throw new TypeError(`${optionName} must be a non-empty, whitespace-exact string`);
    }
    return value;
}
function resolvePeerIdentityPolicy(options) {
    const dangerous = options.dangerouslyAllowAnyValidSigner;
    if (dangerous !== undefined && typeof dangerous !== 'boolean') {
        throw new TypeError('dangerouslyAllowAnyValidSigner must be a literal boolean');
    }
    const hasExpected = options.expectedPeerAgentId !== undefined;
    const hasAllowlist = options.allowedPeerAgentIds !== undefined;
    if (hasExpected && hasAllowlist) {
        throw new TypeError('Configure either expectedPeerAgentId or allowedPeerAgentIds, not both peer policies');
    }
    if (dangerous === true && (hasExpected || hasAllowlist)) {
        throw new TypeError('dangerouslyAllowAnyValidSigner cannot be combined with a peer identity policy');
    }
    const expectedPublicKeyHash = options.expectedPeerPublicKeyHash === undefined
        ? undefined
        : requireExactNonEmptyString(options.expectedPeerPublicKeyHash, 'expectedPeerPublicKeyHash');
    if (hasExpected) {
        const expected = requireExactNonEmptyString(options.expectedPeerAgentId, 'expectedPeerAgentId');
        return {
            mode: 'expected',
            allowedAgentIds: new Set([expected]),
            expectedPublicKeyHash,
        };
    }
    if (expectedPublicKeyHash !== undefined) {
        throw new TypeError('expectedPeerPublicKeyHash requires one exact expectedPeerAgentId peer');
    }
    if (hasAllowlist) {
        if (!Array.isArray(options.allowedPeerAgentIds) || options.allowedPeerAgentIds.length === 0) {
            throw new TypeError('allowedPeerAgentIds must be a non-empty peer agent ID array');
        }
        const allowed = options.allowedPeerAgentIds.map((agentId) => (requireExactNonEmptyString(agentId, 'allowedPeerAgentIds entry')));
        const allowedAgentIds = new Set(allowed);
        if (allowedAgentIds.size !== allowed.length) {
            throw new TypeError('allowedPeerAgentIds must not contain duplicate peer agent IDs');
        }
        return { mode: 'allowlist', allowedAgentIds };
    }
    if (dangerous === true) {
        return { mode: 'any-valid-signer', allowedAgentIds: new Set() };
    }
    return { mode: 'missing', allowedAgentIds: new Set() };
}
function authenticatedEnvelopeIdentity(envelope) {
    const parsed = JSON.parse(envelope);
    const signature = parsed.jacsSignature;
    const rawAgentId = signature.agentID ?? signature.agentId;
    if (typeof rawAgentId !== 'string'
        || typeof signature.agentVersion !== 'string'
        || typeof signature.publicKeyHash !== 'string') {
        throw new TypeError('Verified JACS MCP envelope omitted authenticated signer metadata');
    }
    return {
        agentId: rawAgentId,
        agentVersion: signature.agentVersion,
        publicKeyHash: signature.publicKeyHash,
    };
}
function isJsonRpcRequest(message) {
    return isRecord(message)
        && 'method' in message
        && typeof message.method === 'string'
        && Object.prototype.hasOwnProperty.call(message, 'id');
}
function isJsonRpcResponse(message) {
    return isRecord(message)
        && Object.prototype.hasOwnProperty.call(message, 'id')
        && (Object.prototype.hasOwnProperty.call(message, 'result')
            || Object.prototype.hasOwnProperty.call(message, 'error'));
}
function parseBooleanEnv(value) {
    if (!value)
        return undefined;
    const normalized = value.trim().toLowerCase();
    if (normalized === '1' || normalized === 'true' || normalized === 'yes')
        return true;
    if (normalized === '0' || normalized === 'false' || normalized === 'no')
        return false;
    return undefined;
}
function resolveLocalOnly(override) {
    const envValue = parseBooleanEnv(process.env.JACS_MCP_LOCAL_ONLY);
    if (override === false || envValue === false) {
        throw new Error('JACS MCP local mode only: disabling local-only mode is not allowed.');
    }
    return true;
}
function resolveAllowUnsignedFallback(override) {
    if (typeof override === 'boolean')
        return override;
    return parseBooleanEnv(process.env.JACS_MCP_ALLOW_UNSIGNED_FALLBACK) ?? false;
}
function isUntrustAllowed() {
    return parseBooleanEnv(process.env.JACS_MCP_ALLOW_UNTRUST) === true;
}
function isLoopbackHost(hostname) {
    const normalized = hostname.trim().replace(/^\[|\]$/g, '').toLowerCase();
    return LOOPBACK_HOSTS.has(normalized);
}
function isLocalHttpUrl(url) {
    try {
        const parsed = new URL(url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            return false;
        }
        return isLoopbackHost(parsed.hostname);
    }
    catch {
        return false;
    }
}
function extractTransportUrl(transport) {
    const candidates = ['url', 'endpoint', 'uri', 'serverUrl'];
    for (const key of candidates) {
        const value = transport?.[key];
        if (typeof value === 'string' && value.trim()) {
            return value.trim();
        }
    }
    return null;
}
function assertLocalTransport(transport) {
    if (isStdioTransport(transport)) {
        return;
    }
    const transportUrl = extractTransportUrl(transport);
    if (transportUrl && isLocalHttpUrl(transportUrl)) {
        return;
    }
    throw new Error('JACS MCP local mode only: transport must use stdio or a loopback URL ' +
        '(localhost/127.0.0.1/::1).');
}
function debugLog(proxyId, enabled, ...args) {
    if (enabled)
        console.error(`[${proxyId}]`, ...args);
}
/**
 * Extract the native JacsAgent from either a JacsAgent or JacsClient instance.
 * JacsClient stores its native agent in a private `agent` field.
 */
function extractNativeAgent(clientOrAgent) {
    if (clientOrAgent instanceof index_js_1.JacsAgent) {
        return clientOrAgent;
    }
    // JacsClient - access the private native agent at runtime
    const native = clientOrAgent.agent;
    if (!native) {
        throw new Error('JacsClient has no loaded agent. Call quickstart({ name, domain }), ephemeral(), load(), or create() before wrapping with JACSTransportProxy.');
    }
    return native;
}
// ---------------------------------------------------------------------------
// JACSTransportProxy
// ---------------------------------------------------------------------------
/**
 * JACS Transport Proxy - Wraps any MCP transport with JACS signing/verification.
 *
 * Outgoing messages are signed with `signRequest()`.
 * Incoming messages are verified with `verifyResponseWithAgentId()` and are
 * dispatched only when the authenticated signer matches the configured peer
 * identity policy.
 *
 * Security defaults:
 * - local-only transport enforcement (`stdio` or loopback URL)
 * - fail-closed on signing/verification errors
 * - fail-closed until an expected/allowed peer signer is configured
 * - randomized, one-use wire IDs for request/response correlation
 *
 * Local-only mode is mandatory and cannot be disabled.
 *
 * Optional fallback behavior:
 * - `allowUnsignedFallback: true` (or `JACS_MCP_ALLOW_UNSIGNED_FALLBACK=true`)
 */
class JACSTransportProxy {
    constructor(transport, clientOrAgent, role = "server", options = {}) {
        this.transport = transport;
        this.pendingRequests = new Map();
        this.nativeAgent = extractNativeAgent(clientOrAgent);
        this.proxyId = `JACS_${role.toUpperCase()}_PROXY`;
        const localOnly = resolveLocalOnly(options.localOnly);
        this.allowUnsignedFallback = (0, output_policy_js_1.allowUnsignedOutput)(resolveAllowUnsignedFallback(options.allowUnsignedFallback));
        this.peerIdentityPolicy = resolvePeerIdentityPolicy(options);
        if (localOnly) {
            assertLocalTransport(transport);
        }
        const suppressDebugForStdio = isStdioTransport(transport);
        this.debug = process.env.JACS_MCP_DEBUG === 'true' && !suppressDebugForStdio;
        // Intercept incoming messages from the wrapped transport
        this.transport.onmessage = (incomingData) => {
            this.handleIncoming(incomingData);
        };
        // Forward transport lifecycle events
        this.transport.onclose = () => {
            this.pendingRequests.clear();
            if (this.onclose)
                this.onclose();
        };
        this.transport.onerror = (error) => {
            console.error(`[${this.proxyId}] Transport error:`, error);
            if (this.onerror)
                this.onerror(error);
        };
    }
    // -------------------------------------------------------------------------
    // Transport interface
    // -------------------------------------------------------------------------
    async start() {
        return this.transport.start();
    }
    async close() {
        this.pendingRequests.clear();
        return this.transport.close();
    }
    async send(message) {
        // Clean null params before signing (MCP SDK sometimes sends null params).
        const cleanMessage = { ...message };
        if ('params' in cleanMessage && cleanMessage.params === null) {
            delete cleanMessage.params;
        }
        const validatedMessage = parseJsonRpcMessage(cleanMessage, 'JACS MCP outgoing message');
        const prepared = this.prepareOutgoingMessage(validatedMessage);
        let carrier;
        try {
            debugLog(this.proxyId, this.debug, 'OUTGOING: signing message');
            const signed = this.nativeAgent.signRequest(prepared.message);
            const envelope = (0, output_policy_js_1.requireSignedEnvelope)(signed, 'JACS MCP request signing');
            carrier = parseJsonRpcMessage(createSignedCarrier(envelope), 'JACS MCP signed carrier');
        }
        catch (signError) {
            if (this.allowUnsignedFallback) {
                console.error(`[${this.proxyId}] Signing failed, sending plain message:`, signError);
                try {
                    await this.transport.send(prepared.message);
                }
                catch (transportError) {
                    this.rollbackPendingRequest(prepared.wireId);
                    throw transportError;
                }
                return;
            }
            this.rollbackPendingRequest(prepared.wireId);
            const error = signError instanceof Error ? signError : new Error(String(signError));
            throw new Error(`[${this.proxyId}] JACS signing failed and unsigned fallback is disabled: ${error.message}`);
        }
        try {
            await this.transport.send(carrier);
        }
        catch (transportError) {
            this.rollbackPendingRequest(prepared.wireId);
            throw transportError;
        }
    }
    get sessionId() {
        return this.transport.sessionId;
    }
    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------
    cleanupExpiredPendingRequests(nowMs = Date.now()) {
        for (const [wireId, pending] of this.pendingRequests) {
            if (nowMs - pending.createdAtMs >= PENDING_REQUEST_TTL_MS) {
                this.pendingRequests.delete(wireId);
            }
        }
    }
    prepareOutgoingMessage(message) {
        if (!isJsonRpcRequest(message)) {
            return { message };
        }
        this.cleanupExpiredPendingRequests();
        if (this.pendingRequests.size >= MAX_PENDING_REQUESTS) {
            throw new Error(`JACS MCP pending request limit (${MAX_PENDING_REQUESTS}) exceeded`);
        }
        const localId = message.id;
        if (typeof localId !== 'string' && typeof localId !== 'number') {
            throw new TypeError('JACS MCP request id must be a string or number');
        }
        let wireId;
        do {
            wireId = `jacs-${(0, node_crypto_1.randomUUID)()}`;
        } while (this.pendingRequests.has(wireId));
        this.pendingRequests.set(wireId, { localId, createdAtMs: Date.now() });
        return {
            message: { ...message, id: wireId },
            wireId,
        };
    }
    rollbackPendingRequest(wireId) {
        if (wireId !== undefined) {
            this.pendingRequests.delete(wireId);
        }
    }
    restoreCorrelatedResponse(message) {
        if (!isJsonRpcResponse(message)) {
            return message;
        }
        this.cleanupExpiredPendingRequests();
        const wireId = message.id;
        if (typeof wireId !== 'string') {
            throw new Error('Unknown or expired MCP response id');
        }
        const pending = this.pendingRequests.get(wireId);
        if (!pending) {
            throw new Error('Unknown or expired MCP response id');
        }
        this.pendingRequests.delete(wireId);
        return { ...message, id: pending.localId };
    }
    verifySignedEnvelope(envelope) {
        const portableEnvelope = (0, output_policy_js_1.requireSignedEnvelope)(envelope, 'Incoming JACS MCP verification');
        const verifier = this.nativeAgent
            .verifyResponseWithAgentId;
        if (typeof verifier !== 'function') {
            throw new Error('JACS MCP peer verification requires native verifyResponseWithAgentId()');
        }
        const result = verifier.call(this.nativeAgent, portableEnvelope);
        if (!isRecord(result) || typeof result.agent_id !== 'string' || result.agent_id.length === 0) {
            throw new Error('JACS MCP peer verifier did not return an authenticated agent_id');
        }
        const envelopeIdentity = authenticatedEnvelopeIdentity(portableEnvelope);
        // The native payload API currently returns `agentID:agentVersion`; older
        // bindings documented the return as the stable `agentID`. Both forms must
        // still agree exactly with the authenticated v2 metadata.
        const authenticatedNativeIds = new Set([
            envelopeIdentity.agentId,
            `${envelopeIdentity.agentId}:${envelopeIdentity.agentVersion}`,
        ]);
        if (!authenticatedNativeIds.has(result.agent_id)) {
            throw new Error('JACS MCP verifier signer did not match authenticated envelope metadata');
        }
        if (this.peerIdentityPolicy.mode === 'missing') {
            throw new Error('JACS MCP peer identity policy is required before authenticated messages can be dispatched');
        }
        if (this.peerIdentityPolicy.mode !== 'any-valid-signer'
            && !this.peerIdentityPolicy.allowedAgentIds.has(envelopeIdentity.agentId)) {
            throw new Error(`Unexpected MCP peer agent: ${envelopeIdentity.agentId}`);
        }
        if (this.peerIdentityPolicy.expectedPublicKeyHash !== undefined
            && envelopeIdentity.publicKeyHash !== this.peerIdentityPolicy.expectedPublicKeyHash) {
            throw new Error('Unexpected MCP peer public key hash');
        }
        return recoverVerifiedJsonRpcMessage(result);
    }
    handleIncoming(incomingData) {
        try {
            let messageForSDK;
            if (typeof incomingData === 'string') {
                // Try JACS verification first
                try {
                    debugLog(this.proxyId, this.debug, 'INCOMING: attempting JACS verification');
                    messageForSDK = this.verifySignedEnvelope(incomingData);
                }
                catch (verifyError) {
                    if (!this.allowUnsignedFallback) {
                        const error = verifyError instanceof Error ? verifyError : new Error(String(verifyError));
                        throw new Error(`JACS verification failed and unsigned fallback is disabled: ${error.message}`);
                    }
                    // Not a JACS artifact (or verification failure), parse as plain JSON
                    debugLog(this.proxyId, this.debug, 'INCOMING: verification failed, parsing as plain JSON');
                    messageForSDK = parseJsonRpcMessage(JSON.parse(incomingData), 'Unsigned JACS MCP fallback');
                }
            }
            else if (isRecord(incomingData)
                && incomingData.method === exports.JACS_MCP_SIGNED_CARRIER_METHOD) {
                const carrier = parseSignedCarrier(incomingData);
                try {
                    debugLog(this.proxyId, this.debug, 'INCOMING: verifying signed-envelope carrier');
                    messageForSDK = this.verifySignedEnvelope(carrier.params.envelope);
                }
                catch (verifyError) {
                    const error = verifyError instanceof Error ? verifyError : new Error(String(verifyError));
                    throw new Error(`JACS MCP carrier verification failed: ${error.message}`);
                }
            }
            else if (isRecord(incomingData) && 'jsonrpc' in incomingData) {
                // MCP transports normally deliver already-parsed JSONRPCMessage objects.
                // At that point no signed JACS envelope remains to verify, so accepting
                // the object would silently bypass the proxy's fail-closed default.
                if (!this.allowUnsignedFallback) {
                    throw new Error('JACS verification failed and unsigned fallback is disabled: '
                        + 'received a parsed unsigned JSON-RPC object instead of a serialized JACS envelope');
                }
                messageForSDK = parseJsonRpcMessage(incomingData, 'Unsigned JACS MCP fallback');
            }
            else {
                throw new Error(`Unexpected incoming data type: ${typeof incomingData}`);
            }
            const correlatedMessage = this.restoreCorrelatedResponse(messageForSDK);
            if (this.onmessage) {
                this.onmessage(correlatedMessage);
            }
        }
        catch (error) {
            console.error(`[${this.proxyId}] Error processing incoming message:`, error);
            if (this.onerror)
                this.onerror(error);
        }
    }
    /**
     * Removes null and undefined values from JSON objects to prevent MCP schema
     * validation failures with strict validators.
     *
     * Workaround for:
     * - https://github.com/modelcontextprotocol/typescript-sdk/issues/400
     * - https://github.com/anthropics/claude-code/issues/586
     * - https://github.com/agno-agi/agno/issues/2791
     */
    removeNullValues(obj) {
        if (obj === null || obj === undefined)
            return undefined;
        if (typeof obj !== 'object')
            return obj;
        if (Array.isArray(obj))
            return obj.map(item => this.removeNullValues(item));
        const cleaned = {};
        for (const [key, value] of Object.entries(obj)) {
            const cleanedValue = this.removeNullValues(value);
            if (cleanedValue !== null && cleanedValue !== undefined) {
                cleaned[key] = cleanedValue;
            }
        }
        return cleaned;
    }
}
exports.JACSTransportProxy = JACSTransportProxy;
/**
 * Local/security policy options for MCP transport proxy behavior.
 */
JACSTransportProxy.DEFAULT_LOCAL_ONLY = true;
/**
 * Create a transport proxy from a pre-loaded JacsClient or JacsAgent.
 */
function createJACSTransportProxy(transport, clientOrAgent, role = "server", options = {}) {
    return new JACSTransportProxy(transport, clientOrAgent, role, options);
}
/**
 * Create a transport proxy by loading a JACS agent from a config file.
 * Awaits agent loading before returning, so the proxy is immediately usable.
 */
async function createJACSTransportProxyAsync(transport, configPath, role = "server", options = {}) {
    const agent = new index_js_1.JacsAgent();
    await agent.load(configPath);
    return new JACSTransportProxy(transport, agent, role, options);
}
/**
 * Returns the Node.js MCP compatibility tool definitions.
 *
 * The canonical full MCP contract lives in the Rust `jacs-mcp` crate. This
 * helper exposes the subset and compatibility aliases supported by jacsnpm.
 */
function getJacsMcpToolDefinitions() {
    return [
        {
            name: 'jacs_sign_document',
            description: 'Sign arbitrary JSON content with JACS cryptographic provenance.',
            inputSchema: {
                type: 'object',
                properties: {
                    content: { type: 'string', description: 'JSON string of content to sign' },
                    content_type: { type: 'string', description: 'Optional MIME type (default application/json)' },
                },
                required: ['content'],
            },
        },
        {
            name: 'jacs_verify_document',
            description: 'Verify exact submitted JACS document bytes with a caller-selected raw public key and algorithm. Integrity only; does not establish identity or authorization. `unsigned_sections` names top-level sections that the signature does not cover.',
            inputSchema: {
                type: 'object',
                properties: {
                    document: { type: 'string', description: 'The full signed JACS document JSON string to verify' },
                    public_key: {
                        type: 'array',
                        items: { type: 'integer', minimum: 0, maximum: 255 },
                        description: 'Exact raw Ed25519 (32 bytes), ML-DSA-87 (2592 bytes), or RFC 10073 composite ML-DSA-87+P-384 (2689 bytes) public-key bytes',
                    },
                    algorithm: { type: 'string', description: 'Exact verification algorithm (`ed25519`, `pq2025`, or `mldsa87-ecdsa-p384-sha512`)' },
                },
                required: ['document', 'public_key', 'algorithm'],
            },
        },
        {
            name: 'jacs_verify_by_id',
            description: 'Verify a document by its storage ID (uuid:version format).',
            inputSchema: {
                type: 'object',
                properties: {
                    document_id: { type: 'string', description: 'Document ID in uuid:version format' },
                },
                required: ['document_id'],
            },
        },
        {
            name: 'jacs_create_agreement',
            description: 'Create a multi-party agreement requiring signatures from specified agents.',
            inputSchema: {
                type: 'object',
                properties: {
                    document: { type: 'string', description: 'JSON string of document to agree on' },
                    agent_ids: { type: 'array', items: { type: 'string' }, description: 'Agent IDs who must sign' },
                    question: { type: 'string', description: 'Question or prompt for signers' },
                    context: { type: 'string', description: 'Additional context for signers' },
                    timeout: { type: 'string', description: 'ISO 8601 deadline' },
                    quorum: { type: 'number', description: 'Minimum signatures required (M-of-N)' },
                    required_algorithms: {
                        type: 'array',
                        items: { type: 'string' },
                        description: 'Only allow these signing algorithms',
                    },
                    minimum_strength: { type: 'string', description: 'Minimum crypto strength requirement' },
                },
                required: ['document', 'agent_ids'],
            },
        },
        {
            name: 'jacs_sign_agreement',
            description: 'Sign an existing multi-party agreement.',
            inputSchema: {
                type: 'object',
                properties: {
                    signed_agreement: { type: 'string', description: 'The agreement document to sign' },
                    agreement_fieldname: { type: 'string', description: 'Optional custom agreement field name' },
                },
                required: ['signed_agreement'],
            },
        },
        {
            name: 'jacs_check_agreement',
            description: 'Check the status of a multi-party agreement.',
            inputSchema: {
                type: 'object',
                properties: {
                    signed_agreement: { type: 'string', description: 'The agreement document to check' },
                    agreement_fieldname: { type: 'string', description: 'Optional custom agreement field name' },
                },
                required: ['signed_agreement'],
            },
        },
        {
            name: 'jacs_sign_file',
            description: 'Sign a file, or every file in a folder, with JACS. Optionally embed the file content.',
            inputSchema: {
                type: 'object',
                properties: {
                    file_path: { type: 'string', description: 'Path to the file or folder to sign' },
                    embed: { type: 'boolean', description: 'Embed file content in the document (default false)' },
                },
                required: ['file_path'],
            },
        },
        {
            name: 'jacs_verify_self',
            description: "Verify this agent's own cryptographic integrity.",
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_agent_info',
            description: 'Get the current agent ID, name, and diagnostics.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_share_public_key',
            description: 'Share this agent public key PEM for trust bootstrap and signature verification.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_share_agent',
            description: 'Legacy compatibility alias for jacs_export_agent.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_export_agent',
            description: 'Export this agent self-signed JACS document for trust establishment.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_export_agent_card',
            description: "Export this agent's A2A Agent Card for discovery.",
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_wrap_a2a_artifact',
            description: 'Wrap an A2A artifact with JACS provenance signature.',
            inputSchema: {
                type: 'object',
                properties: {
                    artifact_json: { type: 'string', description: 'JSON string of the A2A artifact payload' },
                    artifact_type: { type: 'string', description: 'Artifact type label' },
                    parent_signatures: {
                        type: 'string',
                        description: 'Optional JSON array of parent signatures for chain of custody',
                    },
                },
                required: ['artifact_json', 'artifact_type'],
            },
        },
        {
            name: 'jacs_verify_a2a_artifact',
            description: 'Verify a JACS-wrapped A2A artifact.',
            inputSchema: {
                type: 'object',
                properties: {
                    wrapped_artifact: { type: 'string', description: 'The wrapped artifact JSON string' },
                },
                required: ['wrapped_artifact'],
            },
        },
        {
            name: 'jacs_assess_a2a_agent',
            description: 'Assess a remote A2A agent card under the requested trust policy.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_card_json: { type: 'string', description: 'Remote A2A Agent Card JSON' },
                    policy: { type: 'string', description: "Trust policy: 'open', 'verified', or 'strict'" },
                },
                required: ['agent_card_json'],
            },
        },
        {
            name: 'fetch_agent_key',
            description: 'Fetch an agent public key from the registry when it is not available locally.',
            inputSchema: {
                type: 'object',
                properties: {
                    jacs_id: { type: 'string', description: 'Agent JACS ID (UUID) for /agents/{id}/keys/{version} lookups' },
                    version: { type: 'string', description: 'Key version (default: latest)' },
                    public_key_hash: { type: 'string', description: 'Optional sha256:<hex> hash for /keys/by-hash lookups' },
                    base_url: { type: 'string', description: 'Optional registry base URL (default: https://hai.ai)' },
                },
            },
        },
        {
            name: 'jacs_register',
            description: 'Register the local agent with a remote registry (reserved for compatibility).',
            inputSchema: {
                type: 'object',
                properties: {
                    preview: { type: 'boolean', description: 'Validate registration payload without committing changes' },
                    base_url: { type: 'string', description: 'Optional registry base URL' },
                    api_key: { type: 'string', description: 'Optional API key (if required by registry)' },
                },
            },
        },
        {
            name: 'jacs_setup_instructions',
            description: 'Get DNS and well-known setup instructions for a domain.',
            inputSchema: {
                type: 'object',
                properties: {
                    domain: { type: 'string', description: 'Domain name for setup' },
                },
                required: ['domain'],
            },
        },
        {
            name: 'jacs_trust_agent',
            description: 'Add an agent to the local trust store.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_json: { type: 'string', description: 'Agent JSON document to trust' },
                },
                required: ['agent_json'],
            },
        },
        {
            name: 'jacs_trust_agent_with_key',
            description: 'Add an agent to the trust store by verifying the agent document with an explicit public key PEM.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_json: { type: 'string', description: 'Agent JSON document to trust' },
                    public_key_pem: { type: 'string', description: 'PEM-encoded public key for self-signature verification' },
                },
                required: ['agent_json', 'public_key_pem'],
            },
        },
        {
            name: 'jacs_list_trusted',
            description: 'Legacy compatibility alias for jacs_list_trusted_agents.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_list_trusted_agents',
            description: 'List all agent IDs in the local trust store.',
            inputSchema: { type: 'object', properties: {} },
        },
        {
            name: 'jacs_get_trusted_agent',
            description: 'Get a trusted agent document by agent ID.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_id: { type: 'string', description: 'Agent ID to load from the local trust store' },
                },
                required: ['agent_id'],
            },
        },
        {
            name: 'jacs_untrust_agent',
            description: 'Remove an agent from the local trust store. Requires JACS_MCP_ALLOW_UNTRUST=true.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_id: { type: 'string', description: 'Agent ID to remove from the local trust store' },
                },
                required: ['agent_id'],
            },
        },
        {
            name: 'jacs_is_trusted',
            description: 'Check if a specific agent is in the local trust store.',
            inputSchema: {
                type: 'object',
                properties: {
                    agent_id: { type: 'string', description: 'Agent ID to check' },
                },
                required: ['agent_id'],
            },
        },
        {
            name: 'jacs_reencrypt_key',
            description: 'Re-encrypt the private key with a new password.',
            inputSchema: {
                type: 'object',
                properties: {
                    old_password: { type: 'string', description: 'Current password' },
                    new_password: { type: 'string', description: 'New password' },
                },
                required: ['old_password', 'new_password'],
            },
        },
        // Issue 005 / PRD §3 Q6 day-one parity contract for inline-text + media tools.
        {
            name: 'jacs_sign_text',
            description: 'Sign a text/markdown file in place with an inline JACS signature block.',
            inputSchema: {
                type: 'object',
                properties: {
                    file_path: { type: 'string', description: 'Path to the file to sign' },
                    no_backup: { type: 'boolean', description: 'Skip writing the .bak backup file' },
                },
                required: ['file_path'],
            },
        },
        {
            name: 'jacs_verify_text',
            description: 'Verify inline JACS signatures in a text/markdown file. Check `valid` and who signed: `valid` is true when every signature is valid for the current text.',
            inputSchema: {
                type: 'object',
                properties: {
                    file_path: { type: 'string', description: 'Path to the file to verify' },
                    strict: { type: 'boolean', description: 'Treat missing-signature as a hard failure' },
                    key_dir: { type: 'string', description: 'Directory of <signer>.public.pem files, if the operator allows it' },
                },
                required: ['file_path'],
            },
        },
        {
            name: 'jacs_sign_image',
            description: 'Sign a PNG/JPEG/WebP image by embedding a JACS signature in metadata.',
            inputSchema: {
                type: 'object',
                properties: {
                    input_path: { type: 'string', description: 'Source image path' },
                    output_path: { type: 'string', description: 'Destination image path' },
                    format: { type: 'string', description: "Explicit format hint: 'png' | 'jpeg' | 'webp' (default: auto-detect)" },
                    robust: { type: 'boolean', description: 'Hide the signature in the pixels of a PNG, where it survives a metadata strip; a JPEG gets a standard signature' },
                    refuse_overwrite: { type: 'boolean', description: 'Refuse to re-sign already-signed input' },
                },
                required: ['input_path', 'output_path'],
            },
        },
        {
            name: 'jacs_verify_image',
            description: 'Verify the JACS signature embedded in a PNG/JPEG/WebP image. `unsigned_display_data`, when present, names data of the file that a robust signature does not cover; strict refuses it.',
            inputSchema: {
                type: 'object',
                properties: {
                    file_path: { type: 'string', description: 'Path to the image to verify' },
                    strict: { type: 'boolean', description: 'Treat missing-signature as a hard failure' },
                    key_dir: { type: 'string', description: 'Directory of <signer>.public.pem files, if the operator allows it' },
                    robust: { type: 'boolean', description: 'Scan LSB channel for robust-mode payload when metadata is absent' },
                },
                required: ['file_path'],
            },
        },
        {
            name: 'jacs_extract_media_signature',
            description: 'Extract the JACS signed-document JSON embedded in a PNG/JPEG/WebP image.',
            inputSchema: {
                type: 'object',
                properties: {
                    file_path: { type: 'string', description: 'Path to the image' },
                    raw_payload: { type: 'boolean', description: 'Return base64url wire form instead of decoded JSON' },
                    robust: { type: 'boolean', description: 'Scan LSB channel as fallback when metadata payload is absent (R-011)' },
                },
                required: ['file_path'],
            },
        },
    ];
}
/** Exact raw public-key lengths accepted by `jacs_verify_document`, keyed by canonical algorithm. */
const EXACT_VERIFY_KEY_LENGTHS = Object.freeze({
    ed25519: 32,
    pq2025: 2592,
    'mldsa87-ecdsa-p384-sha512': 2689,
});
function exactKeyBytes(value) {
    const source = value instanceof Uint8Array ? Array.from(value) : Array.isArray(value) ? value : null;
    if (source === null)
        return null;
    const bytes = new Uint8Array(source.length);
    for (let i = 0; i < source.length; i += 1) {
        const byte = source[i];
        if (typeof byte !== 'number' || !Number.isInteger(byte) || byte < 0 || byte > 255)
            return null;
        bytes[i] = byte;
    }
    return bytes;
}
/**
 * Canonical `jacs_verify_document`: verify the submitted document bytes against
 * the caller-selected raw public key and algorithm only. No loaded identity,
 * trust store, storage lookup, or key discovery participates, so a `valid`
 * result is integrity evidence and never identity or authorization.
 */
function verifyDocumentWithExactKey(args) {
    const failure = (message, error) => ({
        success: false, valid: false, signer_id: null, message, error,
    });
    const document = args.document;
    if (typeof document !== 'string' || document.length === 0) {
        return failure('Document string is empty', 'EMPTY_DOCUMENT');
    }
    const algorithm = typeof args.algorithm === 'string' ? args.algorithm : '';
    const expectedLength = EXACT_VERIFY_KEY_LENGTHS[algorithm];
    if (expectedLength === undefined) {
        return failure('Explicit verifier requires ed25519, pq2025, or mldsa87-ecdsa-p384-sha512', 'INVALID_ALGORITHM');
    }
    const publicKey = exactKeyBytes(args.public_key);
    if (publicKey === null || publicKey.length !== expectedLength) {
        return failure('Public key must use the exact raw algorithm encoding', 'INVALID_PUBLIC_KEY');
    }
    let signerId = null;
    try {
        const parsed = JSON.parse(document);
        const signature = parsed && typeof parsed === 'object' ? parsed.jacsSignature : undefined;
        const claimed = signature && typeof signature === 'object' ? (signature.agentID ?? signature.agentId) : undefined;
        signerId = typeof claimed === 'string' ? claimed : null;
    }
    catch {
        signerId = null;
    }
    try {
        // A throwaway verifier keeps this path free of the MCP process's loaded
        // identity; only the supplied key bytes participate in the check.
        const verifier = index_js_1.JacsSimpleAgent.ephemeral(algorithm);
        const report = JSON.parse(verifier.verifyWithKey(document, Buffer.from(publicKey).toString('base64')));
        const errors = Array.isArray(report?.errors) ? report.errors.map(String) : [];
        const valid = report?.valid === true && errors.length === 0;
        return {
            success: true,
            valid,
            signer_id: signerId,
            message: valid ? 'Document verified successfully' : 'Document signature verification failed',
            error: errors.length > 0 ? errors.join('; ') : null,
            ...(valid && report.unsigned_sections?.length > 0 ? { unsigned_sections: report.unsigned_sections } : {}),
        };
    }
    catch (e) {
        return failure('Document signature verification failed', String(e));
    }
}
/**
 * Handle a JACS MCP tool call. Returns a JSON string result.
 *
 * Use this with `server.setRequestHandler(CallToolRequestSchema, ...)`.
 */
async function handleJacsMcpToolCall(client, toolName, args) {
    const text = (s) => ({ content: [{ type: 'text', text: s }] });
    try {
        switch (toolName) {
            case 'jacs_sign_document': {
                const rawContent = typeof args.content === 'string' ? args.content : args.data;
                const data = JSON.parse(rawContent);
                const signed = await client.signMessage(data);
                return text(JSON.stringify({
                    success: true, documentId: signed.documentId,
                    agentId: signed.agentId, timestamp: signed.timestamp,
                    raw: signed.raw,
                }));
            }
            case 'jacs_verify_document': {
                return text(JSON.stringify(verifyDocumentWithExactKey(args)));
            }
            case 'jacs_verify_by_id': {
                const result = await client.verifyById(args.document_id);
                return text(JSON.stringify({
                    success: result.valid, valid: result.valid,
                    errors: result.errors,
                }));
            }
            case 'jacs_create_agreement': {
                const doc = JSON.parse(args.document);
                const opts = {};
                if (args.question)
                    opts.question = args.question;
                if (args.context)
                    opts.context = args.context;
                if (args.timeout)
                    opts.timeout = args.timeout;
                if (args.quorum !== undefined)
                    opts.quorum = args.quorum;
                if (args.required_algorithms)
                    opts.requiredAlgorithms = args.required_algorithms;
                if (args.minimum_strength)
                    opts.minimumStrength = args.minimum_strength;
                const signed = await client.createAgreement(doc, args.agent_ids, opts);
                return text(JSON.stringify({
                    success: true, documentId: signed.documentId,
                    agentId: signed.agentId, raw: signed.raw,
                }));
            }
            case 'jacs_sign_agreement': {
                const signed = await client.signAgreement(args.signed_agreement ?? args.document, args.agreement_fieldname);
                return text(JSON.stringify({
                    success: true, documentId: signed.documentId,
                    agentId: signed.agentId, raw: signed.raw,
                }));
            }
            case 'jacs_check_agreement': {
                const status = await client.checkAgreement(args.signed_agreement ?? args.document, args.agreement_fieldname);
                return text(JSON.stringify({ success: true, ...status }));
            }
            case 'jacs_sign_file': {
                const filePath = resolveFileToSign(client, args.file_path);
                const signed = await client.signFile(filePath, args.embed || false);
                return text(JSON.stringify({
                    success: true, documentId: signed.documentId,
                    agentId: signed.agentId, raw: signed.raw,
                }));
            }
            case 'jacs_verify_self': {
                const result = await client.verifySelf();
                return text(JSON.stringify({
                    success: result.valid, valid: result.valid,
                    signerId: result.signerId, errors: result.errors,
                }));
            }
            case 'jacs_agent_info': {
                const nativeAgent = extractNativeAgent(client);
                let diagnostics = {};
                try {
                    diagnostics = JSON.parse(nativeAgent.diagnostics());
                }
                catch { /* ok */ }
                return text(JSON.stringify({
                    agentId: client.agentId, name: client.name,
                    strict: client.strict,
                    diagnostics,
                }));
            }
            case 'jacs_share_public_key': {
                const publicKey = client.sharePublicKey
                    ? client.sharePublicKey()
                    : client.getPublicKey();
                return text(JSON.stringify({ success: true, publicKeyPem: publicKey }));
            }
            case 'jacs_share_agent':
            case 'jacs_export_agent': {
                const agentJson = client.shareAgent
                    ? client.shareAgent()
                    : client.exportAgent();
                return text(JSON.stringify({ success: true, agentJson }));
            }
            case 'jacs_export_agent_card': {
                const agentCard = client.exportAgentCard();
                return text(JSON.stringify({ success: true, agentCard }));
            }
            case 'jacs_wrap_a2a_artifact': {
                const artifact = JSON.parse(args.artifact_json);
                const parentSignatures = typeof args.parent_signatures === 'string' && args.parent_signatures.trim()
                    ? JSON.parse(args.parent_signatures)
                    : null;
                const wrappedArtifact = await client.signArtifact(artifact, args.artifact_type, parentSignatures);
                return text(JSON.stringify({ success: true, wrappedArtifact }));
            }
            case 'jacs_verify_a2a_artifact': {
                const verification = await client.verifyArtifact(args.wrapped_artifact);
                return text(JSON.stringify({ success: true, ...verification }));
            }
            case 'jacs_assess_a2a_agent': {
                const { JACSA2AIntegration } = require('./a2a');
                const a2a = new JACSA2AIntegration(client, args.policy);
                const assessment = a2a.assessRemoteAgent(args.agent_card_json);
                return text(JSON.stringify({
                    success: true,
                    allowed: assessment.allowed,
                    trustLevel: assessment.trustLevel,
                    jacsRegistered: assessment.jacsRegistered,
                    inTrustStore: assessment.inTrustStore,
                    reason: assessment.reason,
                }));
            }
            case 'fetch_agent_key': {
                const lookup = JSON.parse((0, index_js_1.fetchRemoteKeyLookup)(typeof args.base_url === 'string' ? args.base_url : null, typeof args.jacs_id === 'string' ? args.jacs_id : null, typeof args.version === 'string' ? args.version : null, typeof args.public_key_hash === 'string' ? args.public_key_hash : null, null));
                return text(JSON.stringify({
                    success: true,
                    ...lookup,
                }));
            }
            case 'jacs_register': {
                const dynamicRegister = client.register;
                if (typeof dynamicRegister === 'function') {
                    const result = await dynamicRegister.call(client, args);
                    return text(typeof result === 'string' ? result : JSON.stringify({ success: true, result }));
                }
                return text(JSON.stringify({
                    success: false,
                    error: 'jacs_register is not implemented in jacsnpm. Use the JACS SDK for registration workflows.',
                }));
            }
            case 'jacs_setup_instructions': {
                const nativeAgent = extractNativeAgent(client);
                const result = await nativeAgent.getSetupInstructions(args.domain, null);
                return text(result);
            }
            case 'jacs_trust_agent': {
                const result = client.trustAgent(args.agent_json);
                return text(JSON.stringify({ success: true, result }));
            }
            case 'jacs_trust_agent_with_key': {
                const result = client.trustAgentWithKey(args.agent_json, args.public_key_pem);
                return text(JSON.stringify({ success: true, result }));
            }
            case 'jacs_list_trusted':
            case 'jacs_list_trusted_agents': {
                const agents = client.listTrustedAgents();
                return text(JSON.stringify({ success: true, trustedAgents: agents }));
            }
            case 'jacs_get_trusted_agent': {
                const agentJson = client.getTrustedAgent(args.agent_id);
                return text(JSON.stringify({ success: true, agentId: args.agent_id, agentJson }));
            }
            case 'jacs_untrust_agent': {
                if (!isUntrustAllowed()) {
                    return text(JSON.stringify({
                        success: false,
                        agentId: args.agent_id,
                        error: 'UNTRUST_DISABLED',
                        message: 'Untrusting is disabled for security. To enable, set ' +
                            'JACS_MCP_ALLOW_UNTRUST=true when starting the MCP server.',
                    }));
                }
                client.untrustAgent(args.agent_id);
                return text(JSON.stringify({ success: true, agentId: args.agent_id }));
            }
            case 'jacs_is_trusted': {
                const trusted = client.isTrusted(args.agent_id);
                return text(JSON.stringify({ agentId: args.agent_id, trusted }));
            }
            case 'jacs_reencrypt_key': {
                const nativeAgent = extractNativeAgent(client);
                await nativeAgent.reencryptKey(args.old_password, args.new_password);
                return text(JSON.stringify({ success: true, message: 'Key re-encrypted' }));
            }
            // Issue 005 / PRD §3 Q6 day-one parity for inline-text + media tools.
            // PRD §4.2.6 / Issue 022 — every file-path arm calls the Rust path-policy
            // delegate so Node, Python, and Rust enforce the same six-layer policy.
            //
            // REVIEW_001: these arms call methods on the JacsClient (which routes
            // to the auxiliary `JacsSimpleAgent` slot via `requireSimpleAgent`).
            // The five inline-text/media verbs do NOT live on the broader
            // `JacsAgent` class; routing through the client is the supported path.
            case 'jacs_sign_text': {
                // The Output kind would block existing files.
                const filePath = resolveMcpPath(client, args.file_path, args.no_backup ? 'input' : 'in_place');
                const outcome = await client.signText(filePath, {
                    noBackup: Boolean(args.no_backup),
                });
                return text(JSON.stringify({
                    success: true,
                    file_path: outcome?.path ?? filePath,
                    signers_added: outcome?.signers_added ?? 1,
                    backup_path: outcome?.backup_path ?? null,
                }));
            }
            case 'jacs_verify_text': {
                const filePath = resolveMcpPath(client, args.file_path, 'input');
                const opts = {};
                if (typeof args.strict === 'boolean')
                    opts.strict = args.strict;
                const keyDir = resolveMcpKeyDir(args.key_dir);
                if (keyDir)
                    opts.keyDir = keyDir;
                const result = await client.verifyText(filePath, opts);
                const signatures = result?.signatures ?? [];
                const valid = result?.valid
                    ?? (signatures.length > 0 && signatures.every((entry) => entry?.status === 'valid'));
                return text(JSON.stringify({
                    success: verifySucceeded(valid, result?.status),
                    valid,
                    file_path: filePath,
                    result: result?.status ?? result,
                    signatures,
                }));
            }
            case 'jacs_sign_image': {
                const inputPath = resolveMcpPath(client, args.input_path, 'input');
                const outputPath = resolveMcpPath(client, args.output_path, 'output');
                const opts = {};
                if (typeof args.robust === 'boolean')
                    opts.robust = args.robust;
                if (typeof args.refuse_overwrite === 'boolean')
                    opts.refuseOverwrite = args.refuse_overwrite;
                if (typeof args.format === 'string')
                    opts.format = args.format;
                const outcome = await client.signImage(inputPath, outputPath, opts);
                return text(JSON.stringify({
                    success: true,
                    out_path: outcome?.out_path ?? outputPath,
                    signer_id: outcome?.signer_id ?? '',
                    format: outcome?.format ?? '',
                    robust: outcome?.robust ?? Boolean(args.robust),
                }));
            }
            case 'jacs_verify_image': {
                const filePath = resolveMcpPath(client, args.file_path, 'input');
                const opts = {};
                if (typeof args.strict === 'boolean')
                    opts.strict = args.strict;
                const keyDir = resolveMcpKeyDir(args.key_dir);
                if (keyDir)
                    opts.keyDir = keyDir;
                if (typeof args.robust === 'boolean')
                    opts.robust = args.robust;
                const result = await client.verifyImage(filePath, opts);
                return text(JSON.stringify({
                    success: verifySucceeded(result?.status === 'valid', result?.status),
                    file_path: filePath,
                    status: result?.status ?? null,
                    signer_id: result?.signer_id ?? null,
                    format: result?.format ?? null,
                    // Present only when they name something.
                    unsigned_display_data: result?.unsigned_display_data,
                    missing_display_data: result?.missing_display_data,
                }));
            }
            case 'jacs_extract_media_signature': {
                const filePath = resolveMcpPath(client, args.file_path, 'input');
                const opts = {};
                if (typeof args.raw_payload === 'boolean')
                    opts.rawPayload = args.raw_payload;
                const payload = await client.extractMediaSignature(filePath, opts);
                return text(JSON.stringify({
                    success: true,
                    file_path: filePath,
                    payload: payload,
                    raw_payload: Boolean(args.raw_payload),
                }));
            }
            default:
                return text(JSON.stringify({ error: `Unknown tool: ${toolName}` }));
        }
    }
    catch (err) {
        return text(JSON.stringify({ success: false, error: String(err) }));
    }
}
/**
 * Register all JACS tools on an MCP Server instance.
 *
 * Call this once during server setup to add JACS signing, verification,
 * agreements, trust, and registry integration tools.
 *
 * @example
 * ```typescript
 * import { Server } from '@modelcontextprotocol/sdk/server/index.js';
 * import { JacsClient } from '@hai.ai/jacs/client';
 * import { registerJacsTools } from '@hai.ai/jacs/mcp';
 *
 * const server = new Server(
 *   { name: 'my-server', version: '1.0.0' },
 *   { capabilities: { tools: {} } },
 * );
 * const client = await JacsClient.quickstart({
 *   name: 'mcp-agent',
 *   domain: 'mcp.local',
 * });
 * registerJacsTools(server, client);
 * ```
 */
function registerJacsTools(server, client) {
    // Lazy import MCP SDK schemas — only needed if registering tools
    let ListToolsRequestSchema;
    let CallToolRequestSchema;
    try {
        const types = require('@modelcontextprotocol/sdk/types.js');
        ListToolsRequestSchema = types.ListToolsRequestSchema;
        CallToolRequestSchema = types.CallToolRequestSchema;
    }
    catch {
        throw new Error('@modelcontextprotocol/sdk is required for registerJacsTools. ' +
            'Install it with: npm install @modelcontextprotocol/sdk');
    }
    const tools = getJacsMcpToolDefinitions();
    server.setRequestHandler(ListToolsRequestSchema, () => ({ tools }));
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
        const { name, arguments: args } = request.params;
        return handleJacsMcpToolCall(client, name, args || {});
    });
}
//# sourceMappingURL=mcp.js.map