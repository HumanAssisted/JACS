// Main-thread API for `@hai.ai/jacs-wasm/worker`. Spawns a Web Worker, posts
// messages, and resolves promises against the worker's structured
// `{ id, ok, result | error }` replies.
//
// Usage:
//
// ```ts
// import { createEphemeralInWorker } from "@hai.ai/jacs-wasm/worker";
// const agent = await createEphemeralInWorker("pq2025");
// const signed = await agent.signMessage('{"hello":"world"}');
// const outcome = JSON.parse(await agent.verify(signed));
// ```
//
// The returned `WorkerAgentHandle` keeps a single shared worker open
// for the lifetime of the page and dispatches by `handleId` (the
// numeric handle returned by the worker on `createEphemeral` /
// `importEncryptedAgent`).

/* eslint-disable @typescript-eslint/no-explicit-any */

export type Algorithm = "ed25519" | "pq2025" | "es256";

export interface JacsWorkerError {
  code: string;
  message: string;
  details?: unknown;
}

interface PendingCall {
  resolve: (value: any) => void;
  reject: (err: JacsWorkerError) => void;
}

interface WorkerReply {
  id: number;
  ok: boolean;
  result?: any;
  error?: JacsWorkerError;
}

let nextRequestId = 1;
const pending: Map<number, PendingCall> = new Map();
let worker: Worker | null = null;

/** Open (or reuse) the shared worker. */
function ensureWorker(workerUrl?: URL | string): Worker {
  if (worker) return worker;
  // Keep the literal URL adjacent to the Worker constructor so Vite/Rollup
  // can build the worker's imports and WASM asset as a separate entry point.
  const w = workerUrl
    ? new Worker(workerUrl, { type: "module" })
    : new Worker(new URL("./jacs-worker.js", import.meta.url), { type: "module" });
  w.addEventListener("message", (event: MessageEvent<WorkerReply>) => {
    if (worker !== w) return;
    const reply = event.data;
    if (!reply || typeof reply.id !== "number") return;
    const slot = pending.get(reply.id);
    if (!slot) {
      // Unmatched reply. If the worker reported ok:false with no
      // matching pending id, treat it as a fatal protocol error and
      // fan it out to every in-flight call — otherwise callers whose
      // request triggered the bootstrap/dispatch failure would hang
      // forever (Issue 011).
      if (reply.ok === false) {
        stopWorker(
          reply.error ?? {
            code: "WorkerProtocolError",
            message: `worker replied ok:false for unknown id ${reply.id}`,
          },
        );
      }
      return;
    }
    pending.delete(reply.id);
    if (reply.ok) {
      slot.resolve(reply.result);
    } else {
      slot.reject(
        reply.error ?? {
          code: "WorkerProtocolError",
          message: "worker replied with ok: false and no error payload",
        },
      );
    }
  });
  w.addEventListener("error", (event: ErrorEvent) => {
    if (worker !== w) return;
    // Fan a worker-level error out to *every* pending call. A worker
    // that died can't reply to any of them; better to fail loudly than
    // to hang forever.
    stopWorker({
      code: "WorkerCrashed",
      message: event.message ?? "worker crashed",
    });
  });
  worker = w;
  return w;
}

/** Send a `{ id, op, args }` request and return a promise that resolves
 * with the `result` (or rejects with the `error`). */
async function dispatch<T = any>(
  op: string,
  args: Record<string, unknown>,
  workerUrl?: URL | string,
): Promise<T> {
  const owner = ensureWorker(workerUrl);
  const result = await dispatchToWorker<T>(owner, op, args);
  if (worker !== owner) throw invalidWorkerHandle();
  return result;
}

function dispatchToWorker<T>(
  owner: Worker,
  op: string,
  args: Record<string, unknown>,
): Promise<T> {
  const id = nextRequestId++;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve, reject });
    owner.postMessage({ id, op, args });
  });
}

function stopWorker(error: JacsWorkerError): void {
  const stopped = worker;
  worker = null;
  stopped?.terminate();
  for (const slot of pending.values()) {
    slot.reject(error);
  }
  pending.clear();
}

/** Stop the shared worker, invalidate its handles, and reject in-flight calls. */
export function terminateWorker(): void {
  stopWorker({
    code: "WorkerTerminated",
    message: "worker was terminated by the caller",
  });
}

// ---------------------------------------------------------------------------
// Public handles belong to the worker instance that allocated their ID.
// ---------------------------------------------------------------------------

function invalidWorkerHandle(): JacsWorkerError {
  return {
    code: "InvalidHandle",
    message: "the worker that owns this handle has stopped",
  };
}

export class WorkerAgentHandle {
  // The factory confirms that the worker is still the one that created the handle.
  readonly #owner = worker;
  readonly handleId: number;
  publicKeyBase64: string;
  algorithm: Algorithm;

  /** @internal */
  constructor(handleId: number, publicKeyBase64: string, algorithm: Algorithm) {
    this.handleId = handleId;
    this.publicKeyBase64 = publicKeyBase64;
    this.algorithm = algorithm;
  }

  async #dispatch<T = any>(op: string, args: Record<string, unknown> = {}): Promise<T> {
    const owner = this.#owner;
    if (!owner || worker !== owner) throw invalidWorkerHandle();
    const result = await dispatchToWorker<T>(owner, op, { ...args, handleId: this.handleId });
    if (worker !== owner) throw invalidWorkerHandle();
    return result;
  }

  /** Persist this encrypted stage beside the active material before registration. */
  async prepareKeyRotation(password: string): Promise<string> {
    return (await this.#dispatch<{value: string}>("prepareKeyRotation", {password})).value;
  }

  /** Candidate possession proof; content is the exact enrollment challenge. */
  async signRotationDocument(materialJson: string, password: string, dataJson: string): Promise<string> {
    return (await this.#dispatch<{value: string}>("signRotationDocument", {materialJson, password, dataJson})).value;
  }

  async exportRotationRecovery(materialJson: string, password: string): Promise<{code: string; materialJson: string}> {
    return JSON.parse((await this.#dispatch<{value: string}>("exportRotationRecovery", {materialJson, password})).value);
  }

  /** Authenticate server status and exact candidate pins before calling. Preserve
   * encrypted active/staged records until successful durable local promotion. */
  async commitKeyRotation(materialJson: string, password: string, acceptedIdentityJson: string,
    acceptedPublicKeyBase64: string): Promise<string> {
    const value = (await this.#dispatch<{value: string}>("commitKeyRotation", {materialJson,
      password, acceptedIdentityJson, acceptedPublicKeyBase64})).value;
    this.publicKeyBase64 = acceptedPublicKeyBase64;
    this.algorithm = JSON.parse(materialJson).algorithm;
    return value;
  }

  /** Exact content in a complete document with locally generated signed root IDs. */
  async signDocument(dataJson: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("signDocument", {dataJson});
    return result.value;
  }

  /** Sign serialized PreparedDocumentV2 without changing its frozen envelope/context. */
  async signPreparedDocument(preparedJson: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("signPreparedDocument", {preparedJson});
    return result.value;
  }

  async signMessage(dataJson: string): Promise<string> {
    const result = await this.#dispatch<{ signedJson: string }>("signMessage", { dataJson });
    return result.signedJson;
  }

  async signString(message: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("signString", { message });
    return result.value;
  }

  async buildRequestAuthHeader(
    method: string, url: string, body: Uint8Array, audience: string,
  ): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("buildRequestAuthHeader", {
      method, url, body: Array.from(body), audience,
    });
    return result.value;
  }

  async getPublicKeyHash(): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("getPublicKeyHash");
    return result.value;
  }

  async getPublicKeyPem(): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("getPublicKeyPem");
    return result.value;
  }

  async getPublicKeyPemBase64(): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("getPublicKeyPemBase64");
    return result.value;
  }

  async exportAgent(): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("exportAgent");
    return result.value;
  }

  async updateAgentJson(agentJson: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("updateAgent", { agentJson });
    return result.value;
  }

  /** Sign an update while retaining the current version for request auth. */
  async prepareAgentUpdateJson(updatesJson: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("prepareAgentUpdate", { updatesJson });
    return result.value;
  }

  /** Adopt the prepared successor after registration succeeds. */
  async commitAgentUpdateJson(preparedJson: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("commitAgentUpdate", { preparedJson });
    return result.value;
  }

  /** Generated 128-bit code and ciphertext; display code only on explicit request.
   * The host must clear visible copies and lock/drop on completion or background. */
  async exportRecovery(): Promise<{ code: string; materialJson: string }> {
    const result = await this.#dispatch<{ value: string }>("exportRecovery");
    return JSON.parse(result.value);
  }

  async exportEncryptedAgent(password: string): Promise<string> {
    const result = await this.#dispatch<{ value: string }>("exportEncryptedAgent", { password });
    return result.value;
  }

  async verify(signedJson: string): Promise<string> {
    const result = await this.#dispatch<{ outcomeJson: string }>("verify", { signedJson });
    return result.outcomeJson;
  }

  async clearSecrets(): Promise<void> {
    await this.#dispatch("clearSecrets");
  }

  /** Free the worker-side handle. After this call any further method
   * on this handle rejects with `InvalidHandle`. */
  async drop(): Promise<void> {
    await this.#dispatch("dropHandle");
  }
}

// ---------------------------------------------------------------------------
// Constructors.
// ---------------------------------------------------------------------------

async function createHandle(
  op: string,
  args: Record<string, unknown>,
  workerUrl?: URL | string,
): Promise<WorkerAgentHandle> {
  const owner = ensureWorker(workerUrl);
  const result = await dispatchToWorker<{
    handleId: number; publicKeyBase64: string; algorithm: Algorithm;
  }>(owner, op, args);
  if (worker !== owner) throw invalidWorkerHandle();
  return new WorkerAgentHandle(result.handleId, result.publicKeyBase64, result.algorithm);
}

/** First-version human metadata; ML-DSA-87 only. */
export async function createHumanInWorker(
  options?: { workerUrl?: URL | string },
): Promise<WorkerAgentHandle> {
  return createHandle("createHuman", {}, options?.workerUrl);
}

/** Pins come from authenticated registration, never from the backup itself. */
export async function importRecoveryInWorker(
  materialJson: string, code: string, expectedAgentId: string,
  expectedPublicKeyBase64: string, expectedAlgorithm: Algorithm,
  options?: { workerUrl?: URL | string },
): Promise<WorkerAgentHandle> {
  return createHandle("importRecovery", {
    materialJson, code, expectedAgentId, expectedPublicKeyBase64, expectedAlgorithm,
  }, options?.workerUrl);
}

/** No handle/persistence: signed identity JSON only; caller checks current version. */
export async function verifyRecoveryInWorker(materialJson: string, code: string, expectedAgentId: string,
  expectedPublicKeyBase64: string, expectedAlgorithm: Algorithm,
  options?: {workerUrl?: URL | string}): Promise<string> {
  const result = await dispatch<{identityJson: string}>("verifyRecovery", {
    materialJson, code, expectedAgentId, expectedPublicKeyBase64, expectedAlgorithm,
  }, options?.workerUrl);
  return result.identityJson;
}

export async function normalizeRecoveryCodeInWorker(code: string,
  options?: {workerUrl?: URL | string}): Promise<string> {
  const result = await dispatch<{code: string}>("normalizeRecoveryCode", {code}, options?.workerUrl);
  return result.code;
}

export async function generateRecoveryCodeInWorker(
  options?: { workerUrl?: URL | string },
): Promise<string> {
  const result = await dispatch<{ code: string }>("generateRecoveryCode", {}, options?.workerUrl);
  return result.code;
}

export async function createEphemeralInWorker(
  algorithm: Algorithm = "pq2025",
  options?: { workerUrl?: URL | string },
): Promise<WorkerAgentHandle> {
  return createHandle("createEphemeral", { algorithm }, options?.workerUrl);
}

export async function importEncryptedAgentInWorker(
  materialJson: string,
  password: string,
  options?: { workerUrl?: URL | string },
): Promise<WorkerAgentHandle> {
  return createHandle("importEncryptedAgent", { materialJson, password }, options?.workerUrl);
}

/** Import only after comparing pins obtained from a trusted key registry. */
export async function importEncryptedAgentPinnedInWorker(
  materialJson: string,
  password: string,
  expectedAgentId: string,
  expectedPublicKeyBase64: string,
  expectedAlgorithm: Algorithm,
  options?: { workerUrl?: URL | string },
): Promise<WorkerAgentHandle> {
  return createHandle("importEncryptedAgentPinned", {
    materialJson, password, expectedAgentId, expectedPublicKeyBase64, expectedAlgorithm,
  }, options?.workerUrl);
}

export async function generateTransferCodeInWorker(
  options?: { workerUrl?: URL | string },
): Promise<string> {
  const result = await dispatch<{ code: string }>("generateTransferCode", {}, options?.workerUrl);
  return result.code;
}

/** Rewrap transferred material without retaining an unlocked worker handle. */
export async function reencryptTransferredAgentInWorker(
  materialJson: string,
  code: string,
  expectedAgentId: string,
  expectedPublicKeyBase64: string,
  expectedAlgorithm: Algorithm,
  storagePassword: string,
  options?: { workerUrl?: URL | string },
): Promise<string> {
  const result = await dispatch<{ materialJson: string }>("reencryptTransferredAgent", {
    materialJson, code, expectedAgentId, expectedPublicKeyBase64,
    expectedAlgorithm, storagePassword,
  }, options?.workerUrl);
  return result.materialJson;
}
