import Foundation
import JacsMobile

/// Stable lifecycle errors. Underlying biometric/keychain errors never include
/// passwords, encrypted records, or signing inputs in their descriptions.
public enum JacsBiometricError: Error, Equatable {
    case cancelled
    case inactive
    case busy
    case biometricsUnavailable
    case biometricsLockedOut
    case authenticationFailed
    case alreadyExists
    case notFoundOrEnrollmentChanged
    case invalidStoredRecord
    case unsupportedAlgorithm
    case keychainStatus(Int32)
    case cryptographyFailed
    case invalidRecoveryCode
    case identityMismatch
    case malformedMaterial
    case locked
}

/// Stable categories only: no foreign error description is exposed to the app.
internal func mapMobileError(_ error: Error) -> JacsBiometricError {
    if let error = error as? JacsBiometricError { return error }
    guard let error = error as? MobileError else { return .cryptographyFailed }
    switch error {
    case .Core(let code, _):
        switch code {
        case "InvalidPassword", "InvalidPasswordFormat": return .invalidRecoveryCode
        case "MalformedKey", "AlgorithmMismatch": return .identityMismatch
        case "UnsupportedAlgorithm": return .unsupportedAlgorithm
        case "MalformedDocument", "MalformedEnvelope", "SignatureInvalid", "SchemaInvalid": return .malformedMaterial
        case "Locked": return .locked
        default: return .cryptographyFailed
        }
    case .InvalidJson: return .malformedMaterial
    case .Busy: return .busy
    case .Unavailable: return .inactive
    }
}

/// Only explicit property access reveals the display code. Diagnostic descriptions
/// and ordinary reflection expose neither code nor encrypted material.
public struct JacsBiometricRecovery: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let code: String
    public let material: EncryptedAgentMaterial
    internal init(_ value: MobileRecoveryExport) { code = value.code; material = value.material }
    public var description: String { "JacsBiometricRecovery(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// Display the code directly to the receiver; send only encrypted material to
/// the relay. Diagnostic descriptions and ordinary reflection expose neither
/// code nor encrypted material.
public struct JacsBiometricTransfer: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let code: String
    public let material: EncryptedAgentMaterial
    public var description: String { "JacsBiometricTransfer(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}


/// Cancels a pending operation, including a result awaiting callback delivery.
/// Cancelling after completion does not close a returned session; use close().
public final class JacsBiometricOperation {
    private let lock = NSLock()
    private var completed = false
    private var cancelled = false
    private var workStarted = false
    private var cancellation: (() -> Void)?

    internal init(cancellation: @escaping () -> Void) { self.cancellation = cancellation }

    public func cancel() {
        lock.lock()
        guard !completed else { lock.unlock(); return }
        completed = true
        cancelled = true
        let action = cancellation
        cancellation = nil
        lock.unlock()
        action?()
    }

    internal var isPending: Bool {
        lock.lock(); defer { lock.unlock() }
        return !completed
    }

    internal func claimCompletion() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !completed && !cancelled else { return false }
        completed = true
        cancellation = nil
        return true
    }

    /// Linearizes a short irreversible local mutation with cancellation.
    /// Cancellation that wins this lock prevents the mutation entirely.
    internal func mutateIfPending(_ mutation: () throws -> Void) throws {
        lock.lock(); defer { lock.unlock() }
        guard !completed && !cancelled else { throw JacsBiometricError.cancelled }
        try mutation()
    }

    internal func claimWork() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !completed && !workStarted else { return false }
        workStarted = true
        return true
    }
}

internal protocol JacsSessionAgent: AnyObject {
    func sign(_ json: String) throws -> String
    func signDocument(_ json: String) throws -> String
    func signPreparedDocument(_ preparedJson: String) throws -> String
    func recovery() throws -> MobileRecoveryExport
    func export(_ password: String) throws -> EncryptedAgentMaterial
    func requestAuth(method: String, url: String, body: Data, audience: String) throws -> String
    func identity() throws -> String
    func describe() throws -> MobilePublicIdentity
    func clear()
    func prepareRotation(_ password: String) throws -> EncryptedAgentMaterial
    func validateRotation(_ material: EncryptedAgentMaterial, password: String) throws -> String
    func signRotation(_ material: EncryptedAgentMaterial, password: String, json: String) throws -> String
    func rotationRecovery(_ material: EncryptedAgentMaterial, password: String) throws -> MobileRecoveryExport
    func commitRotation(_ material: EncryptedAgentMaterial, password: String, identity: String, key: Data) throws -> String
}

internal extension JacsSessionAgent {
    func describe() throws -> MobilePublicIdentity { throw JacsBiometricError.cryptographyFailed }
    func prepareRotation(_ password: String) throws -> EncryptedAgentMaterial { throw JacsBiometricError.cryptographyFailed }
    func validateRotation(_ material: EncryptedAgentMaterial, password: String) throws -> String { throw JacsBiometricError.cryptographyFailed }
    func signRotation(_ material: EncryptedAgentMaterial, password: String, json: String) throws -> String { throw JacsBiometricError.cryptographyFailed }
    func rotationRecovery(_ material: EncryptedAgentMaterial, password: String) throws -> MobileRecoveryExport { throw JacsBiometricError.cryptographyFailed }
    func commitRotation(_ material: EncryptedAgentMaterial, password: String, identity: String, key: Data) throws -> String { throw JacsBiometricError.cryptographyFailed }
}

internal final class RustSessionAgent: JacsSessionAgent {
    let agent: MobileAgent
    init(_ agent: MobileAgent) { self.agent = agent }
    func sign(_ json: String) throws -> String { try agent.signMessageJson(json: json) }
    func signDocument(_ json: String) throws -> String { try agent.signDocumentJson(json: json) }
    func signPreparedDocument(_ preparedJson: String) throws -> String { try agent.signPreparedDocumentJson(preparedJson: preparedJson) }
    func recovery() throws -> MobileRecoveryExport { try agent.exportRecovery() }
    func export(_ password: String) throws -> EncryptedAgentMaterial {
        try agent.exportEncryptedAgent(password: password)
    }
    func requestAuth(method: String, url: String, body: Data, audience: String) throws -> String {
        try agent.buildRequestAuthHeader(method: method, url: url, body: body, audience: audience)
    }
    func identity() throws -> String { try agent.exportAgentJson() }
    func describe() throws -> MobilePublicIdentity { try agent.describe() }
    func clear() { try? agent.clearSecrets() }
    func prepareRotation(_ password: String) throws -> EncryptedAgentMaterial { try agent.prepareKeyRotation(password: password) }
    func validateRotation(_ material: EncryptedAgentMaterial, password: String) throws -> String {
        try agent.validateKeyRotation(material: material, password: password)
    }
    func signRotation(_ material: EncryptedAgentMaterial, password: String, json: String) throws -> String {
        try agent.signRotationDocumentJson(material: material, password: password, json: json)
    }
    func rotationRecovery(_ material: EncryptedAgentMaterial, password: String) throws -> MobileRecoveryExport {
        try agent.exportRotationRecovery(material: material, password: password)
    }
    func commitRotation(_ material: EncryptedAgentMaterial, password: String, identity: String, key: Data) throws -> String {
        try agent.commitKeyRotation(material: material, password: password, acceptedIdentityJson: identity, acceptedPublicKey: key)
    }
    deinit { clear() }
}

/// Owns one unlocked Rust agent without exposing an escapable raw handle.
/// All crypto runs on the vault worker. close() immediately rejects new work
/// and queued results, then clears Rust secrets after an in-flight call ends.
public final class JacsBiometricSession {
    private let lock = NSLock()
    private var active = true
    private var pendingExport: UUID?
    private let agent: JacsSessionAgent
    private let worker: DispatchQueue
    private let callbacks: DispatchQueue

    internal init(agent: JacsSessionAgent, worker: DispatchQueue, callbacks: DispatchQueue) {
        self.agent = agent
        self.worker = worker
        self.callbacks = callbacks
    }

    public var isActive: Bool {
        lock.lock(); defer { lock.unlock() }
        return active
    }

    public func close() {
        lock.lock()
        let wasActive = active
        active = false
        pendingExport = nil
        lock.unlock()
        if wasActive { worker.async { [agent] in agent.clear() } }
    }

    deinit { close() }

    private func perform<T>(_ operation: @escaping (JacsSessionAgent) throws -> T,
                            completion: @escaping (Result<T, JacsBiometricError>) -> Void) {
        worker.async { [self] in
            let result: Result<T, JacsBiometricError>
            if !isActive {
                result = .failure(.inactive)
            } else {
                do { result = .success(try operation(agent)) }
                catch { result = .failure(mapMobileError(error)) }
            }
            callbacks.async { [self] in
                // A background/logout event can occur after Rust returns and
                // before this queued callback gets the main thread.
                completion(isActive ? result : .failure(.inactive))
            }
        }
    }

    public func signDocumentJSON(_ json: String,
        completion: @escaping (Result<String, JacsBiometricError>) -> Void) {
        perform({ try $0.signDocument(json) }, completion: completion)
    }

    /// Complete a frozen prepared document through the owned authenticated session.
    public func signPreparedDocumentJSON(_ preparedJson: String,
        completion: @escaping (Result<String, JacsBiometricError>) -> Void) {
        perform({ try $0.signPreparedDocument(preparedJson) }, completion: completion)
    }

    public func signMessageJSON(_ json: String,
                                completion: @escaping (Result<String, JacsBiometricError>) -> Void) {
        perform({ try $0.sign(json) }, completion: completion)
    }

    /// Use a freshly generated transfer code. The OS wrapping secret never leaves
    /// the vault; this exports only a Rust-encrypted transferable envelope.
    public func exportEncryptedMaterial(password: String,
        completion: @escaping (Result<EncryptedAgentMaterial, JacsBiometricError>) -> Void) {
        perform({ try $0.export(password) }, completion: completion)
    }

    /// By default, generate the six-word code in Rust and clear this session before
    /// result delivery. Background, logout and `close()` still suppress queued results.
    public func createTransfer(
        completion: @escaping (Result<JacsBiometricTransfer, JacsBiometricError>) -> Void) {
        createTransfer(keepOpen: false, completion: completion)
    }

    /// `keepOpen: true` leaves the session usable, as for `createRecovery(keepOpen:completion:)`.
    /// `keepOpen: false` is `createTransfer(completion:)`.
    public func createTransfer(keepOpen: Bool,
        completion: @escaping (Result<JacsBiometricTransfer, JacsBiometricError>) -> Void) {
        let operation: (JacsSessionAgent) throws -> JacsBiometricTransfer = { agent in
            let code = try generateTransferCode()
            return JacsBiometricTransfer(code: code, material: try agent.export(code))
        }
        if keepOpen { perform(operation, completion: completion) }
        else { exportAndClose(operation, completion: completion) }
    }

    /// Generate a durable 128-bit recovery secret in Rust. By default, lock before
    /// returning; expose the code only for explicit display and never persist it with material.
    public func createRecovery(
        completion: @escaping (Result<JacsBiometricRecovery, JacsBiometricError>) -> Void) {
        createRecovery(keepOpen: false, completion: completion)
    }

    /// With `keepOpen: true`, the export runs like the session's other operations and the
    /// session stays usable, so the export and the signatures that follow share one
    /// biometric prompt: further exports and signatures need no new prompt until `close()`.
    /// Call `close()` from the completion of the last operation, on success and failure
    /// alike. Never call it in a `defer` around the call that starts the export: that
    /// closes the session first, and the export fails `.inactive`. Background, logout and
    /// `close()` still invalidate the session and suppress a queued code.
    /// `keepOpen: false` is `createRecovery(completion:)`.
    public func createRecovery(keepOpen: Bool,
        completion: @escaping (Result<JacsBiometricRecovery, JacsBiometricError>) -> Void) {
        let operation: (JacsSessionAgent) throws -> JacsBiometricRecovery = { JacsBiometricRecovery(try $0.recovery()) }
        if keepOpen { perform(operation, completion: completion) }
        else { exportAndClose(operation, completion: completion) }
    }

    private func exportAndClose<T>(_ operation: @escaping (JacsSessionAgent) throws -> T,
        completion: @escaping (Result<T, JacsBiometricError>) -> Void) {
        worker.async { [self] in
            let result: Result<T, JacsBiometricError>
            if !isActive {
                result = .failure(.inactive)
            } else {
                do {
                    result = .success(try operation(agent))
                } catch { result = .failure(mapMobileError(error)) }
            }
            let delivery = UUID()
            lock.lock()
            let allowed = active
            active = false
            pendingExport = allowed ? delivery : nil
            lock.unlock()
            agent.clear()
            callbacks.async { [self] in
                lock.lock()
                let deliver = pendingExport == delivery
                if deliver { pendingExport = nil }
                lock.unlock()
                completion(deliver ? result : .failure(.inactive))
            }
        }
    }

    public func buildRequestAuthHeader(method: String, url: String, body: Data, audience: String,
        completion: @escaping (Result<String, JacsBiometricError>) -> Void) {
        perform({ try $0.requestAuth(method: method, url: url, body: body, audience: audience) },
                completion: completion)
    }

    public func exportIdentityJSON(
        completion: @escaping (Result<String, JacsBiometricError>) -> Void) {
        perform({ try $0.identity() }, completion: completion)
    }

    public func describe(completion: @escaping (Result<MobilePublicIdentity, JacsBiometricError>) -> Void) {
        perform({ try $0.describe() }, completion: completion)
    }
}
