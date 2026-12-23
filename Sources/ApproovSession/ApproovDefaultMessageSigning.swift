// MIT License
//
// Copyright (c) 2025-present, Approov Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files
// (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so,
// subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR
// ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH
// THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

import Approov
import CommonCrypto
import RawStructuredFieldValues
import Foundation
import os.log

/**
 * Provides a base implementation of message signing for Approov when using
 * Alamofire requests. This class provides mechanisms to configure and apply
 * message signatures to HTTP requests based on specified parameters and
 * algorithms.
 */
public class ApproovDefaultMessageSigning: ApproovServiceMutator, CustomStringConvertible {

    /**
     * Constant for the SHA-256 digest algorithm (used for body digests).
     */
    public static let DIGEST_SHA256 = "sha-256"

    /**
     * Constant for the SHA-512 digest algorithm (used for body digests).
     */
    public static let DIGEST_SHA512 = "sha-512"

    /**
     * Constant for the ECDSA P-256 with SHA-256 algorithm (used when signing with install private key).
     */
    public static let ALG_ES256 = "ecdsa-p256-sha256"

    /**
     * Constant for the HMAC with SHA-256 algorithm (used when signing with the account signing key).
     */
    public static let ALG_HS256 = "hmac-sha256"

    /**
     * Default factory for generating signature parameters.
     */
    private var defaultFactory: SignatureParametersFactory?

    /**
     * Host-specific factories for generating signature parameters.
     */
    private var hostFactories: [String: SignatureParametersFactory]

    private var installMessageSignatureProviderForTesting: ((String) -> String?)?
    private var accountMessageSignatureProviderForTesting: ((String) -> String?)?

    // the mutator that makes the decisions, or nil for the CLOSE_FAILURE decisions of init()
    private let decisions: ApproovServiceMutator?

    /**
     * Initializer
     */
    public init() {
        hostFactories = [:]
        decisions = nil
    }

    /**
     * Creates a signer that makes the decisions of another mutator and signs the requests that mutator
     * processed. Every decision hook is passed to the given mutator, and the request its
     * handleInterceptorProcessedRequest returns is then signed, so a change it makes is covered by the
     * signature. Apps use combined(decisions:).
     *
     * @param decisions is the mutator that makes the decisions, a standard one or your own
     */
    internal init(decisions: ApproovServiceMutator) {
        hostFactories = [:]
        if let signer = decisions as? ApproovDefaultMessageSigning {
            // a signer as the decisions would sign every request twice, so only its decisions are kept
            ApproovService.log(.warning, "ApproovService: combined(decisions:) was given a signer, so only its decisions are used")
            self.decisions = signer.decisions
        } else {
            self.decisions = decisions
        }
    }

    /**
     * Gets a new message signing service mutator that adds both the install and the account signature to
     * every request carrying the Approov token header, and makes the decisions of the given mutator, such as
     * .CLOSE_FAILURE, .ALWAYS_PROCEED or your own. A signature that cannot be produced is left out and the
     * request goes ahead with the other one, or unsigned. Install it with ApproovService.setServiceMutator.
     * Pass a mutator that does not sign: if decisions is itself an ApproovDefaultMessageSigning, only its
     * decisions are used, and a mutator of your own that calls another signer gets the request signed twice.
     *
     * @param decisions is the mutator whose decisions are to be made
     * @return a new signer with the default factory set to sign with both signatures
     */
    public static func combined(decisions: ApproovServiceMutator) -> ApproovDefaultMessageSigning {
        return ApproovDefaultMessageSigning(decisions: decisions)
            .setDefaultFactory(generateDefaultSignatureParametersFactory().setUseInstallAndAccountMessageSigning())
    }

    /**
     * Gets a new message signing service mutator that adds both the install and the account signature to
     * every request carrying the Approov token header, and makes the .DEFAULT decisions.
     *
     * @return a new signer with the default factory set to sign with both signatures
     */
    public static func combined() -> ApproovDefaultMessageSigning {
        return combined(decisions: .DEFAULT)
    }

    // the mutator that makes the decisions, CLOSE_FAILURE if none was given
    private var decider: ApproovServiceMutator {
        return decisions ?? ApproovCloseFailureMutator.instance
    }

    public var description: String {
        guard let decisions else {
            return "ApproovDefaultMessageSigning"
        }
        return "ApproovDefaultMessageSigning(\(String(describing: decisions)))"
    }

    // the decision hooks, each made by the decisions mutator. A standard decision it throws is recorded
    // for the hook call in progress, so it reaches the app in the same form as when that mutator is
    // installed on its own.

    public func handlePrecheckResult(_ approovResults: ApproovTokenFetchResult) throws {
        try decider.handlePrecheckResult(approovResults)
    }

    public func handleFetchTokenResult(_ approovResults: ApproovTokenFetchResult) throws {
        try decider.handleFetchTokenResult(approovResults)
    }

    public func handleFetchSecureStringResult(_ approovResults: ApproovTokenFetchResult,
                                              operation: String,
                                              key: String) throws {
        try decider.handleFetchSecureStringResult(approovResults, operation: operation, key: key)
    }

    public func handleFetchCustomJWTResult(_ approovResults: ApproovTokenFetchResult) throws {
        try decider.handleFetchCustomJWTResult(approovResults)
    }

    public func handleInterceptorShouldProcessRequest(_ request: URLRequest) throws -> Bool {
        return try decider.handleInterceptorShouldProcessRequest(request)
    }

    public func handleInterceptorFetchTokenResult(_ approovResults: ApproovTokenFetchResult,
                                                  url: String) throws -> Bool {
        return try decider.handleInterceptorFetchTokenResult(approovResults, url: url)
    }

    public func handleInterceptorHeaderSubstitutionResult(_ approovResults: ApproovTokenFetchResult,
                                                          header: String) throws -> Bool {
        return try decider.handleInterceptorHeaderSubstitutionResult(approovResults, header: header)
    }

    public func handleInterceptorQueryParamSubstitutionResult(_ approovResults: ApproovTokenFetchResult,
                                                              queryKey: String) throws -> Bool {
        return try decider.handleInterceptorQueryParamSubstitutionResult(approovResults, queryKey: queryKey)
    }

    public func handlePinningShouldProcessRequest(_ request: URLRequest) -> Bool {
        return decider.handlePinningShouldProcessRequest(request)
    }

    /**
     * Sets the default factory for generating signature parameters.
     *
     * - Parameter factory: The factory to set as the default.
     * - Returns: The current instance for method chaining.
     */
    public func setDefaultFactory(_ factory: SignatureParametersFactory) -> ApproovDefaultMessageSigning {
        defaultFactory = factory
        return self
    }

    /**
     * Associates a specific host with a factory for generating signature parameters.
     *
     * - Parameters:
     *   - hostName: The host name.
     *   - factory: The factory to associate with the host.
     * - Returns: The current instance for method chaining.
     */
    public func putHostFactory(hostName: String, factory: SignatureParametersFactory) -> ApproovDefaultMessageSigning {
        hostFactories[hostName] = factory
        return self
    }

    func setInstallMessageSignatureProviderForTesting(_ provider: ((String) -> String?)?) -> ApproovDefaultMessageSigning {
        installMessageSignatureProviderForTesting = provider
        return self
    }

    func setAccountMessageSignatureProviderForTesting(_ provider: ((String) -> String?)?) -> ApproovDefaultMessageSigning {
        accountMessageSignatureProviderForTesting = provider
        return self
    }

    func getInstallMessageSignature(message: String) -> String? {
        return installMessageSignatureProviderForTesting?(message) ?? ApproovService.getInstallMessageSignature(message: message)
    }

    func getAccountMessageSignature(message: String) -> String? {
        return accountMessageSignatureProviderForTesting?(message) ?? ApproovService.getAccountMessageSignature(message: message)
    }

    func decodeBase64Signature(_ base64Signature: String) -> Data? {
        return Data(base64Encoded: base64Signature)
    }

    /**
     * Builds the signature parameters for a given request.
     *
     * - Parameters:
     *   - provider: The component provider for the request.
     *   - changes: The request mutations to apply.
     * - Returns: The generated `SignatureParameters`, or `nil` if no factory is available.
     */
    private func buildSignatureParameters(provider: ApproovURLSessionComponentProvider, changes: ApproovRequestMutations) throws -> SignatureParameters? {
        return try factoryFor(provider)?.buildSignatureParameters(provider: provider, changes: changes)
    }

    // the factory for the request's host, matched without regard to case or port, or the default one
    private func factoryFor(_ provider: ApproovURLSessionComponentProvider) -> SignatureParametersFactory? {
        let host = ApproovService.normalisedHost(provider.getRequest().url?.host ?? "")
        for (hostName, factory) in hostFactories where ApproovService.normalisedHost(hostName) == host {
            return factory
        }
        return defaultFactory
    }

    /**
     * Processes a request to add message signature headers. The decisions mutator processes the request
     * first, and the request it returns is signed.
     *
     * - Parameters:
     *   - request: The original HTTP request.
     *   - changes: The request mutations that were applied by the Approov interceptor.
     * - Returns: The processed HTTP request with the signature headers added.
     * - Throws: An `ApproovError` if an error occurs during processing.
     */
    public func handleInterceptorProcessedRequest(_ request: URLRequest,
                                                  changes: ApproovRequestMutations) throws -> URLRequest {
        // A decisions mutator that calls this signer from its own handleInterceptorProcessedRequest would
        // call back into it without end. That inner call returns the request unchanged, so the loop stops
        // and the request is signed once, by the outer call. A hook is called synchronously, so the call in
        // progress is kept per thread.
        let threadDictionary = Thread.current.threadDictionary
        let inProgressKey = "io.approov.service.alamofire.ApproovDefaultMessageSigning.\(ObjectIdentifier(self).hashValue)"
        if threadDictionary[inProgressKey] != nil {
            return request
        }
        threadDictionary[inProgressKey] = true
        defer { threadDictionary.removeObject(forKey: inProgressKey) }
        return try processedRequest(decider.handleInterceptorProcessedRequest(request, changes: changes), changes: changes)
    }

    /**
     * @deprecated Use ApproovServiceMutator.handleInterceptorProcessedRequest instead.
     *
     *             Currently the method is implemented to maintain backwards
     *             compatibility. A future release will move the implementation
     *             to the ApproovServiceMutator.handleInterceptorProcessedRequest
     *             method.
     */
    /// A request carrying no signing headers. Returned from every path that proceeds unsigned, so a
    /// value left by the application, or by an earlier pass over the same request, is never sent with
    /// a token and body it does not authenticate. Content-Digest is included: generateBodyDigest
    /// mutates the provider's request before the fail-open paths below are reached, so omitting it
    /// would send a body digest that no signature covers.
    private static func withoutSignatureHeaders(_ request: URLRequest) -> URLRequest {
        var unsigned = request
        for field in ["Signature", "Signature-Input", "Signature-Base-Digest", "Content-Digest"] {
            unsigned.setValue(nil, forHTTPHeaderField: field)
        }
        return unsigned
    }

    // A missing signature is logged at a higher level the first time in the process, then at debug level,
    // so a device that never produces one does not log on every request. Guarded by missingLogLock.
    private static let missingLogLock = NSLock()
    private static var installMissingLogged = false
    private static var accountMissingLogged = false
    private static var unsignedLogged = false

    internal static func resetMissingSignatureLogsForTesting() {
        missingLogLock.lock()
        installMissingLogged = false
        accountMissingLogged = false
        unsignedLogged = false
        missingLogLock.unlock()
    }

    private static func logMissingSignatures(_ missing: [(String, String)], produced: Bool) {
        guard !missing.isEmpty else { return }
        missingLogLock.lock()
        defer { missingLogLock.unlock() }
        if !produced {
            let first = !unsignedLogged
            unsignedLogged = true
            let detail = missing.map { "\($0.0) signature \($0.1)" }.joined(separator: ", ")
            ApproovService.log(first ? .error : .debug,
                               "ApproovService: no message signature could be produced, proceeding unsigned: \(detail)")
            return
        }
        for (sigId, reason) in missing {
            let first = (sigId == "install") ? !installMissingLogged : !accountMissingLogged
            if sigId == "install" { installMissingLogged = true } else { accountMissingLogged = true }
            ApproovService.log(first ? .warning : .debug,
                               "ApproovService: \(sigId) message signature \(reason), signed without it")
        }
    }

    @available(*, deprecated, message: "Use handleInterceptorProcessedRequest instead.")
    public func processedRequest(_ request: URLRequest, changes: ApproovRequestMutations) throws -> URLRequest {
        // If the request doesn't have an Approov token, we don't need to sign it
        if request.value(forHTTPHeaderField: ApproovService.getTokenHeader()) != nil {
            // Generate and add a message signature
            let provider = ApproovURLSessionComponentProvider(request: request)
            guard let params = try buildSignatureParameters(provider: provider, changes: changes) else {
                // No signature to be added; proceed with the original request. Nothing of ours was
                // put on it, so nothing of ours is removed: a Signature or Content-Digest here is the
                // application's own, for a host we are not signing for, and deleting it would corrupt
                // a request we never touched.
                return request
            }

            // one signature per configured algorithm, unless the parameters name one; an unsupported
            // algorithm is a developer misconfiguration, so it fails closed before the fail-open block
            let algorithms = params.getAlg().map { [$0] } ?? (factoryFor(provider)?.signatureAlgorithms() ?? [])
            for alg in algorithms {
                guard alg == ApproovDefaultMessageSigning.ALG_ES256 || alg == ApproovDefaultMessageSigning.ALG_HS256 else {
                    throw ApproovRequestPathError.configuration("Unsupported algorithm identifier: \(alg)")
                }
            }

            // Message signing is fail-open from here: a signature that cannot be produced is left out
            // with an error logged, the other one still being sent, and with neither the request
            // proceeds UNSIGNED. The only fail-closed cases are a required body digest that cannot be
            // generated (handled in buildSignatureParameters above) and an unsupported algorithm
            // (checked above). The backend remains the enforcement point for message signatures.
            var signatures: [(String, Data)] = []
            var inputs: [(String, InnerList)] = []
            var firstMessage: String?
            var missing: [(String, String)] = []
            for alg in algorithms {
                let memberParams = SignatureParameters(base: params).setAlg(alg)
                let sigId = (alg == ApproovDefaultMessageSigning.ALG_ES256) ? "install" : "account"
                do {
                    // WARNING never log the message as it contains an Approov token which provides access to your API.
                    let message = try SignatureBaseBuilder(sigParams: memberParams, ctx: provider).createSignatureBase()
                    let signature: Data
                    if alg == ApproovDefaultMessageSigning.ALG_ES256 {
                        guard let base64Signature = getInstallMessageSignature(message: message),
                              let decodedSignature = decodeBase64Signature(base64Signature) else {
                            missing.append((sigId, "unavailable"))
                            continue
                        }
                        // decode the signature from ASN.1 DER format (a malformed signature is left out)
                        signature = try ApproovDefaultMessageSigning.decodeASN_1_DER_ES256_Signature(decodedSignature)
                    } else {
                        guard let base64Signature = getAccountMessageSignature(message: message),
                              let decodedSignature = decodeBase64Signature(base64Signature) else {
                            missing.append((sigId, "unavailable"))
                            continue
                        }
                        signature = decodedSignature
                    }
                    inputs.append((sigId, try memberParams.toComponentValue()))
                    signatures.append((sigId, signature))
                    firstMessage = firstMessage ?? message
                } catch {
                    missing.append((sigId, "failed: \(error.localizedDescription)"))
                }
            }
            ApproovDefaultMessageSigning.logMissingSignatures(missing, produced: !signatures.isEmpty)
            guard !signatures.isEmpty else {
                return ApproovDefaultMessageSigning.withoutSignatureHeaders(provider.getRequest())
            }

            // Create signature headers. A serialization failure (thrown or nil) fails open.
            guard let sigHeader = try? SFV.serializeDictionary(entries: signatures),
                  let sigInputHeader = try? SFV.serializeDictionary(entries: inputs) else {
                ApproovService.log(.error, "ApproovService: failed to serialize signature headers, skipping signing")
                return ApproovDefaultMessageSigning.withoutSignatureHeaders(provider.getRequest())
            }

            // Add headers to the request
            var signedRequest = provider.getRequest()
            signedRequest.setValue(sigHeader, forHTTPHeaderField: "Signature")
            signedRequest.setValue(sigInputHeader, forHTTPHeaderField: "Signature-Input")

            if params.isDebugMode(), let message = firstMessage {
                let digest = ApproovDefaultMessageSigning.sha256(data: Data(message.utf8))
                // The optional debug digest header must not drop a valid signature on failure.
                if let sigBaseDigestHeader = try? SFV.serializeDictionary(key: "sha-256", data: digest) {
                    signedRequest.setValue(sigBaseDigestHeader, forHTTPHeaderField: "Signature-Base-Digest")
                } else {
                    ApproovService.log(.debug, "ApproovService: Failed to serialize Signature-Base-Digest header - no debug entry")
                }
            }

            // WARNING never log the full request as it contains an Approov token which provides access to your API
            return signedRequest
        }

        // No Approov token on the request, so nothing was signed and nothing of ours to strip.
        return request
    }

    /**
     * SHA256 of given input bytes.
     *
     * @param data is the input data
     * @return the hash data
     */
    static func sha256(data: Data) -> Data {
        var hash = [UInt8](repeating: 0,  count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
    }

    // Decode ASN.1 DER encoded ES256 signature into "raw" signature format
    private static func decodeASN_1_DER_ES256_Signature(_ signature: Data) throws -> Data {
        // Work over a 0-based byte array so indexing is safe regardless of any Data slice bounds,
        // and read through a bounds-checked helper so malformed/truncated input THROWS (and is
        // handled fail-open by the caller) rather than triggering an out-of-bounds trap/crash.
        let bytes = [UInt8](signature)
        var offset = 0

        func nextByte() throws -> Int {
            guard offset < bytes.count else {
                throw ApproovError.permanentError(message: "Truncated ASN.1 DER signature")
            }
            let value = Int(bytes[offset])
            offset += 1
            return value
        }

        // Ensure the signature starts with a valid ASN.1 sequence
        guard try nextByte() == 0x30 else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER sequence")
        }

        // Read the total length of the sequence
        let sequenceLength = try nextByte()
        guard sequenceLength == bytes.count - 2 else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER sequence length")
        }

        // Decode the first integer (r)
        guard try nextByte() == 0x02 else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER integer for r")
        }
        let rLength = try nextByte()
        guard rLength > 0, offset + rLength <= bytes.count else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER length for r")
        }
        let rBytes = Data(bytes[offset..<(offset + rLength)])
        offset += rLength

        // Decode the second integer (s)
        guard try nextByte() == 0x02 else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER integer for s")
        }
        let sLength = try nextByte()
        guard sLength > 0, offset + sLength <= bytes.count else {
            throw ApproovError.permanentError(message: "Invalid ASN.1 DER length for s")
        }
        let sBytes = Data(bytes[offset..<(offset + sLength)])
        offset += sLength

        // Ensure the entire signature has been processed
        guard offset == bytes.count else {
            throw ApproovError.permanentError(message: "Extra data in ASN.1 DER signature")
        }

        return try to32ByteData(bytes: rBytes) + to32ByteData(bytes: sBytes)
    }

    /**
     * Converts one part, encoded as an ASN1Integer, of an ASN.1 DER encoded ES256 signature to a byte array of
     * exactly 32 bytes. Throws IllegalArgumentException if this is not possible.
     *
     * @param bytesAsASN1Integer The ASN1Integer to convert.
     * @return A byte array of length 32, containing the raw bytes of the signature part.
     * @throws IllegalArgumentException if the ASN1Integer is not representing a 32 byte array.
     */
    private static func to32ByteData(bytes: Data) throws -> Data {
        if bytes.count < 32 {
            let padding = Data(repeating: 0, count: 32 - bytes.count)
            return padding + bytes
        } else if bytes.count == 32 {
            // Return as-is if the byte array is exactly 32 bytes
            return bytes
        } else if bytes.count == 33 && bytes.first == 0 {
            // Remove the leading zero if the byte array is 33 bytes and starts with 0
            return bytes.dropFirst()
        } else {
            // Throw an error if the byte array cannot be represented as 32 bytes
            throw ApproovError.permanentError(message: "Not an ASN.1 DER ES256 signature part")
        }
    }

    /**
     * Generates a default `SignatureParametersFactory` with predefined settings and optional base parameters.
     *
     * - Parameter baseParametersOverride: The base parameters to override, or `nil` to use defaults.
     * - Returns: A new instance of `SignatureParametersFactory`.
     */
    public static func generateDefaultSignatureParametersFactory(baseParametersOverride: SignatureParameters? = nil) -> SignatureParametersFactory {
        // Default expiry seconds - must encompass worst-case request retry time and clock skew
        let defaultExpiresLifetime: Int64 = 15
        let baseParameters: SignatureParameters

        if let override = baseParametersOverride {
            baseParameters = override
        } else {
            baseParameters = SignatureParameters()
                .addComponentIdentifier(ApproovURLSessionComponentProvider.DC_METHOD)
                .addComponentIdentifier(ApproovURLSessionComponentProvider.DC_TARGET_URI)
        }

        let defaultSignatureParametersFactory = SignatureParametersFactory()
            .setBaseParameters(baseParameters)
            .setUseInstallMessageSigning()
            .setAddCreated(true)
            .setExpiresLifetime(defaultExpiresLifetime)
            .setAddApproovTokenHeader(true)
            .setAddApproovTraceIDHeader(true)
            .addOptionalHeaders(["Authorization", "Content-Length", "Content-Type"])
        do {
            try defaultSignatureParametersFactory.setBodyDigestConfig(ApproovDefaultMessageSigning.DIGEST_SHA256, required: false)
        } catch {
            // ApproovDefaultMessageSigning.DIGEST_SHA256 is a supported body digest algorithm - will never throw
            ApproovService.log(.error, "ApproovDefaultMessageSigning - generateDefaultSignatureParametersFactory: Failed to set default body digest algorithm")
        }
        return defaultSignatureParametersFactory
    }
}

/**
 * Factory class for creating pre-request `SignatureParameters` with configurable settings.
 * Each request passed to the factory builds a new `SignatureParameters` instance based on
 * the configured settings and specific for the request.
 */
public class SignatureParametersFactory {
    private var baseParameters: SignatureParameters?
    private var bodyDigestAlgorithm: String?
    private var bodyDigestRequired: Bool = false
    private var useInstallMessageSigning: Bool = true
    private var useAccountMessageSigning: Bool = false
    private var addCreated: Bool = false
    private var expiresLifetime: Int64 = 0
    private var addApproovTokenHeader: Bool = false
    private var addApproovTraceIDHeader: Bool = false
    private var optionalHeaders: [String] = []
    private var algorithmOverrideForTesting: String?

    /**
     * Sets the base parameters for the factory.
     *
     * - Parameter baseParameters: The base parameters to set.
     * - Returns: The current instance for method chaining.
     */
    public func setBaseParameters(_ baseParameters: SignatureParameters) -> SignatureParametersFactory {
        self.baseParameters = baseParameters
        return self
    }

    /**
     * Configures the body digest settings for the factory.
     *
     * - Parameters:
     *   - bodyDigestAlgorithm: The digest algorithm to use, or `nil` to disable.
     *   - required: Whether the body digest is required.
     * - Returns: The current instance for method chaining.
     * - Throws: An error if an unsupported algorithm is specified.
     */
    public func setBodyDigestConfig(_ bodyDigestAlgorithm: String?, required: Bool) throws -> SignatureParametersFactory {
        if let algorithm = bodyDigestAlgorithm {
            guard algorithm == ApproovDefaultMessageSigning.DIGEST_SHA256 ||
                  algorithm == ApproovDefaultMessageSigning.DIGEST_SHA512 else {
                throw ApproovError.permanentError(message: "Unsupported body digest algorithm: \(algorithm)")
            }
            self.bodyDigestAlgorithm = algorithm
            self.bodyDigestRequired = required
        } else {
            self.bodyDigestRequired = false
        }
        return self
    }

    /**
     * Configures the factory to use device message signing.
     *
     * - Returns: The current instance for method chaining.
     */
    public func setUseInstallMessageSigning() -> SignatureParametersFactory {
        self.useInstallMessageSigning = true
        self.useAccountMessageSigning = false
        return self
    }

    /**
     * Configures the factory to use account message signing.
     *
     * - Returns: The current instance for method chaining.
     */
    public func setUseAccountMessageSigning() -> SignatureParametersFactory {
        self.useInstallMessageSigning = false
        self.useAccountMessageSigning = true
        return self
    }

    /**
     * Configures the factory to produce both the install and the account message signature, as two
     * members of the same Signature and Signature-Input headers over the same components, so that a
     * device without secure hardware still produces a signature the backend can verify.
     *
     * - Returns: The current instance for method chaining.
     */
    public func setUseInstallAndAccountMessageSigning() -> SignatureParametersFactory {
        self.useInstallMessageSigning = true
        self.useAccountMessageSigning = true
        return self
    }

    // the algorithms of the signatures to produce, install first
    func signatureAlgorithms() -> [String] {
        if let algorithm = algorithmOverrideForTesting {
            return [algorithm]
        }
        var algorithms: [String] = []
        if useInstallMessageSigning {
            algorithms.append(ApproovDefaultMessageSigning.ALG_ES256)
        }
        if useAccountMessageSigning {
            algorithms.append(ApproovDefaultMessageSigning.ALG_HS256)
        }
        return algorithms
    }

    func setAlgorithmOverrideForTesting(_ algorithm: String?) -> SignatureParametersFactory {
        self.algorithmOverrideForTesting = algorithm
        return self
    }

    /**
     * Sets whether the "created" field should be added to the signature parameters.
     *
     * - Parameter addCreated: Whether to add the "created" field.
     * - Returns: The current instance for method chaining.
     */
    public func setAddCreated(_ addCreated: Bool) -> SignatureParametersFactory {
        self.addCreated = addCreated
        return self
    }

    /**
     * Sets the expiration lifetime for the signature parameters.
     *
     * - Parameter expiresLifetime: The expiration lifetime in seconds. If <=0, no expiration is added.
     * - Returns: The current instance for method chaining.
     */
    public func setExpiresLifetime(_ expiresLifetime: Int64) -> SignatureParametersFactory {
        self.expiresLifetime = expiresLifetime
        return self
    }

    /**
     * Sets whether the Approov token header should be added to the signature parameters.
     *
     * - Parameter addApproovTokenHeader: Whether to add the Approov token header.
     * - Returns: The current instance for method chaining.
     */
    public func setAddApproovTokenHeader(_ addApproovTokenHeader: Bool) -> SignatureParametersFactory {
        self.addApproovTokenHeader = addApproovTokenHeader
        return self
    }

    /**
     * Sets whether the Approov TraceID header should be added to the signature parameters.
     *
     * - Parameter addApproovTraceIDHeader: Whether to add the Approov TraceID header.
     * - Returns: The current instance for method chaining.
     */
    public func setAddApproovTraceIDHeader(_ addApproovTraceIDHeader: Bool) -> SignatureParametersFactory {
        self.addApproovTraceIDHeader = addApproovTraceIDHeader
        return self
    }

    /**
     * Adds optional headers to the signature parameters.
     *
     * - Parameter headers: The headers to add.
     * - Returns: The current instance for method chaining.
     */
    public func addOptionalHeaders(_ headers: [String]) -> SignatureParametersFactory {
        self.optionalHeaders.append(contentsOf: headers)
        return self
    }

    /**
     * Builds the signature parameters for a given request.
     *
     * - Parameters:
     *   - provider: The component provider for the request.
     *   - changes: The request mutations to apply.
     * - Returns: The generated `SignatureParameters`.
     * - Throws: An error if required parameters cannot be generated.
     */
    func buildSignatureParameters(provider: ApproovURLSessionComponentProvider, changes: ApproovRequestMutations) throws -> SignatureParameters {
        var requestParameters: SignatureParameters
        if baseParameters == nil {
            requestParameters = SignatureParameters()
        } else {
            requestParameters = SignatureParameters(base: baseParameters!) // Safe to unwrap, cannot be nil
        }
        // the algorithm is left unset, so that one signature per configured algorithm is produced over
        // these same parameters

        if addCreated || expiresLifetime > 0 {
            // the times follow the Approov servers' clock, so a wrong device clock does not matter
            let currentTime = ApproovService.serverAdjustedTimeMS() / 1000
            if addCreated {
                requestParameters.setCreated(currentTime)
            }
            if expiresLifetime > 0 {
                requestParameters.setExpires(currentTime + expiresLifetime)
            }
        }

        if addApproovTokenHeader, let tokenHeaderKey = changes.getTokenHeaderKey() {
            requestParameters.addComponentIdentifier(tokenHeaderKey)
        }

        if addApproovTraceIDHeader, let traceIDHeaderKey = changes.getTraceIDHeaderKey() {
            requestParameters.addComponentIdentifier(traceIDHeaderKey)
        }

        for headerName in optionalHeaders {
            if provider.hasField(name: headerName) {
                requestParameters.addComponentIdentifier(headerName)
            }
        }

        if bodyDigestAlgorithm != nil {
            let bodyDigestCreated = try generateBodyDigest(provider: provider, requestParameters: requestParameters)
            if !bodyDigestCreated && bodyDigestRequired {
                throw ApproovRequestPathError.configuration("Failed to create required body digest")
            }
        }

        return requestParameters
    }

    /**
     * Generates a body digest for the request if possible.
     *
     * Warning: This method updates the provider's request with the generated body digest in the header "Content-Digest".
     *
     * - Parameters:
     *   - provider: The component provider for the request.
     *   - requestParameters: The signature parameters to update.
     * - Returns: `true` if the body digest was successfully generated, `false` otherwise.
     */
    private func generateBodyDigest(provider: ApproovURLSessionComponentProvider, requestParameters: SignatureParameters) throws -> Bool {
        var request = provider.getRequest()

        guard let body = SignatureParametersFactory.getHTTPBody(request) else {
            // If there is no body, we can't generate a digest
            return false
        }

        // If no body digest algorithm has been set, we don't generate a digest
        guard let bodyDigestAlg = bodyDigestAlgorithm else {
            return false
        }

        // Generate the digest
        let digest: Data
        switch bodyDigestAlg {
        case ApproovDefaultMessageSigning.DIGEST_SHA256:
            digest = ApproovDefaultMessageSigning.sha256(data: body)
        case ApproovDefaultMessageSigning.DIGEST_SHA512:
            digest = SignatureParametersFactory.sha512(data: body)
        default:
            throw ApproovError.permanentError(message: "Unsupported body digest algorithm: \(bodyDigestAlg)")
        }

        // Add the digest header to the request
        do {
            guard let digestHeader = try SFV.serializeDictionary(key: bodyDigestAlg, data: digest) else {
                throw ApproovError.permanentError(message: "Failed to serialize Content-Digest header")
            }
            request.setValue(digestHeader, forHTTPHeaderField: "Content-Digest")
            provider.setRequest(request)
        } catch let error {
            throw ApproovError.permanentError(message: "Failed to serialize Content-Digest header: \(error)")
        }
        requestParameters.addComponentIdentifier("Content-Digest")
        return true
    }

    /**
     * Gets the HTTP body from the request, either from httpBody or httpBodyStream.
     * 
     * @param request is the URLRequest to extract the body from.
     * @return the HTTP body as Data, or nil if not available.
     */
    private static func getHTTPBody(_ request: URLRequest) -> Data? {
        if let body = request.httpBody {
            return body
        } else if request.httpBodyStream != nil {
            // httpBodyStream is a one-shot stream; consuming it here would exhaust it
            // before the request body is sent. Return nil to skip digesting
            // stream bodies gracefully rather than silently corrupting the upload.
            return nil
        }
        // No body present: return nil so no Content-Digest is added.
        return nil
    }

    /**
     * SHA512 of given input bytes.
     *
     * @param data is the input data
     * @return the hash data
     */
    private static func sha512(data: Data) -> Data {
        var hash = [UInt8](repeating: 0,  count: Int(CC_SHA512_DIGEST_LENGTH))
        data.withUnsafeBytes {
            _ = CC_SHA512($0.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
    }
}

/**
 * ApproovURLSessionComponentProvider implements the ComponentProvider protocol for URLSession requests.
 */
class ApproovURLSessionComponentProvider: ComponentProvider {

    private var request: URLRequest

    init(request: URLRequest) {
        self.request = request
    }

    public func getRequest() -> URLRequest {
        return request
    }

    public func setRequest(_ newRequest: URLRequest) {
        self.request = newRequest
    }

    public func getMethod() -> String {
        return request.httpMethod ?? "GET"
    }

    // @authority: the host in lower case, with the port unless it is the scheme's default
    public func getAuthority() -> String {
        guard let url = request.url, let host = url.host else {
            return ""
        }
        let scheme = url.scheme?.lowercased()
        if let port = url.port, !((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) {
            return "\(host.lowercased()):\(port)"
        }
        return host.lowercased()
    }

    public func getScheme() -> String {
        return request.url?.scheme ?? "http"
    }

    // @target-uri: the URL exactly as it is sent, which never carries the fragment or the userinfo. An explicit
    // default port stays, because URLSession sends it in the Host header and the backend rebuilds the value from that.
    // An empty path is sent as "/", so it is signed as "/" too.
    public func getTargetUri() -> String {
        let url = request.url?.absoluteString ?? ""
        let target = Self.removeUserinfo(url.firstIndex(of: "#").map { String(url[..<$0]) } ?? url)
        guard hasEmptyPath() else {
            return target
        }
        // the target is scheme://authority[?query], and an authority never holds a "?"
        guard let query = target.firstIndex(of: "?") else {
            return target + "/"
        }
        return String(target[..<query]) + "/" + String(target[query...])
    }

    // removes the userinfo, which is everything up to and including the last "@" in the authority. An "@" in
    // the path or query stays. The URL must have no fragment.
    private static func removeUserinfo(_ url: String) -> String {
        guard let separator = url.range(of: "://") else {
            return url
        }
        let authorityEnd = url[separator.upperBound...].firstIndex(where: { $0 == "/" || $0 == "?" }) ?? url.endIndex
        guard let at = url[separator.upperBound..<authorityEnd].lastIndex(of: "@") else {
            return url
        }
        return String(url[..<separator.upperBound]) + String(url[url.index(after: at)...])
    }

    public func getRequestTarget() -> String {
        let query = getPercentEncodedQuery()
        return query.isEmpty ? getPath() : "\(getPath())?\(query)"
    }

    // @path and @query: as written in the URL, never percent-decoded. An empty path is "/", as RFC 9421
    // section 2.2.6 says and as URLSession sends it.
    public func getPath() -> String {
        if hasEmptyPath() {
            return "/"
        }
        return request.url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.percentEncodedPath } ?? ""
    }

    // true if the URL has a host and no path, such as https://api.example.com?a=1
    private func hasEmptyPath() -> Bool {
        guard let url = request.url, let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = components.host, !host.isEmpty else {
            return false
        }
        return components.percentEncodedPath.isEmpty
    }

    // RFC 9421 section 2.2.7: "?" followed by the query, or "?" alone if the request has no query
    public func getQuery() -> String {
        return "?" + getPercentEncodedQuery()
    }

    private func getPercentEncodedQuery() -> String {
        return request.url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.percentEncodedQuery } ?? ""
    }

    public func getQueryParam(name: String) -> String? {
        guard let url = request.url,
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let queryItems = components.queryItems else {
            return nil
        }
        let values = queryItems.filter { $0.name == name }.compactMap { $0.value }
        if values.count > 1 {
            // From Section 2.2.8 of the spec: If a parameter name occurs multiple times in a request, the named query
            // parameter MUST NOT be included.
            // If multiple parameters are common within an application, it is RECOMMENDED to sign the entire query
            // string using the @query component identifier defined in Section 2.2.7.
            // To indicate that a query param must not be included, we return nil.
            return nil
        }
        return values.first
    }

    public func hasField(name: String) -> Bool {
        return request.value(forHTTPHeaderField: name) != nil
    }

    public func getField(name: String) -> String? {
        guard let value = request.value(forHTTPHeaderField: name) else {
            return nil
        }
        return ApproovURLSessionComponentProvider.combineFieldValues(fields: [value])
    }

    public func hasBody() -> Bool {
        return request.httpBody != nil || request.httpBodyStream != nil
    }
}


// The deprecated processedRequest above satisfies ApproovInterceptorExtensions.
extension ApproovDefaultMessageSigning: ApproovInterceptorExtensions {}
