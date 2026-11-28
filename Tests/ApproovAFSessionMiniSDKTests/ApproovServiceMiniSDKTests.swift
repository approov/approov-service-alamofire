import XCTest
import Foundation
import CryptoKit
@testable import ApproovAFSession
import Approov
import MiniSDKTestSupport

/// Integration tests for the ApproovService core of the Alamofire service layer.
///
/// Tests are grouped by area: initialization, request processing, mutators, message signing,
/// secure strings and version telemetry. The Alamofire interceptor protects a request through
/// updateRequestWithApproov, so the tests check the request that call returns.
final class ApproovServiceMiniSDKTests: XCTestCase {
    private let validInitialConfig = testAccountID

    override func setUpWithError() throws {
        try super.setUpWithError()
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try initializeService(comment: nil)
    }

    override func tearDown() {
        ApproovService.setServiceMutator(nil)
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        super.tearDown()
    }

    // MARK: - Initialization

    /// Re-initialize with the same config string should not fail.
    /// Re-initialize with a different config string should fail with an exception.
    func testInitializeIgnoresSameConfigAndRejectsDifferentConfig() throws {
        XCTAssertNoThrow(try ApproovService.initialize(config: validInitialConfig, comment: nil))

        let differentConfig = "#test-account-other#mAxOF0ekJUOC36J5XWmVmVipOcUoEdMjhPSp2FVtyTo="
        XCTAssertThrowsError(try ApproovService.initialize(config: differentConfig, comment: nil)) { error in
            guard case let ApproovError.initializationError(message) = error else {
                return XCTFail("Expected initializationError, got \(error)")
            }
            XCTAssertTrue(message.contains("Approov SDK already initialized with a different configuration"),
                          "Unexpected message: \(message)")
        }
    }

    /// Initializing with an empty config should keep the service layer initialized
    /// while forwarding requests without Approov mutations.
    func testInitializeWithEmptyConfigForwardsPlainRequests() throws {
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        let domainsJSON = "\"protectedDomains\": [\"\(targetHost)\"]"
        MiniSDKAttesterProxyController.loadScenarioJSON(scenarioJSON(caseName: uniqueCaseName(prefix: "target-host"), body: domainsJSON))
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try ApproovService.initialize(config: "", comment: nil)

        XCTAssertTrue(ApproovService.isInitialized())

        let request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        let response = update(request)

        XCTAssertEqual(response.decision, .ShouldIgnore)
        XCTAssertEqual(response.request, request)
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
    }

    /// Initializing first with an empty config should allow a later valid config
    /// to enable Approov protection at runtime.
    func testInitializeWithEmptyConfigCanLaterEnableApproov() throws {
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        let domainsJSON = "\"protectedDomains\": [\"\(targetHost)\"]"
        MiniSDKAttesterProxyController.loadScenarioJSON(scenarioJSON(caseName: uniqueCaseName(prefix: "target-host"), body: domainsJSON))
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try ApproovService.initialize(config: "", comment: nil)

        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertFalse(ApproovService.isApproovEnabled())

        let plainResponse = update(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))
        XCTAssertEqual(plainResponse.decision, .ShouldIgnore)
        XCTAssertNil(plainResponse.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(plainResponse.request.value(forHTTPHeaderField: "Approov-TraceID"))

        try ApproovService.initialize(config: validInitialConfig, comment: nil)

        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertTrue(ApproovService.isApproovEnabled())

        let protectedResponse = update(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))
        XCTAssertEqual(protectedResponse.decision, .ShouldProceed, String(describing: protectedResponse.error))
        XCTAssertNotNil(protectedResponse.request.value(forHTTPHeaderField: "Approov-Token"))
    }

    /// If another service layer has already initialized the native SDK with the
    /// same config, this service layer should still initialize successfully when
    /// it is unaware of that earlier initialization.
    func testInitializeSucceedsWhenNativeSdkAlreadyInitializedWithSameConfig() throws {
        ApproovService.resetForTesting()

        XCTAssertNoThrow(try ApproovService.initialize(config: validInitialConfig, comment: nil))
        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertTrue(ApproovService.isApproovEnabled())
    }

    /// If another service layer has already initialized the native SDK with a
    /// different config, this service layer should surface the native error rather
    /// than silently accepting it.
    func testInitializeRejectsWhenNativeSdkAlreadyInitializedWithDifferentConfig() throws {
        ApproovService.resetForTesting()
        let differentConfig = "#test-account-other#mAxOF0ekJUOC36J5XWmVmVipOcUoEdMjhPSp2FVtyTo="

        XCTAssertThrowsError(try ApproovService.initialize(config: differentConfig, comment: nil)) { error in
            guard case let ApproovError.initializationError(message) = error else {
                return XCTFail("Expected initializationError, got \(error)")
            }
            XCTAssertEqual(message, "Error initializing Approov SDK: Approov SDK already initialized with a different configuration")
        }

        XCTAssertFalse(ApproovService.isInitialized())
        XCTAssertFalse(ApproovService.isApproovEnabled())
    }

    // MARK: - Request Processing & Token Behaviors

    /// A call to precheck() should trigger a secure string fetch and evaluate
    /// UNKNOWN_KEY as a success path.
    func testPrecheckTreatsUnknownKeyAsSuccess() throws {
        XCTAssertNoThrow(try ApproovService.precheck())
    }

    /// Verifies the Mini SDK returns a stable device ID for the test environment.
    func testGetDeviceIDReturnsMiniSDKDeviceID() {
        XCTAssertEqual(ApproovService.getDeviceID(), "daIvmEWBA2gvZny7a/RC/w==")
    }

    /// A protected request is processed and modified by the service layer.
    /// The token's `pay` claim should contain the SHA256 hash of the binding header value.
    /// Also tests header and query parameter substitution.
    func testUpdateRequestAddsTokenTraceBindingHashAndSubstitutions() throws {
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        try resetAndInitialize(
            scenarioJSON: scenarioJSON(
                caseName: uniqueCaseName(prefix: "substitutions"),
                body: """
                "protectedDomains": ["\(targetHost)"],
                "initialSecureStrings": {
                  "header-key": "header-secret",
                  "query-key": "query-secret"
                }
                """
            )
        )

        ApproovService.setBindingHeader(header: "Authorization")
        ApproovService.addSubstitutionHeader(header: "Api-Key", prefix: nil)
        ApproovService.addSubstitutionQueryParam(key: "api_key")

        var request = URLRequest(url: try XCTUnwrap(URL(string: "\(targetURLString)?api_key=query-key")))
        request.setValue("Bearer oauth-token", forHTTPHeaderField: "Authorization")
        request.setValue("header-key", forHTTPHeaderField: "Api-Key")

        let response = update(request)
        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))

        let token = try XCTUnwrap(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertFalse(token.isEmpty)
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
        XCTAssertEqual(response.request.value(forHTTPHeaderField: "Api-Key"), "header-secret")
        XCTAssertEqual(response.request.value(forHTTPHeaderField: "Authorization"), "Bearer oauth-token")

        let updatedURL = try XCTUnwrap(response.request.url?.absoluteString)
        XCTAssertTrue(updatedURL.contains("api_key=query-secret"))

        let payload = try XCTUnwrap(decodeJWTBody(token))
        XCTAssertEqual(payload["pay"] as? String, sha256Base64("Bearer oauth-token"))
    }

    /// The public updateRequestWithApproov(_:) applies the token, substitutions, the binding hash and
    /// message signing in one call, as the Alamofire interceptor does.
    func testPublicUpdateRequestAddsTokenSubstitutionsBindingHashAndSignatureHeaders() throws {
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        try resetAndInitialize(
            scenarioJSON: scenarioJSON(
                caseName: uniqueCaseName(prefix: "public-update"),
                body: """
                "protectedDomains": ["\(targetHost)"],
                "initialSecureStrings": {
                  "header-key": "header-secret",
                  "query-key": "query-secret"
                }
                """
            )
        )

        ApproovService.setBindingHeader(header: "Authorization")
        ApproovService.addSubstitutionHeader(header: "Api-Key", prefix: nil)
        ApproovService.addSubstitutionQueryParam(key: "api_key")
        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseAccountMessageSigning()
        ApproovService.setServiceMutator(ApproovDefaultMessageSigning().setDefaultFactory(factory))

        var request = URLRequest(url: try XCTUnwrap(URL(string: "\(targetURLString)?api_key=query-key")))
        request.httpMethod = "GET"
        request.setValue("Bearer oauth-token", forHTTPHeaderField: "Authorization")
        request.setValue("header-key", forHTTPHeaderField: "Api-Key")

        let response = ApproovService.updateRequestWithApproov(request)
        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        let signedRequest = response.request

        XCTAssertTrue(try XCTUnwrap(signedRequest.url?.absoluteString).contains("api_key=query-secret"))
        XCTAssertEqual(signedRequest.value(forHTTPHeaderField: "Authorization"), "Bearer oauth-token")
        XCTAssertEqual(signedRequest.value(forHTTPHeaderField: "Api-Key"), "header-secret")
        let token = try XCTUnwrap(signedRequest.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertFalse(token.isEmpty)
        XCTAssertNotNil(signedRequest.value(forHTTPHeaderField: "Approov-TraceID"))
        XCTAssertTrue(try XCTUnwrap(signedRequest.value(forHTTPHeaderField: "Signature-Input")).hasPrefix("account="))
        XCTAssertTrue(try XCTUnwrap(signedRequest.value(forHTTPHeaderField: "Signature")).hasPrefix("account="))

        let payload = try XCTUnwrap(decodeJWTBody(token))
        XCTAssertEqual(payload["pay"] as? String, sha256Base64("Bearer oauth-token"))
    }

    /// A request for a host that is not added to Approov goes out unchanged.
    func testUpdateRequestLeavesAnUnprotectedRequestUnchanged() throws {
        try resetAndInitializeWithTargetHost()

        var request = URLRequest(url: try XCTUnwrap(URL(string: unprotectedURLString)))
        request.setValue("original", forHTTPHeaderField: "X-Test")

        let response = ApproovService.updateRequestWithApproov(request)

        XCTAssertNotEqual(response.decision, .ShouldFail, String(describing: response.error))
        XCTAssertNotEqual(response.decision, .ShouldRetry, String(describing: response.error))
        XCTAssertEqual(response.request.url, request.url)
        XCTAssertEqual(response.request.allHTTPHeaderFields, request.allHTTPHeaderFields)
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
    }

    /// Verifies that a protected request receives a signed token with expected
    /// standard claims (ip, did, mskid, arc, exp).
    func testFetchTokenReturnsSignedTokenWithExpectedClaims() throws {
        try resetAndInitializeWithTargetHost()
        let token = try ApproovService.fetchToken(url: targetURLString)
        let payload = try XCTUnwrap(decodeJWTBody(token))

        XCTAssertEqual(payload["ip"] as? String, "81.149.55.236")
        XCTAssertEqual(payload["did"] as? String, "daIvmEWBA2gvZny7a/RC/w==")
        XCTAssertEqual(payload["mskid"] as? String, "j3AWy6")
        XCTAssertEqual(payload["arc"] as? String, "IXPSB7TRK26LXE3M")
        XCTAssertNotNil(payload["exp"] as? NSNumber)
    }

    /// When the Approov service is unavailable (NO_APPROOV_SERVICE), the request
    /// proceeds with an empty token header and the trace ID, as evidence that Approov
    /// processing occurred (3.7.0; 3.5.x sent neither).
    func testUpdateRequestNoApproovServiceProceedsWithAnEmptyToken() throws {
        try resetAndInitializeWithTargetHost()
        setDirective(
            """
            {
              "operation": "fetchApproovToken",
              "response": {
                "status": "NO_APPROOV_SERVICE"
              }
            }
            """
        )

        let response = update(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))

        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        XCTAssertEqual(response.request.value(forHTTPHeaderField: "Approov-Token"), "")
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
    }

    /// An excluded URL (using regular expression checks) should not be processed
    /// by the service layer.
    func testUpdateRequestCanIgnoreExcludedURL() throws {
        let exclusionStr = "^.*excluded.*$"
        ApproovService.addExclusionURLRegex(urlRegex: exclusionStr)

        let request = URLRequest(url: try XCTUnwrap(URL(string: "\(targetURLString)/excluded")))
        let response = update(request)

        XCTAssertEqual(response.decision, .ShouldIgnore)
        XCTAssertEqual(response.request, request)
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
    }

    /// NO_NETWORK from a direct fetchToken call is a networkingError.
    func testFetchTokenThrowsNetworkingErrorForNoNetwork() throws {
        try resetAndInitializeWithTargetHost()
        setDirective(
            """
            {
              "operation": "fetchApproovToken",
              "response": {
                "status": "NO_NETWORK"
              }
            }
            """
        )

        XCTAssertThrowsError(try ApproovService.fetchToken(url: targetURLString)) { error in
            guard case let ApproovError.networkingError(message) = error else {
                return XCTFail("Expected networkingError, got \(error)")
            }
            XCTAssertEqual(message, "fetchToken network error: NO_NETWORK")
        }
    }

    /// A retryable token fetch failure in the request path is a ShouldRetry decision with a
    /// networkingError.
    func testUpdateRequestRetryDecisionIsANetworkingError() throws {
        try resetAndInitializeWithTargetHost()
        setDirective(
            """
            {
              "operation": "fetchApproovToken",
              "response": {
                "status": "NO_NETWORK"
              }
            }
            """
        )

        let response = ApproovService.updateRequestWithApproov(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))

        XCTAssertEqual(response.decision, .ShouldRetry)
        guard case let ApproovError.networkingError(message)? = response.error as? ApproovError else {
            return XCTFail("Expected networkingError, got \(String(describing: response.error))")
        }
        XCTAssertTrue(message.contains("NO_NETWORK"), "Unexpected message: \(message)")
    }

    /// A fail-closed token fetch failure in the request path is a ShouldFail decision with a
    /// permanentError.
    func testUpdateRequestFailDecisionIsAPermanentError() throws {
        try resetAndInitializeWithTargetHost()
        setDirective(
            """
            {
              "operation": "fetchApproovToken",
              "response": {
                "status": "REJECTED"
              }
            }
            """
        )

        let response = ApproovService.updateRequestWithApproov(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))

        XCTAssertEqual(response.decision, .ShouldFail)
        guard case let ApproovError.permanentError(message)? = response.error as? ApproovError else {
            return XCTFail("Expected permanentError, got \(String(describing: response.error))")
        }
        XCTAssertTrue(message.contains("REJECTED"), "Unexpected message: \(message)")
    }

    // MARK: - Service Mutators & Decision Overrides

    struct ProceedOnFailureTestMutator: ApproovServiceMutator {
        func handleInterceptorFetchTokenResult(_ approovResults: ApproovTokenFetchResult, url: String) throws -> Bool {
            return false // proceed without throwing
        }
    }

    /// Overriding the default fail-closed behavior for MITM_DETECTED via a custom
    /// ApproovServiceMutator allows the request to proceed without a token.
    func testServiceMutatorOverridesFailClosedBehavior() throws {
        try resetAndInitializeWithTargetHost()

        // MITM_DETECTED normally gives a networkingError
        setDirective(
            """
            {
              "operation": "fetchApproovToken",
              "response": {
                "status": "MITM_DETECTED"
              }
            }
            """
        )

        ApproovService.setServiceMutator(ProceedOnFailureTestMutator())

        let response = update(URLRequest(url: try XCTUnwrap(URL(string: targetURLString))))

        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
    }

    // MARK: - Message Signing

    /// Install message signing generates signature headers (install=...) only once per request.
    /// Unprotected requests receive no signature headers.
    func testUpdateRequestInstallMessageSigningAddsSignatureHeaders() throws {
        try resetAndInitializeWithTargetHost()

        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        let protected = update(request).request

        XCTAssertNotNil(protected.value(forHTTPHeaderField: "Approov-Token"))
        let signatureInput = try XCTUnwrap(protected.value(forHTTPHeaderField: "Signature-Input"))
        XCTAssertTrue(signatureInput.hasPrefix("install="))
        XCTAssertEqual(signatureInput.components(separatedBy: "install=").count, 2, "Should contain exactly one install signature input")
        XCTAssertFalse(signatureInput.contains("account="))

        let signature = try XCTUnwrap(protected.value(forHTTPHeaderField: "Signature"))
        XCTAssertTrue(signature.hasPrefix("install="))
        XCTAssertEqual(signature.components(separatedBy: "install=").count, 2, "Should contain exactly one install signature")
        XCTAssertFalse(signature.contains("account="))

        var unprotectedRequest = URLRequest(url: try XCTUnwrap(URL(string: unprotectedURLString)))
        unprotectedRequest.httpMethod = "GET"
        let unprotected = update(unprotectedRequest).request

        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Signature-Input"))
    }

    /// Account message signing produces the expected signature headers (account=...).
    func testUpdateRequestAccountMessageSigningAddsSignatureHeaders() throws {
        try resetAndInitializeWithTargetHost()

        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseAccountMessageSigning()
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        let protected = update(request).request

        XCTAssertNotNil(protected.value(forHTTPHeaderField: "Approov-Token"))
        let signatureInput = try XCTUnwrap(protected.value(forHTTPHeaderField: "Signature-Input"))
        XCTAssertTrue(signatureInput.hasPrefix("account="))
        XCTAssertEqual(signatureInput.components(separatedBy: "account=").count, 2, "Should contain exactly one account signature input")
        XCTAssertFalse(signatureInput.contains("install="))

        let signature = try XCTUnwrap(protected.value(forHTTPHeaderField: "Signature"))
        XCTAssertTrue(signature.hasPrefix("account="))
        XCTAssertEqual(signature.components(separatedBy: "account=").count, 2, "Should contain exactly one account signature")
        XCTAssertFalse(signature.contains("install="))

        var unprotectedRequest = URLRequest(url: try XCTUnwrap(URL(string: unprotectedURLString)))
        unprotectedRequest.httpMethod = "GET"
        let unprotected = update(unprotectedRequest).request

        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(unprotected.value(forHTTPHeaderField: "Signature-Input"))
    }

    /// Install message signature fails if key pair generation fails; no signature
    /// headers are added to the request, but the request proceeds with a token.
    func testInstallMessageSigningFailsGracefullyIfKeyGenerationFails() throws {
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        let domainsJSON = "\"protectedDomains\": [\"\(targetHost)\"]"
        try resetAndInitialize(
            scenarioJSON: scenarioJSON(
                caseName: uniqueCaseName(prefix: "no-install-key"),
                body: domainsJSON
            ),
            comment: "options:no-install-key"
        )

        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        let response = update(request)

        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature-Input"))
    }

    /// An invalid base64 account message signing result should not abort the
    /// request. The request should proceed unsigned with earlier Approov
    /// mutations intact.
    func testAccountMessageSigningInvalidBase64FailsOpen() throws {
        try resetAndInitializeWithTargetHost()

        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseAccountMessageSigning()
        let signer = ApproovDefaultMessageSigning()
            .setAccountMessageSignatureProviderForTesting { _ in "not-base64" }
            .setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        let response = update(request)

        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature-Input"))
    }

    /// A fail-open must emit no signing headers, including ones the caller had already set, so that a
    /// stale Signature is never sent with a token and body it does not authenticate.
    func testFailOpenStripsStaleSignatureHeadersSuppliedByTheCaller() throws {
        try resetAndInitializeWithTargetHost()
        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
        let signer = ApproovDefaultMessageSigning()
            .setInstallMessageSignatureProviderForTesting { _ in Data([0x31, 0x00]).base64EncodedString() }
            .setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        request.setValue("install=:c3RhbGU=:", forHTTPHeaderField: "Signature")
        request.setValue("install=(\"@method\")", forHTTPHeaderField: "Signature-Input")
        request.setValue("sha-256=:c3RhbGU=:", forHTTPHeaderField: "Signature-Base-Digest")
        let sent = update(request).request

        XCTAssertNotNil(sent.value(forHTTPHeaderField: "Approov-Token"), "the token must survive a fail-open")
        XCTAssertNil(sent.value(forHTTPHeaderField: "Signature"), "a stale Signature survived the fail-open")
        XCTAssertNil(sent.value(forHTTPHeaderField: "Signature-Input"), "a stale Signature-Input survived the fail-open")
        XCTAssertNil(sent.value(forHTTPHeaderField: "Signature-Base-Digest"), "a stale Signature-Base-Digest survived the fail-open")
    }

    /// The body-digest case needs a body: the digest is added before the fail-open paths run, so a
    /// body-less fixture cannot catch a Content-Digest left behind with no signature covering it.
    func testFailOpenStripsTheBodyDigestItAlreadyAdded() throws {
        try resetAndInitializeWithTargetHost()
        let factory = try ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
            .setBodyDigestConfig("sha-256", required: false)
        let signer = ApproovDefaultMessageSigning()
            .setInstallMessageSignatureProviderForTesting { _ in Data([0x31, 0x00]).base64EncodedString() }
            .setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data("{\"check\":\"fail-open-digest\"}".utf8)
        let sent = update(request).request

        XCTAssertNotNil(sent.value(forHTTPHeaderField: "Approov-Token"), "the token must survive a fail-open")
        XCTAssertNil(sent.value(forHTTPHeaderField: "Signature"), "a signature was sent despite the fail-open")
        XCTAssertNil(sent.value(forHTTPHeaderField: "Content-Digest"),
                     "a body digest was sent with no signature covering it")
    }

    /// A stale value on a header that must appear exactly once has to be replaced, not appended to.
    /// An appended value such as "install=:old:, install=:new:" is rejected by RFC 9421 verifiers.
    func testSigningHeadersReplaceAStaleValueRatherThanAppending() throws {
        try resetAndInitializeWithTargetHost()
        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
        ApproovService.setServiceMutator(ApproovDefaultMessageSigning().setDefaultFactory(factory))

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        request.setValue("install=:c3RhbGU=:", forHTTPHeaderField: "Signature")
        request.setValue("install=(\"@method\")", forHTTPHeaderField: "Signature-Input")
        let sent = update(request).request

        for field in ["Signature", "Signature-Input"] {
            let value = try XCTUnwrap(sent.value(forHTTPHeaderField: field), "\(field) missing; signing did not run")
            let members = value.components(separatedBy: "install=").count - 1
            XCTAssertEqual(members, 1, "\(field) carries \(members) dictionary members: \(value)")
            XCTAssertFalse(value.contains("c3RhbGU="), "\(field) still carries the stale value: \(value)")
        }
    }

    /// A host where Approov signing is not configured. The application's own Content-Digest
    /// must survive; it is not the layer's to delete.
    func testApplicationContentDigestSurvivesWhenSigningNotConfigured() throws {
        try resetAndInitializeWithTargetHost()
        ApproovService.setServiceMutator(ApproovDefaultMessageSigning())   // no factory configured
        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("sha-256=:YXBwLW93bmVkLWRpZ2VzdA==:", forHTTPHeaderField: "Content-Digest")
        request.httpBody = Data("{\"a\":1}".utf8)
        let sent = update(request).request
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Content-Digest"), "sha-256=:YXBwLW93bmVkLWRpZ2VzdA==:",
                       "the application's own Content-Digest was deleted")
    }

    /// Host resolution must work for any scheme, not just https, and must never return an empty host
    /// for a URL that has one.
    func testHostResolutionAcrossSchemes() throws {
        let cases: [(String, String)] = [
            ("https://example.com/path?q=1", "example.com"),
            ("https://example.com:8443/path", "example.com"),
            ("http://example.com/path", "example.com"),
            ("wss://example.com", "example.com"),
            ("ws://example.com", "example.com"),
            ("example.com", "example.com"),
            ("example.com/path", "example.com"),
        ]
        for (input, expected) in cases {
            let url = try XCTUnwrap(URL(string: input), "could not build a URL from \(input)")
            XCTAssertEqual(ApproovService.hostnameFromURL(url: url), expected,
                           "\(input) resolved to the wrong host")
        }
    }

    /// Malformed and truncated ES256 ASN.1/DER install signatures should throw inside the decoder, be
    /// caught by the fail-open signing policy, and allow the request to proceed unsigned.
    func testInstallMessageSigningMalformedDERFailsOpen() throws {
        let malformedSignatures: [(String, Data)] = [
            ("malformed-der", Data([0x31, 0x00])),
            ("truncated-der", Data([0x30, 0x06, 0x02])),
        ]

        for (signatureMode, signature) in malformedSignatures {
            try resetAndInitializeWithTargetHost()
            let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
                .setUseInstallMessageSigning()
            let signer = ApproovDefaultMessageSigning()
                .setInstallMessageSignatureProviderForTesting { _ in signature.base64EncodedString() }
                .setDefaultFactory(factory)
            ApproovService.setServiceMutator(signer)

            var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
            request.httpMethod = "GET"
            let response = update(request)

            XCTAssertEqual(response.decision, .ShouldProceed, "Failed for \(signatureMode)")
            XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-Token"), "Failed for \(signatureMode)")
            XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"), "Failed for \(signatureMode)")
            XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature"), "Failed for \(signatureMode)")
            XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature-Input"), "Failed for \(signatureMode)")
        }
    }

    /// A signature-base construction failure should not abort the request. The
    /// request should proceed with token and trace headers, but without partial
    /// signature headers.
    func testUpdateRequestMessageSigningFailsOpenWhenSignatureBaseCannotBeBuilt() throws {
        try resetAndInitializeWithTargetHost()

        let baseParameters = SignatureParameters()
        _ = baseParameters.addComponentIdentifier("X-Required-Missing")
        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory(baseParametersOverride: baseParameters)
            .setUseAccountMessageSigning()
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"
        let response = ApproovService.updateRequestWithApproov(request)

        XCTAssertEqual(response.decision, .ShouldProceed, String(describing: response.error))
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-TraceID"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(response.request.value(forHTTPHeaderField: "Signature-Input"))
    }

    /// Required body digest generation is a policy error and must fail closed
    /// when no repeatable body is available.
    func testRequiredBodyDigestFailureFailsClosed() throws {
        try resetAndInitializeWithTargetHost()

        let factory = try ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
            .setBodyDigestConfig(ApproovDefaultMessageSigning.DIGEST_SHA256, required: true)
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "POST"

        let response = ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil)

        XCTAssertEqual(response.decision, .ShouldFail)
        // a configuration error of the app's, the layer's URLError
        guard let message = (response.error as? URLError)?.localizedDescription else {
            return XCTFail("Expected URLError, got \(String(describing: response.error))")
        }
        XCTAssertTrue(message.contains("Failed to create required body digest"), "Unexpected message: \(message)")
        XCTAssertEqual(ApproovService.updateRequestWithApproov(request).decision, .ShouldFail)
    }

    /// Unsupported signing algorithms are developer configuration errors and
    /// must fail closed instead of being swallowed by the fail-open signing
    /// fallback.
    func testUnsupportedSigningAlgorithmFailsClosed() throws {
        try resetAndInitializeWithTargetHost()

        let factory = ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setAlgorithmOverrideForTesting("unsupported")
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
        request.httpMethod = "GET"

        let response = ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil)

        XCTAssertEqual(response.decision, .ShouldFail)
        // a configuration error of the app's, the layer's URLError
        guard let message = (response.error as? URLError)?.localizedDescription else {
            return XCTFail("Expected URLError, got \(String(describing: response.error))")
        }
        XCTAssertTrue(message.contains("Unsupported algorithm identifier"), "Unexpected message: \(message)")
        XCTAssertEqual(ApproovService.updateRequestWithApproov(request).decision, .ShouldFail)
    }

    /// The digest body (Content-Digest) for an install message signature is present
    /// for POST, PUT, and PATCH requests when body digest is configured.
    func testDigestBodyAppendedForPOSTPUTPATCHRequests() throws {
        try resetAndInitializeWithTargetHost()

        let factory = try ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()
            .setUseInstallMessageSigning()
            .setBodyDigestConfig(ApproovDefaultMessageSigning.DIGEST_SHA256, required: true)
        let signer = ApproovDefaultMessageSigning().setDefaultFactory(factory)
        ApproovService.setServiceMutator(signer)

        for method in ["POST", "PUT", "PATCH"] {
            var request = URLRequest(url: try XCTUnwrap(URL(string: targetURLString)))
            request.httpMethod = method
            request.httpBody = Data("{\"test\": 1}".utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")

            let response = update(request)

            XCTAssertEqual(response.decision, .ShouldProceed, "\(method): \(String(describing: response.error))")
            XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Approov-Token"))
            let signatureInput = try XCTUnwrap(response.request.value(forHTTPHeaderField: "Signature-Input"), "Failed on \(method)")
            XCTAssertTrue(signatureInput.contains("content-digest"), "Signature-Input should include content-digest for \(method)")
            XCTAssertNotNil(response.request.value(forHTTPHeaderField: "Content-Digest"), "Content-Digest should be generated for \(method)")
        }
    }

    // MARK: - Secure Strings & Custom JWT

    /// Fetch a secure string using a valid key returns the expected value.
    func testFetchSecureStringReturnsConfiguredValue() throws {
        setDirective(
            """
            {
              "operation": "fetchSecureString",
              "response": {
                "status": "SUCCESS",
                "secureString": "mini-secret"
              }
            }
            """
        )

        let secureString = try ApproovService.fetchSecureString(key: "api-key", newDef: nil)
        XCTAssertEqual(secureString, "mini-secret")
    }

    /// Fetch a secure string using a non-existent key returns nil.
    func testFetchSecureStringReturnsNilForUnknownKey() throws {
        setDirective(
            """
            {
              "operation": "fetchSecureString",
              "response": {
                "status": "UNKNOWN_KEY"
              }
            }
            """
        )

        let secureString = try ApproovService.fetchSecureString(key: "missing-key", newDef: nil)
        XCTAssertNil(secureString)
    }

    /// Fetch a secure string using an empty key throws a permanent error.
    func testFetchSecureStringEmptyKeyRaisesPermanentError() throws {
        XCTAssertThrowsError(try ApproovService.fetchSecureString(key: "", newDef: nil)) { error in
            guard case let ApproovError.permanentError(message) = error else {
                return XCTFail("Expected permanentError, got \(error)")
            }
            XCTAssertTrue(message.contains("BAD_KEY"), "Expected bad key message")
        }
    }

    /// Fetching a Custom JWT should accurately return the marshaled payload as a token.
    func testFetchCustomJWTReturnsSignedJWT() throws {
        let jwt = try XCTUnwrap(ApproovService.fetchCustomJWT(payload: "{\"role\":\"tester\"}"))
        let payload = try XCTUnwrap(decodeJWTBody(jwt))

        XCTAssertEqual(payload["role"] as? String, "tester")
        XCTAssertNil(payload["exp"])
        XCTAssertNil(payload["did"])
    }

    struct CustomPayload: Codable {
        let data: String
    }

    /// Fetching a Custom JWT with an 18KB JSON payload should work correctly.
    func testFetchCustomJWT18KBPayload() throws {
        let largePayload = String(repeating: "A", count: 18 * 1024)
        let payloadStruct = CustomPayload(data: largePayload)

        let jsonData = try JSONEncoder().encode(payloadStruct)
        let json = try XCTUnwrap(String(data: jsonData, encoding: .utf8))

        let jwt = try XCTUnwrap(ApproovService.fetchCustomJWT(payload: json))
        let payloadMap = try XCTUnwrap(decodeJWTBody(jwt))
        XCTAssertEqual(payloadMap["data"] as? String, largePayload)
    }

    /// Fetching a Custom JWT when the feature is disabled throws a permanent error.
    func testFetchCustomJWTDisabledRaisesPermanentError() throws {
        try resetAndInitialize(
            scenarioJSON: scenarioJSON(
                caseName: uniqueCaseName(prefix: "custom-jwt-disabled"),
                body: """
                "customJWTEnabled": false
                """
            )
        )

        XCTAssertThrowsError(try ApproovService.fetchCustomJWT(payload: "{\"role\":\"tester\"}")) { error in
            guard case let ApproovError.permanentError(message) = error else {
                return XCTFail("Expected permanentError, got \(error)")
            }
            XCTAssertEqual(message, "fetchCustomJWT: DISABLED")
        }
    }

    /// Fetching a Custom JWT with a malformatted JSON string throws a permanent error.
    func testFetchCustomJWTBadPayloadRaisesPermanentError() {
        XCTAssertThrowsError(try ApproovService.fetchCustomJWT(payload: "not-json")) { error in
            guard case let ApproovError.permanentError(message) = error else {
                return XCTFail("Expected permanentError, got \(error)")
            }
            XCTAssertEqual(message, "fetchCustomJWT: BAD_PAYLOAD")
        }
    }

    // MARK: - Version Telemetry

    /// Non-empty initialization should report the service layer name together with
    /// a concrete x.y.z version to the native SDK user-property (not a bare,
    /// version-less string). The exact version is stamped per release, so this
    /// asserts the format rather than a fixed value.
    func testProtectedInitializationReportsVersionedUserProperty() throws {
        try resetAndInitializeWithTargetHost()
        let token = try ApproovService.fetchToken(url: targetURLString)
        let payload = try XCTUnwrap(decodeJWTBody(token))

        let userProperty = try XCTUnwrap(payload["user_property"] as? String)
        XCTAssertNotNil(
            userProperty.range(of: #"^approov-service-alamofire/\d+\.\d+\.\d+$"#, options: .regularExpression),
            "Expected a versioned user-property 'approov-service-alamofire/<x.y.z>', got '\(userProperty)'"
        )
    }

    // MARK: - Test Helpers

    private var targetURLString: String {
        guard let url = ProcessInfo.processInfo.environment["TESTING_REPLY_URL"] else {
            fatalError("TESTING_REPLY_URL environment variable is not set")
        }
        return url
    }

    private var unprotectedURLString: String {
        guard let url = ProcessInfo.processInfo.environment["TESTING_REPLY_URL_UNPROTECTED"] else {
            fatalError("TESTING_REPLY_URL_UNPROTECTED environment variable is not set")
        }
        return url
    }

    // the request as the Alamofire interceptor would protect it
    private func update(_ request: URLRequest) -> ApproovUpdateResponse {
        return ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil)
    }

    private func resetAndInitializeWithTargetHost(scenarioBody: String = "") throws {
        let targetHost = try XCTUnwrap(URL(string: targetURLString)?.host)
        let domainsJSON = "\"protectedDomains\": [\"\(targetHost)\"]"
        let fullBody = scenarioBody.isEmpty ? domainsJSON : "\(domainsJSON), \(scenarioBody)"

        try resetAndInitialize(
            scenarioJSON: scenarioJSON(
                caseName: uniqueCaseName(prefix: "target-host"),
                body: fullBody
            )
        )
    }

    private func initializeService(comment: String?) throws {
        try ApproovService.initialize(config: validInitialConfig, comment: comment)
    }

    // resets the SDK and the layer as a new app process would, loads the scenario, then initializes
    private func resetAndInitialize(scenarioJSON: String? = nil, comment: String? = nil) throws {
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        if let scenarioJSON {
            MiniSDKAttesterProxyController.loadScenarioJSON(scenarioJSON)
        }
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try initializeService(comment: comment)
    }

    private func setDirective(_ json: String) {
        MiniSDKAttesterProxyController.setNextAttestationDirectiveJSON(json)
    }

    private func uniqueCaseName(prefix: String) -> String {
        "\(prefix)-\(UUID().uuidString.lowercased())"
    }

    private func scenarioJSON(caseName: String, body: String) -> String {
        """
        {
          "activeCase": "\(caseName)",
          "cases": {
            "\(caseName)": {
              \(body)
            }
          }
        }
        """
    }

    private func decodeJWTBody(_ jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            return nil
        }
        guard let data = base64URLDecode(String(parts[1])),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return object
    }

    private func base64URLDecode(_ value: String) -> Data? {
        var padded = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        padded.append(String(repeating: "=", count: (4 - padded.count % 4) % 4))
        return Data(base64Encoded: padded)
    }

    private func sha256Base64(_ value: String) -> String {
        Data(SHA256.hash(data: Data(value.utf8))).base64EncodedString()
    }
}
