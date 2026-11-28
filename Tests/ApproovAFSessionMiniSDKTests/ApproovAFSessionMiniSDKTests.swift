import XCTest
import Foundation
@testable import ApproovAFSession
import Approov
import MiniSDKTestSupport

/// Integration tests for the ApproovService Alamofire service layer that are not covered by the
/// tests shared with the other iOS service layers.
final class ApproovAFSessionMiniSDKTests: XCTestCase {
    private let validInitialConfig = testAccountID

    override func setUpWithError() throws {
        try super.setUpWithError()
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try ApproovService.initialize(config: validInitialConfig, comment: nil)
    }

    override func tearDown() {
        ApproovService.setServiceMutator(nil)
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        super.tearDown()
    }

    // MARK: - Initialization

    /// Empty Configuration (Nil Comment, distinct from empty-string comment)
    func testInitializeWithEmptyConfigNilComment() throws {
        ApproovService.resetForTesting()
        try ApproovService.initialize(config: "", comment: nil)
        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertFalse(ApproovService.isApproovEnabled())
    }

    /// Empty Configuration after Valid Configuration
    func testInitializeValidThenEmptyIgnored() throws {
        ApproovService.resetForTesting()
        try ApproovService.initialize(config: validInitialConfig, comment: nil)
        XCTAssertTrue(ApproovService.isApproovEnabled())

        // This should be silently ignored
        try ApproovService.initialize(config: "", comment: nil)
        XCTAssertTrue(ApproovService.isApproovEnabled())
    }

    /// Different Non-empty Config Re-initialization
    func testInitializeDifferentConfigRejectsAndPreservesState() throws {
        let differentConfig = "#test-account-other#mAxOF0ekJUOC36J5XWmVmVipOcUoEdMjhPSp2FVtyTo="
        XCTAssertThrowsError(try ApproovService.initialize(config: differentConfig, comment: nil)) { error in
            guard case ApproovError.initializationError = error else {
                return XCTFail("Expected initializationError, got \(error)")
            }
        }
        // State must be preserved from the original initialization
        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertTrue(ApproovService.isApproovEnabled())
    }

    /// Service Mutator Reset
    func testInitializeResetsMutatorToDefault() throws {
        struct TestMutator: ApproovServiceMutator {}
        ApproovService.setServiceMutator(TestMutator())
        XCTAssertTrue(ApproovService.getServiceMutator() is TestMutator)

        try ApproovService.initialize(config: validInitialConfig, comment: nil)
        XCTAssertTrue(ApproovService.getServiceMutator() is ApproovCloseFailureMutator)
    }

    /// SDK and Service Layer Initialization Behaviour: guards
    func testSDKMethodsGuardedWhenNotEnabled() throws {
        ApproovService.resetForTesting()
        try ApproovService.initialize(config: "", comment: nil)
        XCTAssertTrue(ApproovService.isInitialized())
        XCTAssertFalse(ApproovService.isApproovEnabled())

        // These should return nil/empty without calling the SDK
        XCTAssertEqual(ApproovService.getLastARC(), "")
        XCTAssertNil(ApproovService.getDeviceID())
        XCTAssertNil(ApproovService.getAccountMessageSignature(message: "test"))
        XCTAssertNil(ApproovService.getInstallMessageSignature(message: "test"))

        // These should throw
        XCTAssertThrowsError(try ApproovService.precheck())
        XCTAssertThrowsError(try ApproovService.fetchToken(url: "https://example.com"))
        XCTAssertThrowsError(try ApproovService.fetchSecureString(key: "test", newDef: nil))
        XCTAssertThrowsError(try ApproovService.fetchCustomJWT(payload: "{}"))
    }

    // MARK: - Message signing fail-open

    func testAccountMessageSigningUnavailableProceedsUnsigned() throws {
        ApproovService.resetForTesting()
        try ApproovService.initialize(config: "", comment: nil)

        let signer = ApproovDefaultMessageSigning()
            .setDefaultFactory(SignatureParametersFactory().setUseAccountMessageSigning())
        let signed = try signer.handleInterceptorProcessedRequest(approovTokenRequest(), changes: signingChanges())

        assertUnsigned(signed)
    }

    private func approovTokenRequest() -> URLRequest {
        var request = URLRequest(url: URL(string: "https://api.example.com/protected")!)
        request.httpMethod = "GET"
        request.setValue("token", forHTTPHeaderField: ApproovService.getTokenHeader())
        return request
    }

    private func signingChanges() -> ApproovRequestMutations {
        let changes = ApproovRequestMutations()
        changes.setTokenHeaderKey(ApproovService.getTokenHeader())
        return changes
    }

    private func assertUnsigned(_ request: URLRequest) {
        XCTAssertNil(request.value(forHTTPHeaderField: "Signature"))
        XCTAssertNil(request.value(forHTTPHeaderField: "Signature-Input"))
        XCTAssertEqual(request.value(forHTTPHeaderField: ApproovService.getTokenHeader()), "token")
    }
}
