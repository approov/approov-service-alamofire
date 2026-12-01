// MIT License
//
// Copyright (c) 2026-present, Approov Ltd.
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

import XCTest
import Foundation
import Alamofire
@testable import ApproovAFSession
import MiniSDKTestSupport

/// Pinning of the app's API domains against the echo worker, through an ApproovSession. Pins are
/// looked up per host without regard to case or a trailing dot; a listed host with no pins and no
/// Managed Trust Roots connects on OS trust with one warning; pins that cannot be read refuse the
/// connection; a refused connection reports AFError.serverTrustEvaluationFailed.
final class Pinning370Tests: XCTestCase {
    private var pinningTargetURL: URL!
    private var pinningHost: String!
    private var pinningWarnings: [String] = []
    private let pinningLock = NSLock()

    override func setUpWithError() throws {
        try super.setUpWithError()
        pinningTargetURL = try XCTUnwrap(URL(string: try XCTUnwrap(ProcessInfo.processInfo.environment["TESTING_REPLY_URL"])))
        pinningHost = try XCTUnwrap(pinningTargetURL.host)
        MiniSDKAttesterProxyController.reset()
        MiniSDKAttesterProxyController.resetSdkForTesting()
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.warning)
        ApproovService.logSink = { [weak self] level, line in
            guard let self, level == .warning else { return }
            self.pinningLock.lock(); self.pinningWarnings.append(line); self.pinningLock.unlock()
        }
    }

    override func tearDown() {
        ApproovService.logSink = nil
        ApproovService.setLoggingLevel(.info)
        ApproovService.setServiceMutator(nil)
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        super.tearDown()
    }

    // loads the pin set, if given, before the first initialization of the SDK reads it
    private func pinningInitialize(pins: String? = nil) throws {
        if let pins {
            MiniSDKAttesterProxyController.loadScenarioJSON(
                "{\"activeCase\": \"pins\", \"cases\": {\"pins\": {\"protectedDomains\": [\"\(pinningHost!)\"], " +
                "\"pins\": {\"public-key-sha256\": \(pins)}}}}")
        }
        try ApproovService.initialize(config: testAccountID, comment: nil)
    }

    // sends a request through a new ApproovSession and returns the error it completed with
    private func pinningSend() throws -> AFError? {
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral))
        defer { session.session.invalidateAndCancel() }
        let done = expectation(description: "request")
        var result: AFError?
        session.request(pinningTargetURL).response { response in
            result = response.error
            done.fulfill()
        }
        wait(for: [done], timeout: 20)
        return result
    }

    private func pinningWarningCount(naming text: String) -> Int {
        pinningLock.lock(); defer { pinningLock.unlock() }
        return pinningWarnings.filter { $0.contains(text) }.count
    }

    private func pinningAssertRefused(_ error: AFError?, file: StaticString = #filePath, line: UInt = #line) {
        guard case .serverTrustEvaluationFailed(let reason)? = error else {
            XCTFail("expected serverTrustEvaluationFailed, got \(String(describing: error))", file: file, line: line)
            return
        }
        // the platform's standard pinning error, never an Approov type
        guard case .trustEvaluationFailed(let inner) = reason else {
            XCTFail("expected trustEvaluationFailed, got \(reason)", file: file, line: line)
            return
        }
        XCTAssertEqual((inner as? URLError)?.code, .serverCertificateUntrusted, "got \(String(describing: inner))", file: file, line: line)
    }

    func testARefusedConnectionIsAServerTrustFailure() throws {
        try pinningInitialize()
        MiniSDKAttesterProxyController.setNextPinningDirectiveJSON("{\"operation\": \"getPins\", \"shouldFail\": true}")
        pinningAssertRefused(try pinningSend())
    }

    func testPinsAreLookedUpWithoutCaseOrTrailingDot() throws {
        // the exact key carries no pins, so only the normalised match brings in the pin that fails
        try pinningInitialize(pins: "{\"\(pinningHost.uppercased()).\": [\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"]}")
        pinningAssertRefused(try pinningSend())
    }

    func testNoPinsAndNoTrustRootsConnectOnOSTrustWithOneWarning() throws {
        // the host is listed with no pins of its own, and the Managed Trust Roots are empty
        try pinningInitialize(pins: "{\"*\": [], \"\(pinningHost!)\": []}")
        XCTAssertNil(try pinningSend())
        XCTAssertNil(try pinningSend())
        XCTAssertEqual(pinningWarningCount(naming: pinningHost), 1, "\(pinningWarnings)")
    }

    func testPinsThatCannotBeReadFailClosed() throws {
        try pinningInitialize()
        MiniSDKAttesterProxyController.setPinsUnavailable(true)
        pinningAssertRefused(try pinningSend())
    }

    func testPinsThatCannotBeReadIgnoreTheAppEvaluator() throws {
        // an app evaluator that accepts any certificate does not replace the refusal
        try pinningInitialize()
        MiniSDKAttesterProxyController.setPinsUnavailable(true)
        let manager = ApproovTrustManager(evaluators: [pinningHost!: DisabledTrustEvaluator()])
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, serverTrustManager: manager))
        defer { session.session.invalidateAndCancel() }
        let done = expectation(description: "request")
        var result: AFError?
        session.request(pinningTargetURL).response { response in
            result = response.error
            done.fulfill()
        }
        wait(for: [done], timeout: 20)
        pinningAssertRefused(result)
    }

    func testAMutatorThatDeclinesPinningConnectsOnOSTrust() throws {
        // the pin would refuse the connection, but the mutator declines pinning for the host
        try pinningInitialize(pins: "{\"\(pinningHost!)\": [\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"]}")
        let mutator = PinningDecliningMutator()
        ApproovService.setServiceMutator(mutator)
        XCTAssertNil(try pinningSend())
        XCTAssertEqual(mutator.hosts.first, pinningHost)
    }
}

// declines pinning for every connection and records the host of each request it was asked about
fileprivate final class PinningDecliningMutator: ApproovServiceMutator {
    private let lock = NSLock()
    private var seen: [String] = []

    var hosts: [String] {
        lock.lock(); defer { lock.unlock() }
        return seen
    }

    func handlePinningShouldProcessRequest(_ request: URLRequest) -> Bool {
        lock.lock(); seen.append(request.url?.host ?? ""); lock.unlock()
        return false
    }
}
