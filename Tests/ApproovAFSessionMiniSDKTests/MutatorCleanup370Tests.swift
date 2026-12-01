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

/// The mutator a protected request started with is recorded for its redirects. The record is forgotten
/// when the task completes, and also when an Alamofire request finishes without a task.
final class MutatorCleanup370Tests: XCTestCase {
    private var base: String!

    override func setUpWithError() throws {
        try super.setUpWithError()
        base = try XCTUnwrap(ProcessInfo.processInfo.environment["TESTING_REPLY_URL"])
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try ApproovService.initialize(config: testAccountID, comment: nil)
    }

    override func tearDown() {
        ApproovService.setServiceMutator(nil)
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        super.tearDown()
    }

    // a mutator that cancels the Alamofire request while the package adapts it, so that the request is
    // adapted and recorded but never gets a task
    private final class CancellingMutator: ApproovServiceMutator, @unchecked Sendable {
        private let ready = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var target: Request?

        func cancel(_ request: Request) {
            lock.lock()
            target = request
            lock.unlock()
            ready.signal()
        }

        func handleInterceptorProcessedRequest(_ request: URLRequest, changes: ApproovRequestMutations) throws -> URLRequest {
            _ = ready.wait(timeout: .now() + 5)
            lock.lock()
            let alamofireRequest = target
            lock.unlock()
            alamofireRequest?.cancel()
            return request
        }
    }

    // the number of recorded mutators once the cleanup queue has run, waiting up to the deadline
    private func settledMutatorCount(expected: Int) -> Int {
        let deadline = Date().addingTimeInterval(5)
        var count = ApproovSessionDelegate.mutatorCountForTesting
        while count != expected && Date() < deadline {
            ApproovMutatorCleanup.cleanupQueue.sync {}
            Thread.sleep(forTimeInterval: 0.01)
            count = ApproovSessionDelegate.mutatorCountForTesting
        }
        return count
    }

    func testARequestCancelledAfterItWasAdaptedForgetsItsMutator() throws {
        let before = ApproovSessionDelegate.mutatorCountForTesting
        let mutator = CancellingMutator()
        ApproovService.setServiceMutator(mutator)
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral))
        let done = expectation(description: "request")
        var failure: AFError?
        let request = session.request(base + "/cancelled").responseData(queue: .global()) { response in
            failure = response.error
            done.fulfill()
        }
        mutator.cancel(request)
        wait(for: [done], timeout: 20)

        XCTAssertTrue(failure?.isExplicitlyCancelledError ?? false, "expected a cancelled request, got \(String(describing: failure))")
        XCTAssertNil(request.task, "the request got a task, so it does not test the case without one")
        XCTAssertEqual(settledMutatorCount(expected: before), before, "the mutator of the cancelled request is still recorded")
    }

    func testACompletedRequestForgetsItsMutator() throws {
        let before = ApproovSessionDelegate.mutatorCountForTesting
        ApproovService.setServiceMutator(.ALWAYS_PROCEED)
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral))
        let done = expectation(description: "request")
        var failure: AFError?
        session.request(base + "/completed").responseData(queue: .global()) { response in
            failure = response.error
            done.fulfill()
        }
        wait(for: [done], timeout: 20)

        XCTAssertNil(failure)
        XCTAssertEqual(settledMutatorCount(expected: before), before, "the mutator of the completed request is still recorded")
    }
}
