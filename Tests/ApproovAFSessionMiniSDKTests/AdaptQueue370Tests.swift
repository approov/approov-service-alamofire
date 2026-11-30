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
import Dispatch
import Alamofire
@testable import ApproovAFSession
import MiniSDKTestSupport

/// The adapter fetches the token off the session's queues. Alamofire calls the adapter on its request
/// queue, which targets the root queue that also delivers every response and redirect of the session, so
/// a slow token fetch there would hold up the whole session.
final class AdaptQueue370Tests: XCTestCase {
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

    // a mutator that records the label of the queue its processed request hook runs on
    private final class QueueRecordingMutator: ApproovServiceMutator, @unchecked Sendable {
        private let lock = NSLock()
        private var recorded: String?

        var label: String? {
            lock.lock()
            defer { lock.unlock() }
            return recorded
        }

        func handleInterceptorProcessedRequest(_ request: URLRequest, changes: ApproovRequestMutations) throws -> URLRequest {
            let current = String(cString: __dispatch_queue_get_label(nil))
            lock.lock()
            recorded = current
            lock.unlock()
            return request
        }
    }

    func testTheTokenIsFetchedOffTheSessionQueues() throws {
        let mutator = QueueRecordingMutator()
        ApproovService.setServiceMutator(mutator)
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral))
        let done = expectation(description: "request")
        var failure: AFError?
        session.request(base + "/adapt-queue").responseData(queue: .global()) { response in
            failure = response.error
            done.fulfill()
        }
        wait(for: [done], timeout: 20)

        XCTAssertNil(failure)
        let label = try XCTUnwrap(mutator.label, "the processed request hook was not called")
        XCTAssertNotEqual(label, session.rootQueue.label)
        XCTAssertNotEqual(label, session.requestQueue.label)
    }
}
