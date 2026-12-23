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
// a plain import, not @testable: a tool in the app sees only the public surface
import ApproovAFSession
import MiniSDKTestSupport

// a SessionDelegate subclass of the app
fileprivate final class AppSessionDelegate: SessionDelegate, @unchecked Sendable {}

// a SessionDelegate subclass that no session in these tests uses
fileprivate final class UnusedSessionDelegate: SessionDelegate, @unchecked Sendable {}

/// A tool in the app can find the SessionDelegate of an ApproovSession by its class, as it can for an
/// Alamofire Session. Network instrumentation, for example, takes the delegate of the URLSession that owns a
/// task and checks it with isKind(of:). The URLSession
/// of an ApproovSession has a delegate of the package in front of the SessionDelegate, so that delegate must
/// answer isKind(of:) for the class of the SessionDelegate.
final class DelegateClass371Tests: XCTestCase {

    override func setUpWithError() throws {
        try super.setUpWithError()
        MiniSDKAttesterProxyController.reset()
        resetApproovServiceForTesting()
        try ApproovService.initialize(config: testAccountID, comment: nil)
    }

    override func tearDown() {
        MiniSDKAttesterProxyController.reset()
        resetApproovServiceForTesting()
        super.tearDown()
    }

    // the delegate of the URLSession that owns a task, read as an instrumentation tool reads it
    private func delegateOfSession(owning task: URLSessionTask) -> URLSessionDelegate? {
        return (task.value(forKey: "session") as? URLSession)?.delegate
    }

    func testTheDefaultSessionDelegateIsFoundByItsClass() throws {
        let session = try XCTUnwrap(ApproovSession())
        let task = session.session.dataTask(with: try XCTUnwrap(URL(string: "https://example.com/")))
        defer { task.cancel() }
        let delegate = try XCTUnwrap(delegateOfSession(owning: task))
        XCTAssertTrue(delegate.isKind(of: SessionDelegate.self))
        XCTAssertTrue(delegate.isKind(of: NSObject.self))
    }

    func testTheSessionDelegateOfTheAppIsFoundByItsClass() throws {
        let session = try XCTUnwrap(ApproovSession(delegate: AppSessionDelegate()))
        let task = session.session.dataTask(with: try XCTUnwrap(URL(string: "https://example.com/")))
        defer { task.cancel() }
        let delegate = try XCTUnwrap(delegateOfSession(owning: task))
        XCTAssertTrue(delegate.isKind(of: AppSessionDelegate.self))
        XCTAssertTrue(delegate.isKind(of: SessionDelegate.self))
    }

    func testAClassThatTheSessionDoesNotUseIsNotClaimed() throws {
        let session = try XCTUnwrap(ApproovSession(delegate: AppSessionDelegate()))
        let delegate = try XCTUnwrap(session.session.delegate)
        XCTAssertFalse(delegate.isKind(of: UnusedSessionDelegate.self))
        XCTAssertFalse(delegate.isKind(of: NSString.self))
        // the delegate keeps its own class: only isKind(of:) looks through it
        XCTAssertFalse(delegate.isMember(of: SessionDelegate.self))
        XCTAssertFalse(delegate.isMember(of: AppSessionDelegate.self))
    }
}
