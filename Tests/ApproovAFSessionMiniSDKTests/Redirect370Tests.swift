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

// a redirect handler of the app, which records the follow-up it is given and follows it, adding a header
// or replacing the body stream
fileprivate final class RedirectRecordingHandler: RedirectHandler, @unchecked Sendable {
    private let lock = NSLock()
    private var seenRequest: URLRequest?
    private let header: String
    private let replacement: Data?

    init(header: String, replacement: Data? = nil) {
        self.header = header
        self.replacement = replacement
    }

    var seen: URLRequest? {
        lock.lock()
        defer { lock.unlock() }
        return seenRequest
    }

    func task(_ task: URLSessionTask, willBeRedirectedTo request: URLRequest, for response: HTTPURLResponse,
              completion: @escaping (URLRequest?) -> Void) {
        lock.lock()
        seenRequest = request
        lock.unlock()
        var followed = request
        followed.setValue("app-value", forHTTPHeaderField: header)
        if let replacement = replacement {
            followed.httpBodyStream = InputStream(data: replacement)
            followed.setValue(String(replacement.count), forHTTPHeaderField: "Content-Length")
        }
        completion(followed)
    }
}

// a SessionDelegate subclass of the app, which records the follow-up of a redirect and lets Alamofire decide it
fileprivate final class RedirectRecordingSessionDelegate: SessionDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var seenRequest: URLRequest?

    var seen: URLRequest? {
        lock.lock()
        defer { lock.unlock() }
        return seenRequest
    }

    override func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                             newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock()
        seenRequest = request
        lock.unlock()
        super.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: request,
                         completionHandler: completionHandler)
    }
}

// a mutator that marks the request it processed, and on its first request installs another mutator, as an
// app might while a request is in flight
fileprivate final class RedirectMarkingMutator: ApproovServiceMutator {
    let mark: String
    var replacement: ApproovServiceMutator?

    init(_ mark: String, replacement: ApproovServiceMutator? = nil) {
        self.mark = mark
        self.replacement = replacement
    }

    func handleInterceptorProcessedRequest(_ request: URLRequest, changes: ApproovRequestMutations) throws -> URLRequest {
        var marked = request
        marked.setValue(mark, forHTTPHeaderField: "X-Mutator")
        if let next = replacement {
            replacement = nil
            ApproovService.setServiceMutator(next)
        }
        return marked
    }
}

// a mutator that fails the request when it is asked to protect the redirect follow-up
fileprivate final class RedirectFailingMutator: ApproovServiceMutator {
    private let lock = NSLock()
    private var calls = 0

    func handleInterceptorProcessedRequest(_ request: URLRequest, changes: ApproovRequestMutations) throws -> URLRequest {
        lock.lock()
        calls += 1
        let call = calls
        lock.unlock()
        if call > 1 {
            throw URLError(.userAuthenticationRequired)
        }
        return request
    }
}

// a mutator that records each request the layer is asked to protect
fileprivate final class RedirectRecordingMutator: ApproovServiceMutator {
    private let lock = NSLock()
    private var recorded: [URLRequest] = []

    var requests: [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return recorded
    }

    func handleInterceptorShouldProcessRequest(_ request: URLRequest) throws -> Bool {
        lock.lock()
        recorded.append(request)
        lock.unlock()
        return true
    }
}

// an interceptor of the app that only retries, once, whatever the error
fileprivate final class RedirectRetryOnce: RequestInterceptor, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var retries: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }

    func retry(_ request: Request, for session: Session, dueTo error: Error, completion: @escaping (RetryResult) -> Void) {
        lock.lock()
        count += 1
        let retry = count == 1
        lock.unlock()
        completion(retry ? .retry : .doNotRetry)
    }
}

// counts the attempts of a request that a validator sees
fileprivate final class RedirectAttemptCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func next() -> Int {
        lock.lock()
        defer { lock.unlock() }
        count += 1
        return count
    }
}

/// Redirects and retries through an ApproovSession. On every redirect the layer strips what it added,
/// restoring a substituted header to the app's placeholder if it still holds the installed value, lets the
/// app's redirect handlers decide the follow-up, and then protects it as a brand-new request for its target.
final class Redirect370Tests: XCTestCase {
    private var base: String!

    override func setUpWithError() throws {
        try super.setUpWithError()
        base = try XCTUnwrap(ProcessInfo.processInfo.environment["TESTING_REPLY_URL"])
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        ApproovService.setLoggingLevel(.off)
        try ApproovService.initialize(config: testAccountID, comment: nil)
        _ = try ApproovService.fetchSecureString(key: "own-key", newDef: "secret-value")
        ApproovService.addSubstitutionHeader(header: "Api-Key", prefix: nil)
        ApproovService.setServiceMutator(ApproovDefaultMessageSigning()
            .setDefaultFactory(ApproovDefaultMessageSigning.generateDefaultSignatureParametersFactory()))
        MiniSDKAttesterProxyController.clearCallLog()
    }

    override func tearDown() {
        ApproovService.setServiceMutator(nil)
        MiniSDKAttesterProxyController.reset()
        ApproovService.resetForTesting()
        super.tearDown()
    }

    // a request to the echo endpoint that redirects to the target with the status
    private func redirectRequest(to target: String, status: Int, method: String = "GET") throws -> URLRequest {
        let encoded = try XCTUnwrap(target.addingPercentEncoding(withAllowedCharacters: .alphanumerics))
        var request = URLRequest(url: try XCTUnwrap(URL(string: base + "/redirect-to?url=\(encoded)&status=\(status)")))
        request.httpMethod = method
        request.setValue("own-key", forHTTPHeaderField: "Api-Key")
        return request
    }

    // sends a request through the session, or a new ApproovSession, and returns the response
    private func redirectResponse(_ request: URLRequest, session: Session? = nil,
                                  _ configure: (DataRequest) -> DataRequest = { $0 }) throws -> AFDataResponse<Data> {
        let owned: Session = try session ?? XCTUnwrap(ApproovSession(configuration: .ephemeral))
        let done = expectation(description: "request")
        var result: AFDataResponse<Data>?
        configure(owned.request(request)).responseData(queue: .global()) { response in
            result = response
            done.fulfill()
        }
        wait(for: [done], timeout: 20)
        return try XCTUnwrap(result)
    }

    // the echo of the last hop as JSON, from a response that must have succeeded
    private func redirectEcho(_ response: AFDataResponse<Data>) throws -> [String: Any] {
        XCTAssertNil(response.error)
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: try XCTUnwrap(response.data)) as? [String: Any])
    }

    // the headers of an echo, with lower-cased names
    private func redirectHeaders(_ echo: [String: Any]) -> [String: String] {
        return (echo["headers"] as? [String: String]) ?? [:]
    }

    // the host of an echo endpoint from the environment, or a skip when it is not set
    private func redirectHost(_ variable: String) throws -> String {
        guard let url = ProcessInfo.processInfo.environment[variable].flatMap({ URL(string: $0) }), let host = url.host else {
            throw XCTSkip("\(variable) is not set")
        }
        return host
    }

    // the Content-Digest header of a body
    private func redirectDigest(_ body: Data) -> String {
        return "sha-256=:" + ApproovDefaultMessageSigning.sha256(data: body).base64EncodedString() + ":"
    }

    func testARedirectToAHostNotAddedCarriesNothingTheLayerAdded() throws {
        let target = "https://\(try redirectHost("TESTING_REPLY_URL_UNPROTECTED"))/landing?k=v"
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: target, status: 302)))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(echo["url"] as? String, target, "the target URL was rewritten")
        XCTAssertNil(headers["approov-token"])
        XCTAssertNil(headers["approov-traceid"])
        XCTAssertNil(headers["signature"])
        XCTAssertNil(headers["signature-input"])
        XCTAssertEqual(headers["api-key"], "own-key", "the placeholder was not restored for a host not added to Approov")
    }

    func testARedirectToASecretsOnlyHostGetsItsSecretsAndNoToken() throws {
        let target = "https://\(try redirectHost("TESTING_REPLY_URL_PINNING_ONLY"))/landing"
        let headers = redirectHeaders(try redirectEcho(try redirectResponse(try redirectRequest(to: target, status: 307))))
        XCTAssertNil(headers["approov-token"])
        XCTAssertNil(headers["signature"])
        XCTAssertEqual(headers["api-key"], "secret-value")
    }

    func testASameOriginRedirectIsProtectedAndSignedAfresh() throws {
        let target = base + "/after-redirect"
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: target, status: 303, method: "POST")))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(echo["method"] as? String, "GET")
        XCTAssertNotNil(headers["approov-token"])
        XCTAssertNotNil(headers["signature"])
        XCTAssertEqual(headers["api-key"], "secret-value")
        let fetches = MiniSDKAttesterProxyController.callLog().filter { $0.hasPrefix("fetchApproovTokenAndWait:") }
        XCTAssertEqual(fetches.last, "fetchApproovTokenAndWait:" + target, "no token was fetched for the target")
        XCTAssertFalse(MiniSDKAttesterProxyController.callLog().contains("fetchSecureStringAndWait:secret-value"))
    }

    func testABodyRedirectedWith307Or308KeepsItsContentDigest() throws {
        let body = Data("{\"amount\":42,\"to\":\"account-1\"}".utf8)
        for status in [307, 308] {
            var request = try redirectRequest(to: base + "/after-redirect", status: status, method: "POST")
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
            let echo = try redirectEcho(try redirectResponse(request))
            let headers = redirectHeaders(echo)
            XCTAssertEqual(echo["method"] as? String, "POST", "\(status)")
            XCTAssertEqual(echo["body"] as? String, String(decoding: body, as: UTF8.self), "\(status): the body was not sent")
            XCTAssertNotNil(headers["approov-token"], "\(status)")
            XCTAssertEqual(headers["content-digest"], redirectDigest(body), "\(status): the follow-up has no digest of its body")
            XCTAssertTrue(headers["signature-input"]?.contains("\"content-digest\"") ?? false,
                          "\(status): the signature does not cover the digest: \(headers["signature-input"] ?? "none")")
        }
    }

    func testABodyRedirectedTwiceKeepsItsContentDigest() throws {
        let body = Data("{\"amount\":9}".utf8)
        let second = try XCTUnwrap(try redirectRequest(to: base + "/after-redirect", status: 308).url).absoluteString
        var request = try redirectRequest(to: second, status: 307, method: "POST")
        request.httpBody = body
        let echo = try redirectEcho(try redirectResponse(request))
        XCTAssertEqual(echo["url"] as? String, base + "/after-redirect")
        XCTAssertEqual(echo["body"] as? String, String(decoding: body, as: UTF8.self))
        XCTAssertEqual(redirectHeaders(echo)["content-digest"], redirectDigest(body))
    }

    func testABodyRedirectedThroughTheAppsRedirectHandlerKeepsItsContentDigest() throws {
        let body = Data("{\"amount\":7}".utf8)
        var request = try redirectRequest(to: base + "/after-redirect", status: 307, method: "POST")
        request.httpBody = body
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral,
                                                   redirectHandler: RedirectRecordingHandler(header: "X-App")))
        let echo = try redirectEcho(try redirectResponse(request, session: session))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(headers["x-app"], "app-value")
        XCTAssertEqual(echo["body"] as? String, String(decoding: body, as: UTF8.self))
        XCTAssertEqual(headers["content-digest"], redirectDigest(body))
    }

    func testABodyStreamTheAppsRedirectHandlerReplacedIsNotDigestedAsTheOldBody() throws {
        let body = Data("{\"amount\":7}".utf8)
        let replacement = Data("{\"amount\":8}".utf8)
        var request = try redirectRequest(to: base + "/after-redirect", status: 307, method: "POST")
        request.httpBody = body
        let handler = RedirectRecordingHandler(header: "X-App", replacement: replacement)
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, redirectHandler: handler))
        let echo = try redirectEcho(try redirectResponse(request, session: session))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(echo["body"] as? String, String(decoding: replacement, as: UTF8.self))
        XCTAssertNotNil(headers["signature"])
        XCTAssertNil(headers["content-digest"], "a stream the layer cannot read was given a digest")
    }

    func testABodyRedirectedWith303HasNoContentDigest() throws {
        var request = try redirectRequest(to: base + "/after-redirect", status: 303, method: "POST")
        request.httpBody = Data("{\"amount\":42}".utf8)
        let echo = try redirectEcho(try redirectResponse(request))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(echo["method"] as? String, "GET")
        XCTAssertNil(headers["content-digest"], "a GET without a body carries the digest of the POST body")
        XCTAssertNotNil(headers["signature"])
    }

    func testARequestSentAgainIsStrippedAndProtectedAfresh() throws {
        var request = URLRequest(url: try XCTUnwrap(URL(string: base + "/a")))
        request.setValue("own-key", forHTTPHeaderField: "Api-Key")
        let first = ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil)
        XCTAssertEqual(first.request.value(forHTTPHeaderField: "Api-Key"), "secret-value")
        MiniSDKAttesterProxyController.clearCallLog()
        let again = ApproovService.updateRequestWithApproov(request: first.request, sessionConfig: nil)
        XCTAssertEqual(again.request.value(forHTTPHeaderField: "Api-Key"), "secret-value")
        XCTAssertEqual(MiniSDKAttesterProxyController.callLog().filter { $0.hasPrefix("fetchSecureStringAndWait:") },
                       ["fetchSecureStringAndWait:own-key"], "the secret was looked up as a key")
        XCTAssertNotEqual(again.request.value(forHTTPHeaderField: "Approov-Token"),
                          first.request.value(forHTTPHeaderField: "Approov-Token"))
    }

    func testAHeaderTheAppChangedIsKept() throws {
        var request = URLRequest(url: try XCTUnwrap(URL(string: base + "/a")))
        request.setValue("own-key", forHTTPHeaderField: "Api-Key")
        var protected = ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil).request
        protected.setValue("another-key", forHTTPHeaderField: "Api-Key")
        let stripped = ApproovService.stripProtection(protected)
        XCTAssertEqual(stripped.value(forHTTPHeaderField: "Api-Key"), "another-key")
        XCTAssertNil(stripped.value(forHTTPHeaderField: "Approov-Token"))
        XCTAssertNil(stripped.value(forHTTPHeaderField: "Signature"))
    }

    func testASubstitutedQueryIsRestoredOnlyOnTheSameURL() throws {
        ApproovService.addSubstitutionQueryParam(key: "k")
        let request = URLRequest(url: try XCTUnwrap(URL(string: base + "/a?k=own-key")))
        let protected = ApproovService.updateRequestWithApproov(request: request, sessionConfig: nil).request
        XCTAssertEqual(protected.url?.absoluteString, base + "/a?k=secret-value")
        XCTAssertEqual(ApproovService.stripProtection(protected).url?.absoluteString, base + "/a?k=own-key")
        var moved = protected
        moved.url = URL(string: base + "/b?k=secret-value")
        XCTAssertEqual(ApproovService.stripProtection(moved).url?.absoluteString, base + "/b?k=secret-value",
                       "a URL the server sent was rewritten")
    }

    func testAQueryValueInTheRedirectLocationIsNeverLookedUp() throws {
        ApproovService.addSubstitutionQueryParam(key: "k")
        _ = try ApproovService.fetchSecureString(key: "server-key", newDef: "server-secret")
        MiniSDKAttesterProxyController.clearCallLog()
        let target = base + "/after-redirect?k=server-key"
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: target, status: 302)))
        XCTAssertEqual(echo["url"] as? String, target, "a query value the server sent was rewritten")
        XCTAssertFalse(MiniSDKAttesterProxyController.callLog().contains("fetchSecureStringAndWait:server-key"),
                       "a query value the server sent was looked up as a secure string key")
        let headers = redirectHeaders(echo)
        XCTAssertNotNil(headers["approov-token"])
        XCTAssertEqual(headers["api-key"], "secret-value", "the app's header placeholder was not substituted")
    }

    func testTheAppsRedirectHandlerSeesTheStrippedRequestAndItsChoiceIsProtected() throws {
        let handler = RedirectRecordingHandler(header: "X-App")
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, redirectHandler: handler))
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: base + "/after-redirect", status: 302),
                                                         session: session))
        let seen = try XCTUnwrap(handler.seen)
        XCTAssertNil(seen.value(forHTTPHeaderField: "Approov-Token"), "the app's handler saw the layer's token")
        XCTAssertEqual(seen.value(forHTTPHeaderField: "Api-Key"), "own-key", "the app's handler saw the secret")
        let headers = redirectHeaders(echo)
        XCTAssertNotNil(headers["approov-token"])
        XCTAssertEqual(headers["api-key"], "secret-value")
        XCTAssertEqual(headers["x-app"], "app-value")
    }

    func testAPerRequestRedirectHandlerIsUsedAndTheRedirectIsStillProtected() throws {
        let sessionHandler = RedirectRecordingHandler(header: "X-Session")
        let requestHandler = RedirectRecordingHandler(header: "X-Request")
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, redirectHandler: sessionHandler))
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: base + "/after-redirect", status: 302),
                                                         session: session) { $0.redirect(using: requestHandler) })
        let headers = redirectHeaders(echo)
        XCTAssertNil(sessionHandler.seen, "the session handler decided a request with its own handler")
        let seen = try XCTUnwrap(requestHandler.seen)
        XCTAssertNil(seen.value(forHTTPHeaderField: "Approov-Token"), "the request's handler saw the layer's token")
        XCTAssertEqual(seen.value(forHTTPHeaderField: "Api-Key"), "own-key", "the request's handler saw the secret")
        XCTAssertEqual(headers["x-request"], "app-value")
        XCTAssertNil(headers["x-session"])
        XCTAssertNotNil(headers["approov-token"], "the redirect chosen by the request's handler was not protected")
        XCTAssertNotNil(headers["signature"])
        XCTAssertEqual(headers["api-key"], "secret-value")
    }

    func testAnAppSessionDelegateSubclassSeesTheStrippedRequestAndTheRedirectIsProtected() throws {
        let delegate = RedirectRecordingSessionDelegate()
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, delegate: delegate))
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: base + "/after-redirect", status: 302),
                                                         session: session))
        let seen = try XCTUnwrap(delegate.seen, "the app's SessionDelegate was not asked about the redirect")
        XCTAssertNil(seen.value(forHTTPHeaderField: "Approov-Token"), "the app's SessionDelegate saw the layer's token")
        XCTAssertEqual(seen.value(forHTTPHeaderField: "Api-Key"), "own-key", "the app's SessionDelegate saw the secret")
        let headers = redirectHeaders(echo)
        XCTAssertNotNil(headers["approov-token"])
        XCTAssertEqual(headers["api-key"], "secret-value")
    }

    func testARedirectIsProtectedWithTheMutatorTheRequestStartedWith() throws {
        ApproovService.setServiceMutator(RedirectMarkingMutator("first", replacement: RedirectMarkingMutator("second")))
        let echo = try redirectEcho(try redirectResponse(try redirectRequest(to: base + "/after-redirect", status: 302)))
        let headers = redirectHeaders(echo)
        XCTAssertEqual(headers["x-mutator"], "first", "the redirect was decided by a mutator installed later")
        XCTAssertNotNil(headers["approov-token"])

        // a request made after the change uses the new mutator
        let later = try redirectEcho(try redirectResponse(URLRequest(url: try XCTUnwrap(URL(string: base + "/later")))))
        XCTAssertEqual(redirectHeaders(later)["x-mutator"], "second")
    }

    func testARefusedRedirectFailsTheRequestWithTheHookError() throws {
        ApproovService.setServiceMutator(RedirectFailingMutator())
        let response = try redirectResponse(try redirectRequest(to: base + "/after-redirect", status: 302))
        guard case .sessionTaskFailed(let underlying)? = response.error else {
            return XCTFail("expected sessionTaskFailed, got \(String(describing: response.error))")
        }
        XCTAssertEqual((underlying as? URLError)?.code, .userAuthenticationRequired, "got \(underlying)")
    }

    func testARetryAdaptsTheOriginalRequestAgain() throws {
        let mutator = RedirectRecordingMutator()
        ApproovService.setServiceMutator(mutator)
        let retrier = RedirectRetryOnce()
        let session = try XCTUnwrap(ApproovSession(configuration: .ephemeral, interceptor: Interceptor(interceptors: [retrier])))
        var request = URLRequest(url: try XCTUnwrap(URL(string: base + "/retry")))
        request.setValue("own-key", forHTTPHeaderField: "Api-Key")

        // the first attempt fails validation, so the app's retrier retries it once
        let attempts = RedirectAttemptCounter()
        let echo = try redirectEcho(try redirectResponse(request, session: session) {
            $0.validate { _, _, _ in
                attempts.next() == 1 ? .failure(URLError(.badServerResponse)) : .success(())
            }
        })
        XCTAssertEqual(retrier.retries, 1)

        // each attempt was adapted from the app's own request, not from the attempt before it
        let adapted = mutator.requests
        XCTAssertEqual(adapted.count, 2, "the retry was not adapted again")
        for attempt in adapted {
            XCTAssertNil(attempt.value(forHTTPHeaderField: "Approov-Token"), "an attempt was adapted from a protected request")
            XCTAssertEqual(attempt.value(forHTTPHeaderField: "Api-Key"), "own-key", "an attempt was adapted from a protected request")
        }
        XCTAssertEqual(MiniSDKAttesterProxyController.callLog().filter { $0.hasPrefix("fetchSecureStringAndWait:") },
                       ["fetchSecureStringAndWait:own-key", "fetchSecureStringAndWait:own-key"])
        let headers = redirectHeaders(echo)
        XCTAssertNotNil(headers["approov-token"])
        XCTAssertEqual(headers["api-key"], "secret-value")
    }
}
