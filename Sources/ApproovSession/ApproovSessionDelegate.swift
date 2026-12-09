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

import Foundation
import ObjectiveC
import Alamofire

// ApproovSessionDelegate is the URLSession delegate of an ApproovSession. It passes each callback to the
// Alamofire SessionDelegate of the session, so that Alamofire and any SessionDelegate subclass of the app
// handle it as they do without Approov. A redirect is the exception: the follow-up request is protected
// afresh for its target, after the redirect handlers of the app have decided it.
final class ApproovSessionDelegate: NSObject, URLSessionTaskDelegate, URLSessionDataDelegate, URLSessionDownloadDelegate {

    // the Alamofire SessionDelegate that gets each callback
    private let target: SessionDelegate

    // the request property holding the key of the mutator that a protected request started with
    private static let mutatorKey = "io.approov.service.alamofire.mutator"

    // the mutators that protected requests started with, by key, protected by mutatorsLock
    private static var mutators: [String: ApproovServiceMutator] = [:]

    // the lock for mutators
    private static let mutatorsLock = NSLock()

    // the key of the associated object holding the error that a task was failed with on a redirect
    private static var failureKey: UInt8 = 0

    /**
     * Creates a delegate that passes each callback to the given SessionDelegate.
     *
     * @param target is the SessionDelegate of the session
     */
    init(forwardingTo target: SessionDelegate) {
        self.target = target
        super.init()
    }

    // a callback this delegate does not handle itself goes to the SessionDelegate
    override func responds(to aSelector: Selector!) -> Bool {
        return super.responds(to: aSelector) || target.responds(to: aSelector)
    }

    override func conforms(to aProtocol: Protocol) -> Bool {
        return super.conforms(to: aProtocol) || target.conforms(to: aProtocol)
    }

    // a tool that finds the delegate of a session by its class, such as network instrumentation, finds
    // the SessionDelegate through this delegate as it does without Approov
    override func isKind(of aClass: AnyClass) -> Bool {
        return super.isKind(of: aClass) || target.isKind(of: aClass)
    }

    override func forwardingTarget(for aSelector: Selector!) -> Any? {
        return target
    }

    /**
     * Records the mutator that protected a request on the request, so that its redirects are protected
     * with the same mutator. A request that the layer did not protect is not changed.
     *
     * @param mutator is the mutator that protected the request
     * @param request is the request as the layer returned it
     * @return the request, carrying the key of its mutator if the layer protected it
     */
    static func recordingMutator(_ mutator: ApproovServiceMutator, on request: URLRequest) -> URLRequest {
        guard ApproovService.protectionRecord(of: request) != nil,
              let mutable = (request as NSURLRequest).mutableCopy() as? NSMutableURLRequest else {
            return request
        }
        let key = UUID().uuidString
        mutatorsLock.lock()
        mutators[key] = mutator
        mutatorsLock.unlock()
        URLProtocol.setProperty(key, forKey: mutatorKey, in: mutable)
        return mutable as URLRequest
    }

    /**
     * Gets the mutator that the request of a task started with.
     *
     * @param task is the task
     * @param remove is true to forget the mutator, when the task is complete
     * @return the mutator, or nil if the layer did not protect the request of the task
     */
    private static func mutator(for task: URLSessionTask, remove: Bool = false) -> ApproovServiceMutator? {
        guard let request = task.originalRequest,
              let key = URLProtocol.property(forKey: mutatorKey, in: request) as? String else {
            return nil
        }
        mutatorsLock.lock()
        defer { mutatorsLock.unlock() }
        return remove ? mutators.removeValue(forKey: key) : mutators[key]
    }

    /**
     * Forgets the mutator recorded on a request, if any. A request that Alamofire cancels after it was
     * adapted gets no task, so it is forgotten here when its Alamofire request finishes.
     *
     * @param request is a request that the layer may have recorded a mutator on
     */
    static func forgetMutator(of request: URLRequest) {
        guard let key = URLProtocol.property(forKey: mutatorKey, in: request) as? String else {
            return
        }
        mutatorsLock.lock()
        mutators.removeValue(forKey: key)
        mutatorsLock.unlock()
    }

    // the number of recorded mutators, for tests
    static var mutatorCountForTesting: Int {
        mutatorsLock.lock()
        defer { mutatorsLock.unlock() }
        return mutators.count
    }

    /**
     * Strips what the layer added from the follow-up request of a redirect and passes it to the
     * SessionDelegate, which lets the redirect handlers of the app decide it. The request they choose is
     * then protected afresh for its target. Its query parameters are substituted only if its URL is the
     * URL of the app's own request, so that a query value the server sent is never looked up. If the
     * layer refuses to protect it, the task fails with the error of the refusal.
     */
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        // what the layer added to the attempt that was redirected is stripped before anyone sees the
        // follow-up; an attempt that the layer did not protect is followed as it is
        let record = ApproovService.protectionRecord(of: task.currentRequest) ?? ApproovService.protectionRecord(of: request)
        var followUp = record.map { ApproovService.stripProtection(request, record: $0) } ?? request

        // a 307 or 308 follow-up carries the body as a stream, so the body of the attempt is put back as
        // data, so that the follow-up can be digested and signed; an upload task sends its own body
        if !(task is URLSessionUploadTask), let body = ApproovService.redirectBody(from: record, for: followUp) {
            followUp.httpBody = body
        }

        // the request that the redirect handlers choose is protected with the mutator the request started with
        let mutator = ApproovSessionDelegate.mutator(for: task)
        let appURL = (task.originalRequest.map { ApproovService.stripProtection($0) })?.url?.absoluteString
        let protect: (URLRequest?) -> Void = { next in
            guard let next = next, record != nil, ApproovService.isApproovEnabled() else {
                completionHandler(next)
                return
            }

            // the token fetch can take some time, so it is not done on the delegate queue
            DispatchQueue.global(qos: .userInitiated).async {
                let substitutesQuery = appURL != nil && ApproovService.stripProtection(next).url?.absoluteString == appURL
                let update = ApproovService.updateRequestWithApproov(request: next, sessionConfig: session.configuration,
                                                                     mutator: mutator, substitutesQuery: substitutesQuery)
                switch update.decision {
                case .ShouldProceed:
                    completionHandler(update.request)
                case .ShouldIgnore:
                    completionHandler(next)
                default:
                    // the task fails with the error, not with its cancellation or the redirect response
                    let failure = (update.error ?? URLError(.unknown)) as NSError
                    objc_setAssociatedObject(task, &ApproovSessionDelegate.failureKey, failure, .OBJC_ASSOCIATION_RETAIN)
                    completionHandler(nil)
                    task.cancel()
                }
            }
        }
        target.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: followUp,
                          completionHandler: protect)
    }

    /**
     * Passes the completion of a task to the SessionDelegate, with the error that the layer failed the task
     * with on a redirect, if it did.
     */
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        _ = ApproovSessionDelegate.mutator(for: task, remove: true)
        let failure = objc_getAssociatedObject(task, &ApproovSessionDelegate.failureKey) as? NSError
        target.urlSession(session, task: task, didCompleteWithError: failure ?? error)
    }

    /**
     * Passes the end of a download to the SessionDelegate.
     */
    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        target.urlSession(session, downloadTask: downloadTask, didFinishDownloadingTo: location)
    }
}

// ApproovMutatorCleanup forgets the mutators recorded on the requests of an Alamofire request that gets no
// task. A task's mutator is forgotten when the task completes, but a request cancelled after it was adapted
// gets no task. The adapter completes on another queue, so the cancel can finish the request before or after
// Alamofire records the adapted URLRequest on it; each order is caught by one of the two events.
final class ApproovMutatorCleanup: EventMonitor, @unchecked Sendable {
    // the queue the cleanup runs on, shared so that tests can wait for it
    static let cleanupQueue = DispatchQueue(label: "io.approov.service.alamofire.mutatorCleanup")

    let queue: DispatchQueue = ApproovMutatorCleanup.cleanupQueue

    // the adapted URLRequest of a request already cancelled, which Alamofire records but never sends
    func request(_ request: Request, didCreateURLRequest urlRequest: URLRequest) {
        if request.isCancelled {
            ApproovSessionDelegate.forgetMutator(of: urlRequest)
        }
    }

    // every URLRequest Alamofire recorded before the request finished
    func requestDidFinish(_ request: Request) {
        for urlRequest in request.requests {
            ApproovSessionDelegate.forgetMutator(of: urlRequest)
        }
    }
}
