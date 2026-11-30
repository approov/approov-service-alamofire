// MIT License
//
// Copyright (c) 2016-present, Approov Ltd.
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
import CommonCrypto
import OSLog
import Alamofire
import Approov

/**
 * Intercepts AlamoFire network requests and adds Approov protection.
 *
 * See https://alamofire.github.io/Alamofire/Protocols/RequestInterceptor.html
 */
private class ApproovInterceptor: RequestInterceptor {
    /**
     * Alamofire interceptor protocol
     * https://github.com/Alamofire/Alamofire/blob/master/Documentation/AdvancedUsage.md#adapting-and-retrying-requests-with-requestinterceptor
     */
    public func adapt(_ urlRequest: URLRequest, for session: Session, completion: @escaping (Result<URLRequest, Error>) -> Void) {
        // the mutator that protects the request also protects its redirects
        let mutator = ApproovService.getServiceMutator()
        let sessionConfig = session.sessionConfiguration
        // the token fetch can take some time, so it is not done here: Alamofire calls the adapter on a queue
        // that targets the session's root queue, which also delivers every response and redirect of the
        // session. Alamofire accepts the completion from any queue.
        DispatchQueue.global(qos: .userInitiated).async {
            let approovUpdateResponse = ApproovService.updateRequestWithApproov(request: urlRequest,
                sessionConfig: sessionConfig, mutator: mutator)
            if (approovUpdateResponse.decision == .ShouldProceed) || (approovUpdateResponse.decision == .ShouldIgnore) {
                completion(.success(ApproovSessionDelegate.recordingMutator(mutator, on: approovUpdateResponse.request)))
            } else {
                completion(.failure(approovUpdateResponse.error ?? URLError(.unknown)))
            }
        }
    }
}

/**
 * Custom AlamoFire Session implementation that adds Approov protection and dynamic pinning/
 *
 * Alamofire Session class: https://alamofire.github.io/Alamofire/Classes/Session.html
 */
public class ApproovSession: Session {
    public init?(
                configuration: URLSessionConfiguration = URLSessionConfiguration.af.default,
                rootQueue: DispatchQueue = DispatchQueue(label: "approov.service.alamofire.rootQueue"),
                startRequestsImmediately: Bool = true,
                delegate: SessionDelegate? = nil,
                requestQueue: DispatchQueue? = nil,
                serializationQueue: DispatchQueue? = nil,
                interceptor: Interceptor? = nil,
                serverTrustManager: ApproovTrustManager? = nil,
                redirectHandler: RedirectHandler? = nil,
                cachedResponseHandler: CachedResponseHandler? = nil,
                eventMonitors: [EventMonitor] = []) {
        
        // the interceptor of the app adapts and retries each request first, as it is, and the Approov
        // interceptor adapts it last
        let approovInterceptor = ApproovInterceptor()
        let localInterceptor: RequestInterceptor
        if let appInterceptor = interceptor {
            localInterceptor = Interceptor(interceptors: [appInterceptor, approovInterceptor])
        } else {
            localInterceptor = approovInterceptor
        }
        
        // use any user supplied trust manager - note that this means that Approov pinning
        // will be disabled if so, unless the ApproovTrustManager is used
        var trustManager: ApproovTrustManager?
        if serverTrustManager == nil {
            trustManager = ApproovTrustManager(evaluators: [:])
        } else {
            trustManager = serverTrustManager
        }
        
        // use any user supplied delegate, which gets every callback through a delegate that protects
        // each redirect afresh for its target
        let sessionDelegate = delegate ?? SessionDelegate()
        let approovDelegate = ApproovSessionDelegate(forwardingTo: sessionDelegate)

        // we always provide a delegate queue
        let delegateQueue = OperationQueue()
        delegateQueue.underlyingQueue = rootQueue
        delegateQueue.name = "approov.service.alamofire.ApproovSessionQueue"
        delegateQueue.maxConcurrentOperationCount = 1
                    
        // construct the Approov specialized session
        let session = URLSession(configuration: configuration, delegate: approovDelegate, delegateQueue: delegateQueue)
        super.init(session: session,
                   delegate: sessionDelegate,
                   rootQueue: rootQueue,
                   startRequestsImmediately: startRequestsImmediately,
                   requestQueue: requestQueue,
                   serializationQueue: serializationQueue,
                   interceptor: localInterceptor,
                   serverTrustManager: trustManager,
                   redirectHandler: redirectHandler,
                   cachedResponseHandler: cachedResponseHandler,
                   eventMonitors: eventMonitors + [ApproovMutatorCleanup()])
    }
}
