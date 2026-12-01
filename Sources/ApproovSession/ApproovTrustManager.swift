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
import Alamofire
import Approov

// custom ApproovTrustEvaluator that performs the default evaluation but also restricts connections
// to the dynamic pins provided by Approov
public final class ApproovTrustEvaluator: ServerTrustEvaluating {
    // subject header bytes for different types of public key
    struct Constants {
        static let rsa2048SPKIHeader:[UInt8] = [
            0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00, 0x03, 0x82, 0x01, 0x0f, 0x00
        ]
        static let rsa3072SPKIHeader:[UInt8] = [
            0x30, 0x82, 0x01, 0xa2, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00, 0x03, 0x82, 0x01, 0x8f, 0x00
        ]
        static let rsa4096SPKIHeader:[UInt8]  = [
            0x30, 0x82, 0x02, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00, 0x03, 0x82, 0x02, 0x0f, 0x00
        ]
        static let ecdsaSecp256r1SPKIHeader:[UInt8]  = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
            0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
        ]
        static let ecdsaSecp384r1SPKIHeader:[UInt8]  = [
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
            0x00, 0x22, 0x03, 0x62, 0x00
        ]
    }
    
    // the PKI queue to manage serial access to the PKI initialization
    private static let pkiQueue = DispatchQueue(label: "ApproovService.pki", qos: .userInitiated)
    
    // SPKI headers for both RSA and ECC
    private static var pkiHeaders = [String:[Int:Data]]()
    
    // Indicates if the SPKI headers have been initialized
    private static var isInitialized = false

    /**
     * Initialize the SPKI dictionary.
     */
    private static func initializePKI() {
        pkiQueue.sync {
            if !isInitialized {
                var rsaDict = [Int:Data]()
                rsaDict[2048] = Data(Constants.rsa2048SPKIHeader)
                rsaDict[3072] = Data(Constants.rsa3072SPKIHeader)
                rsaDict[4096] = Data(Constants.rsa4096SPKIHeader)
                var eccDict = [Int:Data]()
                eccDict[256] = Data(Constants.ecdsaSecp256r1SPKIHeader)
                eccDict[384] = Data(Constants.ecdsaSecp384r1SPKIHeader)
                pkiHeaders[kSecAttrKeyTypeRSA as String] = rsaDict
                pkiHeaders[kSecAttrKeyTypeECSECPrimeRandom as String] = eccDict
                isInitialized = true
            }
        }
    }

    // the pin set read once for the connection, or nil if the pins could not be read
    private let approovPins: [String: [String]]?

    /**
     * Construct a new ApproovTrustEvaluator.
     *
     * @param pins is the pin set read for the connection, or nil if the pins could not be read
     */
    init(pins: [String: [String]]?) {
        ApproovTrustEvaluator.initializePKI()
        approovPins = pins
    }
    
    /**
     * SHA256 of given input bytes.
     *
     * @param data is the input data
     * @return SHA256 hash of the data
     */
    private func sha256(data: Data) -> Data {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
    }

    /**
     * Gets the subject public key info (SPKI) header depending on a public key's type and size.
     *
     * @param publicKey is the public key for which the header is being obtained
     * @return the header information
     * @throws if there is a problem
     */
    private func publicKeyInfoHeaderForKey(publicKey: SecKey) throws -> Data {
       guard let publicKeyAttributes = SecKeyCopyAttributes(publicKey) else {
           throw ApproovError.pinningError(message: "Error parsing SPKI header: SecKeyCopyAttributes failure getting key attributes")
       }
       if let keyType = (publicKeyAttributes as NSDictionary).value(forKey: kSecAttrKeyType as String) {
           if let keyLength = (publicKeyAttributes as NSDictionary).value(forKey: kSecAttrKeySizeInBits as String) {
               // find the header
               if let spkiHeader:Data = ApproovTrustEvaluator.pkiHeaders[keyType as! String]?[keyLength as! Int] {
                   return spkiHeader
               }
           }
       }
       throw ApproovError.pinningError(message: "Error parsing SPKI header: unsupported key length or type")
    }
    
    /**
     * Get the SPKI for the given certificate depending on the public key's type and size.
     *
     * @param publicKey is the public key certiticate
     * @return SPKI data
     */
    private func getSPKI(publicKey: SecKey) throws -> Data {
        do {
            // combine the public key header and the public key data to form the public key info
            var spki = try publicKeyInfoHeaderForKey(publicKey: publicKey)
            guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) else {
                throw ApproovError.pinningError(message: "Error creating SPKI: SecKeyCopyExternalRepresentation key is not exportable")
            }
            spki.append(publicKeyData as Data)
            return spki
        } catch let error {
            throw error
        }
    }
    
    /**
     * Perform a trust evaluation using the ServerTrustEvaluating protocol:
     * https://github.com/Alamofire/Alamofire/blob/master/Documentation/AdvancedUsage.md#evaluating-server-trusts-with-servertrustmanager-and-servertrustevaluating
     *
     * @param trust is the SecTrust to evaluate
     * @param host is the host which to evaluate the SecTrust for
     * @throws if the trust evaluation fails
     */
    public func evaluate(_ trust: SecTrust, forHost host: String) throws {
        // firstly we perform the default evaluation as it must also pass this
        try trust.af.performDefaultValidation(forHost: host)
        
        // If the service layer is not enabled (empty-config bypass), skip dynamic pinning
        if !ApproovService.isApproovEnabled() {
            return
        }

        // the pins were read once for this connection; once initialized the SDK always has them, so pins
        // that cannot be read refuse the connection
        guard let approovPins = approovPins else {
            ApproovService.log(.error, "ApproovService: pin verification: pins unavailable for \(host)")
            throw ApproovTrustEvaluator.untrusted("ApproovService: pins unavailable for host \(host)")
        }

        // the pins for the host, looked up without regard to case or a trailing dot; a host that is not
        // listed is not pinned
        let wanted = ApproovService.normalisedHost(host)
        var listed = false
        var pinsForHost: [String] = []
        for (key, pins) in approovPins where key != "*" && ApproovService.normalisedHost(key) == wanted {
            listed = true
            pinsForHost.append(contentsOf: pins)
        }
        if !listed {
            ApproovService.log(.debug, "ApproovService: pin verification \(host) unpinned")
            return
        }
        if pinsForHost.isEmpty {
            // no pins of its own, so the Managed Trust Roots apply, and with none of those either the
            // connection relies on OS trust
            pinsForHost = approovPins["*"] ?? []
            if pinsForHost.isEmpty {
                ApproovTrustManager.warnOfOSTrust(host: wanted, pins: approovPins)
                return
            }
        }

        // iterate over the certificate chain
        for serverPublicKey in trust.af.publicKeys {
            do {
                let spki = try getSPKI(publicKey: serverPublicKey)
                let publicKeyHash = sha256(data: spki)
                let publicKeyHashBase64 = String(data:publicKeyHash.base64EncodedData(), encoding: .utf8)
                for pin in pinsForHost {
                    if publicKeyHashBase64 == pin {
                        ApproovService.log(.debug, "ApproovService: matched pin \(pin) for \(host) from \(pinsForHost.count) pins")
                        return
                    }
                }
            } catch let error {
                // if there is an exception (typically because the certificate type isn't supported to get the SPKI header) then
                // we simply log this on the basis that it might not being pinned to anyway
                ApproovService.log(.info, "ApproovService: skipping pinning for certificate: \(error.localizedDescription)")
            }
        }

        // we didn't find any matching pins
        ApproovService.log(.error, "ApproovService: pin verification failed for \(host) with no match for \(pinsForHost.count) pins")
        throw ApproovTrustEvaluator.untrusted("ApproovService: Public key for host \(host) does not match any Approov pins")
    }

    // the error of a refused connection: Alamofire's server trust failure holding the platform's standard
    // pinning error, never an Approov type, so the app handles it as any certificate failure
    static func untrusted(_ message: String) -> AFError {
        let error = URLError(.serverCertificateUntrusted, userInfo: [NSLocalizedDescriptionKey: message])
        return AFError.serverTrustEvaluationFailed(reason: .trustEvaluationFailed(error: error))
    }
}

/**
 * Custom trust manager to use with Approov that includes dynamic pin checking.
 *
 * See https://alamofire.github.io/Alamofire/Classes/ServerTrustManager.html
 */
public class ApproovTrustManager: ServerTrustManager {
    // the hosts warned of OS trust for the current pin set, guarded by osTrustLock
    private static let osTrustLock = NSLock()
    private static var osTrustWarnings: Set<String> = []
    private static var osTrustPins: [String: [String]] = [:]

    /**
     * Constructs the ApproovTrustManager.
     *
     * @param allHostsMusttBeEvaluated determines whether all host must be evaluated
     * @param evaluators is the dictionary of policies mapped to a particular host
     */
    public override init(allHostsMustBeEvaluated: Bool = false, evaluators: [String: ServerTrustEvaluating]?) {
        if evaluators != nil {
            super.init(allHostsMustBeEvaluated: allHostsMustBeEvaluated, evaluators: evaluators!)
        } else {
            super.init(allHostsMustBeEvaluated: allHostsMustBeEvaluated, evaluators: [:])
        }
    }

    /**
     * Provides the policy for the given host. While Approov is enabled the ApproovTrustEvaluator is
     * always used for the hosts in the Approov pin set, matched without regard to case or a trailing
     * dot, and for every host while the pins cannot be read, so that the connection is refused. Any
     * other host uses the evaluators given at construction.
     *
     * The pinning mutator hook handlePinningShouldProcessRequest is called once for each connection.
     * Alamofire gives only the host here, so the hook gets a request for "https://<host>" with no
     * port, path, query or headers of the original request. If the hook declines, the host uses the
     * evaluators given at construction, and with none of those, the OS default trust evaluation.
     *
     * @param host is the host to be used when searching for a matching policy
     * @return the ServerTrustEvaluating policy to be used
     */
    public override func serverTrustEvaluator(forHost host: String) throws -> ServerTrustEvaluating? {
        if !ApproovService.isApproovEnabled() {
            return try super.serverTrustEvaluator(forHost: host)
        }
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        if let hostURL = components.url,
           !ApproovService.getServiceMutator().handlePinningShouldProcessRequest(URLRequest(url: hostURL)) {
            return try super.serverTrustEvaluator(forHost: host)
        }

        // the pins are read once for the connection and the evaluator checks against that same set
        let approovPins = Approov.getPins("public-key-sha256")
        if let approovPins = approovPins {
            let wanted = ApproovService.normalisedHost(host)
            if !approovPins.keys.contains(where: { $0 != "*" && ApproovService.normalisedHost($0) == wanted }) {
                return try super.serverTrustEvaluator(forHost: host)
            }
        }
        return ApproovTrustEvaluator(pins: approovPins)
    }

    // logs once per host and pin set that a listed host with no pins and no Managed Trust Roots relies on
    // OS trust, naming the host and never a pin
    static func warnOfOSTrust(host: String, pins: [String: [String]]) {
        osTrustLock.lock()
        if osTrustPins != pins {
            osTrustPins = pins
            osTrustWarnings.removeAll()
        }
        let first = osTrustWarnings.insert(host).inserted
        osTrustLock.unlock()
        if first {
            ApproovService.log(.warning, "ApproovService: pin verification \(host) has no pins and no Managed Trust Roots, so its connections rely on OS trust")
        }
    }

    // forgets the OS trust warnings, for tests
    static func resetForTesting() {
        osTrustLock.lock()
        osTrustWarnings.removeAll()
        osTrustPins = [:]
        osTrustLock.unlock()
    }
}
