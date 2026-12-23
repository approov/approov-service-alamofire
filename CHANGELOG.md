# Changelog

All notable changes to this package will be documented in this file.

The format is based on Keep a Changelog and this project adheres to Semantic Versioning.


## [3.7.1] - 2026-12-23

### Fixed
- The `URLSession` delegate of an `ApproovSession` answers `isKind(of:)` for the class of its `SessionDelegate`, as the `SessionDelegate` did in 3.5.x. A tool that finds the delegate of a session by its class, such as network instrumentation, finds it again. In 3.7.0 such a tool did not find it.
- The `@query` component now includes its leading `?`, as RFC 9421 requires.
- The package signs a URL with a host and no path, such as `https://api.example.com?a=1`, with the path `/`, which is how URLSession sends it. Before, a backend that rebuilds `@path`, `@request-target` or `@target-uri` from the request it received could not verify the signature.
- The `@target-uri` component no longer includes the user name and password of a URL such as `https://user:password@api.example.com`. URLSession does not send them, so a backend could not verify the signature.


## [3.7.0] - 2026-12-01

Entries marked **Breaking** need a source change. See [upgrading from 3.5.x](README.md#upgrading-from-35x).

### Changed
- Uses Approov iOS SDK 3.7.0, which requires iOS 12.0 or later. The minimum iOS version is now 12.0.
- **Breaking:** A mutator hook that throws anything other than a `URLError` fails the request with a `URLError` (`.unknown`) naming the hook, with your error as its underlying error. Alamofire gives it to your app inside `AFError.requestAdaptationFailed(error:)`, or `AFError.sessionTaskFailed(error:)` for a redirect. A `URLError` you throw reaches your app unchanged. The standard decisions still throw `ApproovError`.
- **Breaking:** A connection that Approov pinning refuses fails with `AFError.serverTrustEvaluationFailed` holding a `URLError` (`.serverCertificateUntrusted`), not `ApproovError.pinningError`. Code that matched `pinningError` needs to match the `URLError`.
- **Breaking:** A required body digest that cannot be generated, or an unsupported signature algorithm, fails the request with a `URLError` instead of `ApproovError.permanentError`.
- A failed secure string fetch no longer fails the request. The status name replaces the placeholder, such as `Api-Key: REJECTED`, so a backend that checks the value must expect it. A value that is not a secure string key (`UNKNOWN_KEY`) is left as your app wrote it, as in 3.5.x. See [secure strings](ADVANCED.md#secure-strings).
- APIs added with `approov api -add <domain> -noApproovToken` receive their secure strings.
- A failed token fetch only affects requests to your Approov API domains, the hosts in your pin set. Requests to other hosts are sent unchanged.
- `NO_APPROOV_SERVICE` sends the request with an empty token header and the trace header.
- If your mutator lets a request that is not https (`BAD_URL`) proceed, the package sends it as your app wrote it. It adds no token or trace header and no signature. Your mutator's `handleInterceptorProcessedRequest` is not called for it. `CLOSE_FAILURE` still fails the request.
- With `setUseApproovStatusIfNoToken(shouldUse: true)` the token header holds the status name, such as `NO_NETWORK`, and network failures proceed instead of failing.
- Pins are matched to a host regardless of case. A domain with no pins and no Managed Trust Roots connects on OS trust with a warning. Pins that cannot be read refuse the connection.
- Every log line follows `setLoggingLevel`, and the loggable token is logged at `.debug` only.
- A missing install or account signature is logged as a warning once per process, and a request sent unsigned as an error once per process. Later occurrences are logged at debug level.
- Each redirect is protected afresh for its target: the package removes what it added and fetches a token for the target URL. This includes a redirect handler set on a request with `redirect(using:)`. A redirect that your mutator refuses fails the request with your error, inside `AFError.sessionTaskFailed(error:)`. See [redirects](ADVANCED.md#redirects).
- On a redirect, the package substitutes query parameters only if the follow-up URL is the URL of your app's request. The package sends other follow-up URLs as the server wrote them. This includes a redirect that changes only the path, such as an added trailing slash: the backend then receives the placeholder. Header substitution does not change.
- The `httpAdditionalHeaders` of the session's configuration are read for token binding and secure string substitution.
- Your mutator's `handlePinningShouldProcessRequest` is called for each new connection, with a request that holds only the scheme and host. See [connection validation](ADVANCED.md#connection-validation).
- WebSockets are not supported. See [WebSockets](ADVANCED.md#websockets).

### Added
- The standard mutators `.CLOSE_FAILURE`, the default, which keeps the 3.5.x decisions, and `.ALWAYS_PROCEED`, which never aborts a request. Install one with `ApproovService.setServiceMutator(.ALWAYS_PROCEED)`. See [what happens by default](ADVANCED.md#what-happens-by-default).
- The names shared by all Approov packages: `setTokenHeader(header:prefix:)`, `getTokenHeader()`, `getTokenPrefix()`, `setTraceIDHeader(header:)`, `getTraceIDHeader()`, `getUseApproovStatusIfNoToken()`, `isApproovServiceEnabled()`, `isApproovProtectionEnabled()` and `setInstallAttributes(_:)`.
- `getSubstitutionHeaders()`, `getSubstitutionQueryParams()` and `updateRequestWithApproov(request:sessionConfig:)`.
- `ApproovService.getServerAdjustedCurrentTimeMS()`, the current time adjusted to the Approov servers' clock where the Approov SDK provides it, otherwise the device clock. Message signatures take their `created` and `expires` times from it.
- `SignatureParametersFactory.setUseInstallAndAccountMessageSigning()` adds the account signature to the install signature. See [message signing](ADVANCED.md#message-signing).
- `ApproovDefaultMessageSigning.combined()` and `combined(decisions:)` give a signer that adds both the install and the account signature and makes the decisions you pass, for example `ApproovDefaultMessageSigning.combined(decisions: .ALWAYS_PROCEED)`. Pass a mutator that does not sign: if you pass a signer, only its decisions are used.
- The getters of `ApproovRequestMutations` are public, so a custom mutator can read what the package changed.
- The fields of `ApproovUpdateResponse` are public to read.

### Deprecated
- `setApproovHeader`, `setApproovTraceIDHeader` and `getApproovTraceIDHeader`. Use the shared names above.
- `ApproovServiceMutatorDefault`. Use `.DEFAULT`, as in `ApproovService.setServiceMutator(.DEFAULT)`.
- `ApproovInterceptorExtensions`, `setApproovInterceptorExtensions` and `getApproovInterceptorExtensions` stay deprecated and still work. Use `ApproovServiceMutator` and `setServiceMutator`.

### Removed
- **Breaking:** `prefetch()`. Remove the call.

### Fixed
- Message signing signs the target URI as it is sent, without a fragment. An explicit default port (`:443`, `:80`) is sent and signed, so do not write one. See [message signing](ADVANCED.md#message-signing).
- `getLastARC()` makes no token fetch of its own.
- Requests in flight at once with different binding header values each receive a token bound to their own value. The package matches the binding header name without regard to case.
- A body redirected with 307 or 308 keeps its `Content-Digest`.
- The error for a failed token fetch shows the URL without user info, query or fragment.
- The token fetch no longer runs on the session's queue, so a slow fetch no longer holds up the responses and redirects of other requests on the same `ApproovSession`.
- An `Interceptor` subclass that you give to `ApproovSession` keeps its own `adapt` and `retry`. See [interceptors](ADVANCED.md#interceptors).

## [3.5.7] - 2026-11-28

### Fixed
- Message signing fails open. The package logs an error and sends the request unsigned if the account (HS256) signature is missing. It does the same if it cannot decode the ES256 signature or serialize a signature header. A required body digest that cannot be generated, an unsupported signing algorithm and malformed signature parameters still fail the request.

### Changed
- The Approov user property includes the package version, `approov-service-alamofire/<version>`.
- The README has a quickstart and an `initialize(config:)` example with error handling.

## [3.5.6] - 2026-06-12

### Added
- `initialize(config:comment:)` now accepts an optional `comment` parameter forwarded to the native SDK, supporting `options:` startup flags and `reinit` flows.
- Bypass mode: passing an empty `config` string initializes the service layer without enabling the native Approov SDK; a subsequent call with a valid config upgrades to protected mode.
- `isInitialized()` public API exposing service-layer initialization state (distinct from `isApproovEnabled()`).
- `SECURITY.md` with version support table and vulnerability reporting instructions.
- GitHub Actions CI workflow (`build_and_test.yml`) for automated builds and mini-SDK contract tests.
- Mini-SDK integration tests covering initialization scenarios: valid config, empty config, empty→valid upgrade, valid→empty (ignored), same-config reinit, different-config rejection with state preservation, mutator reset, and SDK method guards in bypass mode.

### Changed
- Commit-last initialization pattern: service-layer state is only modified after the SDK confirms success, preserving the current operating mode on failure.
- Valid-then-empty guard: once initialized with a valid config, subsequent empty-config calls are silently ignored (no downgrade from protected to bypass mode).
- Trust manager performs OS-level certificate validation (`performDefaultValidation`) even in bypass mode; dynamic pinning skipped when SDK is not enabled.

### Fixed
- Removed stale Android/OkHttpClient reference from `ApproovService.swift` doc comment.
- Corrected grammar and clarified supported version table in `SECURITY.md`.

## [3.5.5] - 2026-03-06

### Fixed
- Made `loggingLevel` thread-safe with a dedicated `loggingQueue` to prevent data races on concurrent reads/writes.
- Gated all `os_log` calls in `ApproovTrustManager` behind `ApproovService.loggingLevel` so that `setLoggingLevel` controls all package logging consistently.
- Fixed logging level guard mismatch in `ApproovDefaultMessageSigning` (`.info` → `.error`) and gated additional debug logs.

### Added
- Added `REFERENCE.md` and `USAGE.md` documentation to match other Approov Swift service layers.
- Separated `CHANGELOG.md` from the primary README for better discoverability.
- Introduced `ApproovServiceMutator` interface to allow customizing the behavior of the `ApproovService` during attestation and interception flows without forking the project.
- Added `setUseApproovStatusIfNoToken` configuration to `ApproovService`. When enabled, failure reasons (like `mitm_detected` or `no_network`) are placed in the Approov-Token header if a request proceeds without a valid token.
- Added `setLoggingLevel(_ level: ApproovLogLevel)` configuration for fine-grained control over the package's internal `os_log` statements. Supports `.off`, `.error`, `.warning`, `.info`, and `.debug`.
### Changed
- `ApproovDefaultMessageSigning` now gracefully skips signing and proceeds with the request without throwing an error if the install message signature is unavailable.
- `ApproovDefaultMessageSigning` now implements `ApproovServiceMutator` instead of `ApproovInterceptorExtensions`.
- `ApproovDefaultMessageSigning` now checks for the configured Approov token header via an internal synchronized accessor instead of assuming `Approov-Token`.
### Deprecated
- `ApproovInterceptorExtensions` was replaced by the much more robust `ApproovServiceMutator` protocol. The deprecated `setApproovInterceptorExtensions` API now forwards to `setServiceMutator` for backward compatibility.
### Removed
- `setProceedOnNetworkFailure()` has been removed. Use the `ApproovServiceMutator` instead to customize behavior on network failures. See [service mutators](ADVANCED.md#service-mutators) for how to implement a custom mutator.
