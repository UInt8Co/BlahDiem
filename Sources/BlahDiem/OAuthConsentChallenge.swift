/// A one-attempt consent to an OAuth authorization-code request.
///
/// The device signs it only when it equals the app and permissions the user reviewed.
/// For Diem applications (`appID >= ApplicationWirePair.firstAPIID`), the challenge binds
/// the application's 256-bit Diem identity ID (``appIdentityID``) and primary discovery
/// domain (``appDomain``) and requires `appID` to match ``ApplicationWirePair/apiID``.
public struct OAuthConsentChallenge: BlahStatement {
  /// The wire record version for OAuth consent challenges.
  public static let wireVersion: UInt64 = 2

  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = BlahTag.cborKeyTag
  public static let cborKeyVersion: UInt64 = BlahTag.cborKeyVersion
  public static let cborKeyDCDomain: UInt64 = 2
  public static let cborKeyDCID: UInt64 = 3
  public static let cborKeyNonce: UInt64 = 4
  public static let cborKeyExpiresAt: UInt64 = 5
  public static let cborKeyAppID: UInt64 = 6
  public static let cborKeyAppName: UInt64 = 7
  public static let cborKeyAppVersion: UInt64 = 8
  public static let cborKeyRedirectURI: UInt64 = 9
  public static let cborKeyScopes: UInt64 = 10
  public static let cborKeyCodeChallenge: UInt64 = 11
  public static let cborKeyState: UInt64 = 12
  public static let cborKeyOIDCNonce: UInt64 = 13
  public static let cborKeyAppIdentityID: UInt64 = 14
  public static let cborKeyAppDomain: UInt64 = 15

  private var extensionFields = CBOR.Record()

  public let dc: DCAddress
  public let nonce: [UInt8]
  public let expiresAt: UInt64
  public let appID: UInt64
  public let appName: String
  public let appVersion: UInt64
  public let redirectURI: String
  /// Distinct scopes in ascending order.
  public let scopes: [String]
  /// The PKCE code challenge: 43 base64url characters.
  public let codeChallenge: String
  public let state: String
  public let oidcNonce: String
  /// The 256-bit Diem identity ID of a Diem application (`appID >= ApplicationWirePair.firstAPIID`);
  /// `nil` for DC-local legacy applications.
  public let appIdentityID: Digest?
  /// The primary discovery domain of a Diem application; present iff ``appIdentityID`` is.
  public let appDomain: DomainName?

  public init(
    dc: DCAddress, nonce: [UInt8], expiresAt: UInt64, appID: UInt64, appName: String,
    appVersion: UInt64, redirectURI: String, scopes: [String], codeChallenge: String,
    state: String, oidcNonce: String,
    appIdentityID: Digest? = nil, appDomain: DomainName? = nil
  ) throws(BlahError) {
    guard nonce.count == 32, expiresAt <= UInt64(Int64.max), appID > 0,
      appID <= UInt64(Int32.max), appVersion <= UInt64(Int64.max),
      !appName.isEmpty, appName.utf8.count <= 256,
      ApplicationProfile.isValidRedirectURI(redirectURI),
      !scopes.isEmpty, scopes.count <= 16,
      scopes == Array(Set(scopes)).sorted(),
      scopes.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 64 }),
      codeChallenge.utf8.count == 43,
      codeChallenge.utf8.allSatisfy({
        (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0)
          || $0 == 45 || $0 == 95
      }), state.utf8.count <= 1024, oidcNonce.utf8.count <= 1024
    else { throw .invalidChallenge }
    if appID >= UInt64(ApplicationWirePair.firstAPIID) {
      guard let appIdentityID, appDomain != nil,
        UInt64(ApplicationWirePair(application: appIdentityID).apiID) == appID
      else { throw .invalidChallenge }
    } else {
      guard appIdentityID == nil, appDomain == nil else { throw .invalidChallenge }
    }
    self.dc = dc
    self.nonce = nonce
    self.expiresAt = expiresAt
    self.appID = appID
    self.appName = appName
    self.appVersion = appVersion
    self.redirectURI = redirectURI
    self.scopes = scopes
    self.codeChallenge = codeChallenge
    self.state = state
    self.oidcNonce = oidcNonce
    self.appIdentityID = appIdentityID
    self.appDomain = appDomain
  }

  /// A consent challenge bound to a verified Diem ``ApplicationProfile``'s 256-bit
  /// identity ID, primary discovery domain, derived `api_id` and display name.
  public init(
    dc: DCAddress, nonce: [UInt8], expiresAt: UInt64, application: ApplicationProfile,
    appVersion: UInt64, redirectURI: String, scopes: [String], codeChallenge: String,
    state: String, oidcNonce: String
  ) throws(BlahError) {
    guard let primaryDomain = application.domains.first else { throw .invalidChallenge }
    try self.init(
      dc: dc, nonce: nonce, expiresAt: expiresAt, appID: UInt64(application.wirePair.apiID),
      appName: application.name, appVersion: appVersion, redirectURI: redirectURI, scopes: scopes,
      codeChallenge: codeChallenge, state: state, oidcNonce: oidcNonce,
      appIdentityID: application.id, appDomain: primaryDomain)
  }

  /// Decodes a statement from its proof value.
  public init(value: CBOR) throws(BlahError) {
    let e = BlahError.invalidChallenge
    let a = try value.record(
      tag: .oauthConsent, version: Self.wireVersion,
      requiredKeys: Self.cborKeyTag..<(Self.cborKeyAppDomain + 1), error: e)
    var scopes: [String] = []
    for scope in try a[Self.cborKeyScopes]!.array(e) { scopes.append(try scope.text(e)) }
    let appIdentityID: Digest? = a[Self.cborKeyAppIdentityID]! == .null
      ? nil : try a[Self.cborKeyAppIdentityID]!.digest(e)
    let appDomain: DomainName? = a[Self.cborKeyAppDomain]! == .null
      ? nil : try a[Self.cborKeyAppDomain]!.domain(e)
    try self.init(
      dc: CBOR.dcAddress(a, domain: Self.cborKeyDCDomain, id: Self.cborKeyDCID, error: e),
      nonce: a[Self.cborKeyNonce]!.bytes(e),
      expiresAt: a[Self.cborKeyExpiresAt]!.unsigned(e), appID: a[Self.cborKeyAppID]!.unsigned(e),
      appName: a[Self.cborKeyAppName]!.text(e),
      appVersion: a[Self.cborKeyAppVersion]!.unsigned(e),
      redirectURI: a[Self.cborKeyRedirectURI]!.text(e), scopes: scopes,
      codeChallenge: a[Self.cborKeyCodeChallenge]!.text(e), state: a[Self.cborKeyState]!.text(e),
      oidcNonce: a[Self.cborKeyOIDCNonce]!.text(e),
      appIdentityID: appIdentityID, appDomain: appDomain)
    extensionFields = a.extensions(above: Self.cborKeyAppDomain)
  }

  /// The proof value: the canonical record.
  public var value: CBOR {
    CBOR.record(
      [
        Self.cborKeyTag: .unsigned(BlahTag.oauthConsent.rawValue),
        Self.cborKeyVersion: .unsigned(Self.wireVersion), Self.cborKeyDCDomain: .text(dc.domain.name),
        Self.cborKeyDCID: .bytes(dc.id.bytes),
        Self.cborKeyNonce: .bytes(nonce), Self.cborKeyExpiresAt: .unsigned(expiresAt),
        Self.cborKeyAppID: .unsigned(appID), Self.cborKeyAppName: .text(appName),
        Self.cborKeyAppVersion: .unsigned(appVersion), Self.cborKeyRedirectURI: .text(redirectURI),
        Self.cborKeyScopes: .array(scopes.map(CBOR.text)),
        Self.cborKeyCodeChallenge: .text(codeChallenge), Self.cborKeyState: .text(state),
        Self.cborKeyOIDCNonce: .text(oidcNonce),
        Self.cborKeyAppIdentityID: appIdentityID.map { .bytes($0.bytes) } ?? .null,
        Self.cborKeyAppDomain: appDomain.map { .text($0.name) } ?? .null,
      ], retaining: extensionFields
    )
  }

  /// Whether this challenge is cryptographically bound to `application`'s 256-bit identity
  /// ID, derived `api_id` and primary discovery domain.
  public func matches(application: ApplicationProfile) -> Bool {
    appIdentityID == application.id && appDomain == application.domains.first
      && appID == UInt64(application.wirePair.apiID)
  }

  /// Requires a live challenge from the identity's home DC.
  public func validate<I: Identity>(for identity: I, following dcSuccession: DCSuccession?)
    throws(BlahError) where I.Profile: BlahProfile
  {
    try identity.requireLive(until: expiresAt)
    try identity.requireHome(dc.id, following: dcSuccession)
  }
}
