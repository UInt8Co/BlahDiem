/// An application's public profile: the client software that connects to any DC, its
/// optional bot, OAuth client data, push proxies, enabled versions and attribute access.
///
/// The identity, not a DC, names the application. Its MTProto `api_id` and `api_hash`
/// derive from the identity ID; see ``ApplicationWirePair``.
public struct ApplicationProfile: BlahProfile {
  /// CBOR field keys in the map at ``BlahProfile/application`` in the signed profile
  /// content.
  public static let cborKeyKind: UInt64 = UserProfile.cborKeyKind
  public static let cborKeyName: UInt64 = UserProfile.cborKeyHome + 1
  public static let cborKeyDownloadURL: UInt64 = cborKeyName + 1
  public static let cborKeyBot: UInt64 = cborKeyDownloadURL + 1
  public static let cborKeyOAuth: UInt64 = cborKeyBot + 1
  public static let cborKeyPush: UInt64 = cborKeyOAuth + 1
  public static let cborKeyVersions: UInt64 = cborKeyPush + 1
  public static let cborKeyAttributeAccess: UInt64 = cborKeyVersions + 1

  public static let maximumNameBytes = 256
  public static let maximumURLBytes = 2048
  public static let maximumRedirectURIs = 16
  public static let maximumClientKeys = 8
  public static let maximumVersions = 256
  public static var domainCount: ClosedRange<Int> { 1...ProfileFields.maximumDomains }

  /// The application's bot: an identity hosted by a DC.
  public struct Bot: Hashable, Sendable {
    /// CBOR field keys.
    public static let cborKeyID: UInt64 = 0
    public static let cborKeyDC: UInt64 = 1

    /// The bot's identity ID.
    public var id: Digest
    /// The identity ID of the bot's home DC.
    public var dc: Digest

    public init(id: Digest, dc: Digest) {
      self.id = id
      self.dc = dc
    }
  }

  /// A public key for `private_key_jwt` client assertions (RFC 7523).
  public struct ClientKey: Hashable, Sendable {
    /// CBOR field keys.
    public static let cborKeyKeyID: UInt64 = 0
    public static let cborKeyAlgorithm: UInt64 = 1
    public static let cborKeyRawRepresentation: UInt64 = 2
    public static let maximumKeyIDBytes = 128

    /// A JWS algorithm. Raw values are wire codes, matching Diem's key algorithms.
    public enum Algorithm: UInt64, Hashable, Sendable, CaseIterable {
      /// JWS `EdDSA` with a 32-byte Ed25519 public key. Legacy.
      case edDSA = 1
      /// JWS `ES256` with a 65-byte SEC1 uncompressed P-256 public key. Legacy.
      case es256 = 2
      /// JWS `ES384` with a 97-byte SEC1 uncompressed P-384 public key.
      case es384 = 7

      /// Whether the algorithm is a legacy one, `EdDSA` or `ES256`: a published profile
      /// listing such a key still decodes and verifies, but new content cannot list one.
      public var isLegacy: Bool {
        switch self {
        case .edDSA, .es256: true
        case .es384: false
        }
      }
    }

    /// The JWS `kid` that selects this key, unique within the profile.
    public var keyID: String
    public var algorithm: Algorithm
    public var rawRepresentation: [UInt8]

    public init(keyID: String, algorithm: Algorithm, rawRepresentation: [UInt8]) {
      self.keyID = keyID
      self.algorithm = algorithm
      self.rawRepresentation = rawRepresentation
    }

    var isValid: Bool {
      guard (1...Self.maximumKeyIDBytes).contains(keyID.utf8.count),
        keyID.utf8.allSatisfy({ (33...126).contains($0) })
      else { return false }
      return switch algorithm {
      case .edDSA: rawRepresentation.count == 32
      case .es256: rawRepresentation.count == 65 && rawRepresentation[0] == 4
      case .es384: rawRepresentation.count == 97 && rawRepresentation[0] == 4
      }
    }
  }

  /// OAuth client data for Sign in with Blah.
  public struct OAuth: Hashable, Sendable {
    /// CBOR field keys.
    public static let cborKeyPublicClient: UInt64 = 0
    public static let cborKeyRedirectURIs: UInt64 = 1
    public static let cborKeyClientKeys: UInt64 = 2

    /// Whether the client holds no credentials and must use PKCE.
    public var publicClient: Bool
    /// The exact redirect URIs the client may use.
    public var redirectURIs: [String]
    /// Keys for `private_key_jwt` client authentication. New content lists only `ES384`
    /// keys; a published profile may still list legacy `EdDSA` and `ES256` ones.
    public var clientKeys: [ClientKey]

    public init(publicClient: Bool, redirectURIs: [String], clientKeys: [ClientKey] = []) {
      self.publicClient = publicClient
      self.redirectURIs = redirectURIs
      self.clientKeys = clientKeys
    }
  }

  /// The application's push reverse proxies.
  public struct Push: Hashable, Sendable {
    /// CBOR field keys.
    public static let cborKeyCredentialsURL: UInt64 = 0
    public static let cborKeyAPNS: UInt64 = 1
    public static let cborKeyWebPush: UInt64 = 2

    /// Apple Push Notification service proxy endpoints.
    public struct APNS: Hashable, Sendable {
      /// CBOR field keys.
      public static let cborKeyTopic: UInt64 = 0
      public static let cborKeyProductionURL: UInt64 = 1
      public static let cborKeySandboxURL: UInt64 = 2
      public static let maximumTopicBytes = 255

      /// The `apns-topic`: the app's bundle ID.
      public var topic: String
      public var productionURL: String
      public var sandboxURL: String

      public init(topic: String, productionURL: String, sandboxURL: String) {
        self.topic = topic
        self.productionURL = productionURL
        self.sandboxURL = sandboxURL
      }
    }

    /// The Web Push proxy.
    public struct WebPush: Hashable, Sendable {
      /// CBOR field keys.
      public static let cborKeyProxyURL: UInt64 = 0
      public static let cborKeyVAPIDPublicKey: UInt64 = 1

      public var proxyURL: String
      /// The application server's VAPID key: a 65-byte SEC1 uncompressed P-256 key.
      public var vapidPublicKey: [UInt8]

      public init(proxyURL: String, vapidPublicKey: [UInt8]) {
        self.proxyURL = proxyURL
        self.vapidPublicKey = vapidPublicKey
      }
    }

    /// Where a DC obtains its stand-in provider credentials.
    public var credentialsURL: String
    public var apns: APNS?
    public var webPush: WebPush?

    public init(credentialsURL: String, apns: APNS? = nil, webPush: WebPush? = nil) {
      self.credentialsURL = credentialsURL
      self.apns = apns
      self.webPush = webPush
    }
  }

  /// What ordinary user sessions of the application may do with the attributes it stores on
  /// peers. Raw values are wire codes.
  public enum AttributeAccess: UInt64, Hashable, Sendable, CaseIterable {
    /// User sessions may read the attributes.
    case read = 1
    /// User sessions may read and write the attributes.
    case readWrite = 2
  }

  public struct Content: Hashable, Sendable {
    /// The application's domains. The first names it to DCs and OAuth.
    public var domains: [DomainName]
    /// The display name.
    public var name: String
    /// An HTTPS page where users obtain the application.
    public var downloadURL: String?
    public var bot: Bot?
    public var oauth: OAuth?
    public var push: Push?
    /// Strictly increasing version boundaries; see ``isEnabled(version:)``.
    /// `nil` enables every version and an empty list enables none.
    public var versions: [Int64]?
    /// What user sessions of the application may do with its attributes on peers. `nil`
    /// gives them no access; a published code this build does not know also decodes as `nil`.
    public var attributeAccess: AttributeAccess?

    public init(
      domains: [DomainName], name: String, downloadURL: String? = nil, bot: Bot? = nil,
      oauth: OAuth? = nil, push: Push? = nil, versions: [Int64]? = nil,
      attributeAccess: AttributeAccess? = nil
    ) {
      self.domains = domains
      self.name = name
      self.downloadURL = downloadURL
      self.bot = bot
      self.oauth = oauth
      self.push = push
      self.versions = versions
      self.attributeAccess = attributeAccess
    }

    /// Whether `version` is enabled. Each boundary starts a range that runs up to the
    /// next one; ranges alternate enabled and disabled, starting enabled. Versions below
    /// the first boundary are disabled; the last range runs to `Int64.max`.
    public func isEnabled(version: Int64) -> Bool {
      guard let versions else { return true }
      var low = 0
      var high = versions.count
      while low < high {
        let mid = (low + high) / 2
        if versions[mid] <= version { low = mid + 1 } else { high = mid }
      }
      return low % 2 == 1
    }

    init(fields: ProfileFields) throws(BlahError) {
      let e = BlahError.invalidProfile
      let a = try HostedRecord.blah(fields)
      typealias P = ApplicationProfile
      guard try HostedRecord.kind(of: a) == .application,
        (P.cborKeyName...P.cborKeyVersions).allSatisfy({ a[$0] != nil })
      else { throw e }
      func optional<T>(_ value: CBOR, _ read: (CBOR) throws(BlahError) -> T) throws(BlahError) -> T? {
        value == .null ? nil : try read(value)
      }
      func url(_ value: CBOR) throws(BlahError) -> String { try value.text(e) }
      var attributeAccess: AttributeAccess?
      if let value = a[P.cborKeyAttributeAccess], value != .null {
        // A code from a later version grants nothing here.
        attributeAccess = AttributeAccess(rawValue: try value.unsigned(e))
      }
      self.init(
        domains: fields.domains,
        name: try a[P.cborKeyName]!.text(e),
        downloadURL: try optional(a[P.cborKeyDownloadURL]!, url),
        bot: try optional(a[P.cborKeyBot]!) { value throws(BlahError) in
          let b = try value.record(e, requiredKeys: Bot.cborKeyID..<(Bot.cborKeyDC + 1))
          return Bot(id: try b[Bot.cborKeyID]!.digest(e), dc: try b[Bot.cborKeyDC]!.digest(e))
        },
        oauth: try optional(a[P.cborKeyOAuth]!) { value throws(BlahError) in
          let o = try value.record(
            e, requiredKeys: OAuth.cborKeyPublicClient..<(OAuth.cborKeyClientKeys + 1))
          guard case .bool(let publicClient) = o[OAuth.cborKeyPublicClient]! else { throw e }
          var redirectURIs: [String] = []
          for uri in try o[OAuth.cborKeyRedirectURIs]!.array(e) { redirectURIs.append(try uri.text(e)) }
          var keys: [ClientKey] = []
          for entry in try o[OAuth.cborKeyClientKeys]!.array(e) {
            let k = try entry.record(
              e, requiredKeys: ClientKey.cborKeyKeyID..<(ClientKey.cborKeyRawRepresentation + 1))
            guard let algorithm = ClientKey.Algorithm(
              rawValue: try k[ClientKey.cborKeyAlgorithm]!.unsigned(e))
            else { throw e }
            keys.append(ClientKey(keyID: try k[ClientKey.cborKeyKeyID]!.text(e), algorithm: algorithm,
              rawRepresentation: try k[ClientKey.cborKeyRawRepresentation]!.bytes(e)))
          }
          return OAuth(publicClient: publicClient, redirectURIs: redirectURIs, clientKeys: keys)
        },
        push: try optional(a[P.cborKeyPush]!) { value throws(BlahError) in
          let p = try value.record(e, requiredKeys: Push.cborKeyCredentialsURL..<(Push.cborKeyWebPush + 1))
          return Push(
            credentialsURL: try url(p[Push.cborKeyCredentialsURL]!),
            apns: try optional(p[Push.cborKeyAPNS]!) { value throws(BlahError) in
              typealias A = Push.APNS
              let r = try value.record(e, requiredKeys: A.cborKeyTopic..<(A.cborKeySandboxURL + 1))
              return A(topic: try r[A.cborKeyTopic]!.text(e),
                productionURL: try url(r[A.cborKeyProductionURL]!),
                sandboxURL: try url(r[A.cborKeySandboxURL]!))
            },
            webPush: try optional(p[Push.cborKeyWebPush]!) { value throws(BlahError) in
              typealias W = Push.WebPush
              let r = try value.record(e, requiredKeys: W.cborKeyProxyURL..<(W.cborKeyVAPIDPublicKey + 1))
              return W(proxyURL: try url(r[W.cborKeyProxyURL]!),
                vapidPublicKey: try r[W.cborKeyVAPIDPublicKey]!.bytes(e, count: 65))
            })
        },
        versions: try optional(a[P.cborKeyVersions]!) { value throws(BlahError) in
          var versions: [Int64] = []
          for entry in try value.array(e) {
            switch entry {
            case .unsigned(let n):
              guard let n = Int64(exactly: n) else { throw e }
              versions.append(n)
            case .negative(let n): versions.append(n)
            default: throw e
            }
          }
          return versions
        },
        attributeAccess: attributeAccess)
      try validate()
    }

    /// The signed fields of new content. Decoding accepts legacy client keys so published
    /// profiles keep verifying, but content built from here lists only `ES384` keys.
    var fields: ProfileFields {
      get throws(BlahError) {
        try validate()
        guard !(oauth?.clientKeys.contains(where: { $0.algorithm.isLegacy }) ?? false) else {
          throw .invalidProfile
        }
        typealias P = ApplicationProfile
        func optional<T>(_ value: T?, _ encode: (T) -> CBOR) -> CBOR { value.map(encode) ?? .null }
        var blah: [UInt64: CBOR] = [
          P.cborKeyKind: .unsigned(ProfileKind.application.rawValue),
          P.cborKeyName: .text(name),
          P.cborKeyDownloadURL: optional(downloadURL, CBOR.text),
          P.cborKeyBot: optional(bot) {
            .record([Bot.cborKeyID: .bytes($0.id.bytes), Bot.cborKeyDC: .bytes($0.dc.bytes)])
          },
          P.cborKeyOAuth: optional(oauth) {
            .record([
              OAuth.cborKeyPublicClient: .bool($0.publicClient),
              OAuth.cborKeyRedirectURIs: .array($0.redirectURIs.map(CBOR.text)),
              OAuth.cborKeyClientKeys: .array($0.clientKeys.map {
                .record([
                  ClientKey.cborKeyKeyID: .text($0.keyID),
                  ClientKey.cborKeyAlgorithm: .unsigned($0.algorithm.rawValue),
                  ClientKey.cborKeyRawRepresentation: .bytes($0.rawRepresentation),
                ])
              }),
            ])
          },
          P.cborKeyPush: optional(push) {
            .record([
              Push.cborKeyCredentialsURL: .text($0.credentialsURL),
              Push.cborKeyAPNS: optional($0.apns) {
                .record([
                  Push.APNS.cborKeyTopic: .text($0.topic),
                  Push.APNS.cborKeyProductionURL: .text($0.productionURL),
                  Push.APNS.cborKeySandboxURL: .text($0.sandboxURL),
                ])
              },
              Push.cborKeyWebPush: optional($0.webPush) {
                .record([
                  Push.WebPush.cborKeyProxyURL: .text($0.proxyURL),
                  Push.WebPush.cborKeyVAPIDPublicKey: .bytes($0.vapidPublicKey),
                ])
              },
            ])
          },
          P.cborKeyVersions: optional(versions) {
            .array($0.map { $0 < 0 ? .negative($0) : .unsigned(UInt64($0)) })
          },
        ]
        if let attributeAccess {
          blah[P.cborKeyAttributeAccess] = .unsigned(attributeAccess.rawValue)
        }
        return HostedRecord.fields(domains: domains, blah: blah)
      }
    }

    private func validate() throws(BlahError) {
      try HostedRecord.validate(domains: domains, count: ApplicationProfile.domainCount)
      guard (1...ApplicationProfile.maximumNameBytes).contains(name.utf8.count),
        downloadURL.map(ApplicationProfile.isHTTPSURL) ?? true
      else { throw .invalidProfile }
      if let oauth {
        let keyIDs = Set(oauth.clientKeys.map { $0.keyID })
        guard (1...ApplicationProfile.maximumRedirectURIs).contains(oauth.redirectURIs.count),
          Set(oauth.redirectURIs).count == oauth.redirectURIs.count,
          oauth.redirectURIs.allSatisfy(ApplicationProfile.isRedirectURI),
          oauth.clientKeys.count <= ApplicationProfile.maximumClientKeys,
          keyIDs.count == oauth.clientKeys.count, oauth.clientKeys.allSatisfy({ $0.isValid })
        else { throw .invalidProfile }
      }
      if let push {
        guard ApplicationProfile.isHTTPSURL(push.credentialsURL) else { throw .invalidProfile }
        if let apns = push.apns {
          guard (1...Push.APNS.maximumTopicBytes).contains(apns.topic.utf8.count),
            apns.topic.utf8.allSatisfy({ (33...126).contains($0) }),
            ApplicationProfile.isHTTPSURL(apns.productionURL),
            ApplicationProfile.isHTTPSURL(apns.sandboxURL)
          else { throw .invalidProfile }
        }
        if let webPush = push.webPush {
          guard ApplicationProfile.isHTTPSURL(webPush.proxyURL),
            webPush.vapidPublicKey.count == 65, webPush.vapidPublicKey[0] == 4
          else { throw .invalidProfile }
        }
      }
      if let versions {
        try ApplicationProfile.validate(versions: versions)
      }
    }
  }

  public let record: ProfileRecord
  public let content: Content

  public init(record: ProfileRecord) throws(BlahError) {
    content = try Content(fields: record.fields)
    self.record = record
  }

  /// The signed fields of `content`. Throws ``BlahError/invalidProfile`` for invalid content,
  /// including a legacy client key: an application replaces those with `ES384` keys before
  /// its next content or domain change.
  public static func fields(for content: Content) throws(BlahError) -> ProfileFields {
    try content.fields
  }

  /// Replaces the domains, of which an application keeps at least one.
  public static func content(_ content: Content, replacingDomains domains: [DomainName])
    throws(BlahError) -> Content
  {
    var next = content
    next.domains = domains
    _ = try next.fields
    return next
  }

  /// An application is not hosted by a DC.
  public var home: Home? { nil }
  /// The display name.
  public var name: String { content.name }
  /// The MTProto `api_id` and `api_hash` derived from this identity.
  public var wirePair: ApplicationWirePair { ApplicationWirePair(application: id) }
  /// Whether `version` is enabled; see ``Content/isEnabled(version:)``.
  public func isEnabled(version: Int64) -> Bool { content.isEnabled(version: version) }

  /// Throws ``BlahError/invalidProfile`` unless `versions` is strictly increasing and
  /// has at most ``maximumVersions`` boundaries.
  public static func validate(versions: [Int64]) throws(BlahError) {
    guard versions.count <= maximumVersions,
      zip(versions, versions.dropFirst()).allSatisfy({ $0 < $1 })
    else { throw .invalidProfile }
  }

  /// An absolute `https` URL with a host, no userinfo and no fragment, of printable ASCII.
  static func isHTTPSURL(_ url: String) -> Bool {
    withSpan(Array(url.utf8), isHTTPSURL)
  }

  private static func isHTTPSURL(_ span: Span<UInt8>) -> Bool {
    guard (1...maximumURLBytes).contains(span.count),
      Self.hasAllowedURLCharacters(span),
      Self.matchesLiteral(span, at: 0, "https://")
    else { return false }
    let restStart = 8
    let queryIndex = Self.firstIndex(of: 0x3F, in: span, from: restStart) ?? span.count
    let slashIndex = Self.firstIndex(of: 0x2F, in: span, from: restStart, to: queryIndex) ?? queryIndex
    return Self.isValidHTTPSAuthority(span, from: restStart, to: slashIndex)
  }

  /// Whether `uri` is a safe OAuth redirect URI:
  /// - `https://` with a valid host (no userinfo),
  /// - loopback-only `http://127.0.0.1` or `http://[::1]` (optional port, no userinfo), or
  /// - a reverse-DNS custom scheme containing `.` with a non-empty path (no userinfo),
  /// with printable ASCII only, no fragments (`#`), no backslashes (`\`), at most
  /// ``maximumURLBytes`` bytes, and no reserved OAuth query parameters (`code`, `state`,
  /// `iss`, `error`).
  public static func isValidRedirectURI(_ uri: String) -> Bool {
    withSpan(Array(uri.utf8), isValidRedirectURI)
  }

  private static func isValidRedirectURI(_ span: Span<UInt8>) -> Bool {
    guard (1...maximumURLBytes).contains(span.count),
      Self.hasAllowedURLCharacters(span),
      let colon = Self.firstIndex(of: 0x3A, in: span, from: 0),
      colon > 0, colon + 1 < span.count,
      Self.isASCIIAlpha(span[0])
    else { return false }
    for i in 1..<colon {
      let b = span[i]
      guard Self.isASCIIAlpha(b) || Self.isASCIIDigit(b) || b == 0x2B || b == 0x2D || b == 0x2E
      else { return false }
    }

    let restStart = colon + 1
    let queryMark = Self.firstIndex(of: 0x3F, in: span, from: restStart)
    let beforeQueryEnd = queryMark ?? span.count
    if let queryMark {
      guard !Self.hasReservedOAuthQueryParam(span, from: queryMark + 1, to: span.count) else {
        return false
      }
    }

    if Self.matchesASCIILowercase(span, from: 0, to: colon, "https") {
      guard beforeQueryEnd - restStart >= 2,
        span[restStart] == 0x2F, span[restStart + 1] == 0x2F
      else { return false }
      let authorityStart = restStart + 2
      let slash = Self.firstIndex(of: 0x2F, in: span, from: authorityStart, to: beforeQueryEnd)
        ?? beforeQueryEnd
      return Self.isValidHTTPSAuthority(span, from: authorityStart, to: slash)
    }

    if Self.matchesASCIILowercase(span, from: 0, to: colon, "http") {
      guard beforeQueryEnd - restStart >= 2,
        span[restStart] == 0x2F, span[restStart + 1] == 0x2F
      else { return false }
      let authorityStart = restStart + 2
      let slash = Self.firstIndex(of: 0x2F, in: span, from: authorityStart, to: beforeQueryEnd)
        ?? beforeQueryEnd
      return Self.isValidLoopbackAuthority(span, from: authorityStart, to: slash)
    }

    // Native app reverse-DNS scheme (RFC 8252 §7.1): must contain '.', no leading/trailing
    // or consecutive '.', and must have a non-empty path (no userinfo if authority present).
    var sawDot = false
    for i in 0..<colon {
      if span[i] == 0x2E {
        guard i > 0, i + 1 < colon, span[i - 1] != 0x2E else { return false }
        sawDot = true
      }
    }
    guard sawDot else { return false }

    if beforeQueryEnd - restStart >= 2, span[restStart] == 0x2F, span[restStart + 1] == 0x2F {
      let authorityStart = restStart + 2
      guard let slash = Self.firstIndex(of: 0x2F, in: span, from: authorityStart, to: beforeQueryEnd)
      else { return false }
      for i in authorityStart..<slash {
        if span[i] == 0x40 { return false }
      }
      return true
    }
    return beforeQueryEnd > restStart
  }

  static func isRedirectURI(_ uri: String) -> Bool {
    isValidRedirectURI(uri)
  }

  private static func isASCIIAlpha(_ b: UInt8) -> Bool {
    (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b)
  }

  private static func isASCIIDigit(_ b: UInt8) -> Bool {
    (0x30...0x39).contains(b)
  }

  private static func isASCIIHex(_ b: UInt8) -> Bool {
    isASCIIDigit(b) || (0x41...0x46).contains(b) || (0x61...0x66).contains(b)
  }

  /// Borrows `bytes` as a `Span`. `Array.span` needs the macOS/iOS 26 runtime; this works on
  /// every deployment target BlahDiem declares.
  private static func withSpan<R>(_ bytes: [UInt8], _ body: (Span<UInt8>) -> R) -> R {
    bytes.withUnsafeBufferPointer { body(Span(_unsafeElements: $0)) }
  }

  private static func hexValue(_ b: UInt8) -> UInt8? {
    if (0x30...0x39).contains(b) { return b - 0x30 }
    if (0x41...0x46).contains(b) { return b - 0x41 + 10 }
    if (0x61...0x66).contains(b) { return b - 0x61 + 10 }
    return nil
  }

  private static func hasAllowedURLCharacters(_ span: Span<UInt8>) -> Bool {
    for i in span.indices {
      let b = span[i]
      guard (0x21...0x7E).contains(b), b != 0x23, b != 0x5C else { return false }
    }
    return true
  }

  private static func firstIndex(
    of target: UInt8, in span: Span<UInt8>, from start: Int, to end: Int? = nil
  ) -> Int? {
    let limit = end ?? span.count
    var i = start
    while i < limit {
      if span[i] == target { return i }
      i += 1
    }
    return nil
  }

  private static func matchesLiteral(_ span: Span<UInt8>, at start: Int, _ literal: String) -> Bool {
    let target = Array(literal.utf8)
    guard start + target.count <= span.count else { return false }
    for i in 0..<target.count {
      if span[start + i] != target[i] { return false }
    }
    return true
  }

  private static func matchesASCIILowercase(
    _ span: Span<UInt8>, from start: Int, to end: Int, _ expected: String
  ) -> Bool {
    let target = Array(expected.utf8)
    guard end - start == target.count else { return false }
    for i in 0..<target.count {
      let b = span[start + i]
      let lower = (0x41...0x5A).contains(b) ? (b | 0x20) : b
      if lower != target[i] { return false }
    }
    return true
  }

  private static func isValidPort(_ span: Span<UInt8>, from start: Int, to end: Int) -> Bool {
    let length = end - start
    guard (1...5).contains(length), (0x31...0x39).contains(span[start]) else { return false }
    var value = 0
    for i in start..<end {
      let b = span[i]
      guard isASCIIDigit(b) else { return false }
      value = value * 10 + Int(b - 0x30)
    }
    return value <= 65_535
  }

  private static func isValidHTTPSAuthority(_ span: Span<UInt8>, from start: Int, to end: Int) -> Bool {
    guard start < end else { return false }
    for i in start..<end {
      if span[i] == 0x40 { return false }
    }
    if span[start] == 0x5B {
      guard let close = firstIndex(of: 0x5D, in: span, from: start + 1, to: end),
        close > start + 1
      else { return false }
      for i in (start + 1)..<close {
        let b = span[i]
        guard isASCIIHex(b) || b == 0x3A else { return false }
      }
      if close + 1 == end { return true }
      guard span[close + 1] == 0x3A else { return false }
      return isValidPort(span, from: close + 2, to: end)
    }
    let hostEnd: Int
    if let colon = firstIndex(of: 0x3A, in: span, from: start, to: end) {
      guard isValidPort(span, from: colon + 1, to: end) else { return false }
      hostEnd = colon
    } else {
      hostEnd = end
    }
    guard hostEnd > start else { return false }
    // Allow DNS hostnames and IPv4 addresses; reject empty labels, leading dot, and brackets.
    var sawHostChar = false
    for i in start..<hostEnd {
      let b = span[i]
      if b == 0x2E {
        guard i > start, span[i - 1] != 0x2E else { return false }
      } else if isASCIIAlpha(b) || isASCIIDigit(b) || b == 0x2D {
        sawHostChar = true
      } else {
        return false
      }
    }
    return sawHostChar
  }

  private static func isValidLoopbackAuthority(_ span: Span<UInt8>, from start: Int, to end: Int) -> Bool {
    guard start < end else { return false }
    for i in start..<end {
      if span[i] == 0x40 { return false }
    }
    if span[start] == 0x5B {
      guard matchesLiteral(span, at: start, "[::1]") else { return false }
      let after = start + 5
      if after == end { return true }
      guard span[after] == 0x3A else { return false }
      return isValidPort(span, from: after + 1, to: end)
    }
    guard matchesLiteral(span, at: start, "127.0.0.1") else { return false }
    let after = start + 9
    if after == end { return true }
    guard span[after] == 0x3A else { return false }
    return isValidPort(span, from: after + 1, to: end)
  }

  private static func hasReservedOAuthQueryParam(_ span: Span<UInt8>, from start: Int, to end: Int) -> Bool {
    var cursor = start
    while cursor <= end {
      let amp = firstIndex(of: 0x26, in: span, from: cursor, to: end) ?? end
      let eq = firstIndex(of: 0x3D, in: span, from: cursor, to: amp) ?? amp
      if eq > cursor, isReservedOAuthParamName(span, from: cursor, to: eq) {
        return true
      }
      if amp == end { break }
      cursor = amp + 1
    }
    return false
  }

  private static func isReservedOAuthParamName(_ span: Span<UInt8>, from start: Int, to end: Int) -> Bool {
    // Longest reserved parameter name is "state"/"error" (5 bytes); percent-encoded at most 15 bytes.
    guard end - start <= 15 else { return false }
    var decoded: [UInt8] = []
    decoded.reserveCapacity(end - start)
    var i = start
    while i < end {
      let b = span[i]
      if b == 0x25, i + 2 < end, let hi = hexValue(span[i + 1]), let lo = hexValue(span[i + 2]) {
        decoded.append((hi << 4) | lo)
        i += 3
      } else {
        decoded.append(b)
        i += 1
      }
    }
    return withSpan(decoded) { Self.isReservedName($0, count: decoded.count) }
  }

  private static func isReservedName(_ nameSpan: Span<UInt8>, count: Int) -> Bool {
    switch count {
    case 3: return matchesLiteral(nameSpan, at: 0, "iss")
    case 4: return matchesLiteral(nameSpan, at: 0, "code")
    case 5: return matchesLiteral(nameSpan, at: 0, "state") || matchesLiteral(nameSpan, at: 0, "error")
    default: return false
    }
  }
}

/// The MTProto `api_id` and `api_hash` of an application, derived from its identity ID.
///
/// With `d = SHA-256("Blah/app-id:1" ‖ id)`, `apiID` is bit 30 set over the low 30 bits of
/// the big-endian `d[0..<4]`, and `apiHash` is the lowercase hex of `d[4..<20]`. Derived IDs
/// are at least ``firstAPIID``, above every DC-local legacy ID. Neither value is secret.
///
/// - Important: Because ``apiID`` truncates the hash to 30 bits (~2^15 birthday collision
///   bound, ~2^30 preimage collision bound), verifiers must **never** treat ``apiID`` alone
///   as an authenticating application identifier. Always pin the full 256-bit
///   ``applicationID`` (and/or verify both ``apiID`` and ``apiHash`` alongside the pinned
///   discovery domain).
public struct ApplicationWirePair: Hashable, Sendable {
  /// The derivation's domain-separation prefix.
  public static let context = Array("Blah/app-id:1".utf8)
  /// The smallest derived `api_id`.
  public static let firstAPIID: Int32 = 0x4000_0000

  /// The 256-bit Diem identity ID this wire pair derives from.
  public let applicationID: Digest
  /// The 30-bit derived MTProto `api_id` (with bit 30 set). Never rely on `apiID` alone
  /// to identify an application without pinning ``applicationID``.
  public let apiID: Int32
  /// 32 lowercase hexadecimal digits (128 bits of the derivation digest).
  public let apiHash: String

  public init(application id: Digest) {
    applicationID = id
    let d = SHA2.sha256(Self.context + id.bytes)
    let prefix = d[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
    apiID = Int32(bitPattern: UInt32(bitPattern: Self.firstAPIID) | (prefix & 0x3FFF_FFFF))
    let digits = Array("0123456789abcdef".utf8)
    var hex: [UInt8] = []
    hex.reserveCapacity(32)
    for byte in d[4..<20] {
      hex.append(digits[Int(byte >> 4)])
      hex.append(digits[Int(byte & 15)])
    }
    apiHash = String(decoding: hex, as: UTF8.self)
  }

  /// Whether `apiID` and `apiHash` match this application's full derived wire pair
  /// (158 bits total), comparing `apiHash` in constant time.
  public func matches(apiID: Int32, apiHash: String) -> Bool {
    guard self.apiID == apiID else { return false }
    return constantTimeEqual(Array(self.apiHash.utf8), Array(apiHash.utf8))
  }
}
