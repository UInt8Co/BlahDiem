import BlahDiem
import DiemWeb
import JavaScriptKit

/// Public profile facts. Decimal strings preserve all wire integers exactly.
@JS public struct ProfileInfo {
  public let id: String
  public let kind: String
  public let generation: String
  public let revision: String
  public let notBefore: String
  public let expiresAt: String
  public let lapsed: Bool
  public let domains: [String]
  public let home: ProfileHomeInfo?
  /// Decoded content, present only for `application` profiles.
  public let application: ApplicationInfo?
  /// Recommended bot trait slugs, present only for `bot` profiles.
  public let recommendedTraits: [String]?
  /// The identity key's Diem encoding, as `seeds.identity` and `seeds.succession` expect it.
  public let identityKey: [UInt8]

  public init(id: String, kind: String, generation: String, revision: String,
    notBefore: String, expiresAt: String, lapsed: Bool, domains: [String], home: ProfileHomeInfo?,
    application: ApplicationInfo? = nil, recommendedTraits: [String]? = nil,
    identityKey: [UInt8]) {
    self.id = id; self.kind = kind; self.generation = generation; self.revision = revision
    self.notBefore = notBefore; self.expiresAt = expiresAt; self.lapsed = lapsed
    self.domains = domains; self.home = home; self.application = application
    self.recommendedTraits = recommendedTraits
    self.identityKey = identityKey
  }
}

@JS public struct ProfileHomeInfo {
  public let dc: String
  public let account: String?
  public let epoch: String

  public init(dc: String, account: String?, epoch: String) {
    self.dc = dc; self.account = account; self.epoch = epoch
  }
}

@JS public struct ApplicationBotInfo {
  public let id: String
  public let dc: String

  public init(id: String, dc: String) { self.id = id; self.dc = dc }
}

@JS public struct ApplicationClientKeyInfo {
  public let keyID: String
  /// JWS algorithm: `ES384`, or `EdDSA` or `ES256` in profiles published before them.
  public let algorithm: String
  public let publicKey: [UInt8]

  public init(keyID: String, algorithm: String, publicKey: [UInt8]) {
    self.keyID = keyID; self.algorithm = algorithm; self.publicKey = publicKey
  }
}

@JS public struct ApplicationOAuthInfo {
  public let publicClient: Bool
  public let redirectURIs: [String]
  public let clientKeys: [ApplicationClientKeyInfo]

  public init(publicClient: Bool, redirectURIs: [String], clientKeys: [ApplicationClientKeyInfo]) {
    self.publicClient = publicClient; self.redirectURIs = redirectURIs; self.clientKeys = clientKeys
  }
}

@JS public struct ApplicationAPNSInfo {
  public let topic: String
  public let productionURL: String
  public let sandboxURL: String

  public init(topic: String, productionURL: String, sandboxURL: String) {
    self.topic = topic; self.productionURL = productionURL; self.sandboxURL = sandboxURL
  }
}

@JS public struct ApplicationWebPushInfo {
  public let proxyURL: String
  public let vapidPublicKey: [UInt8]

  public init(proxyURL: String, vapidPublicKey: [UInt8]) {
    self.proxyURL = proxyURL; self.vapidPublicKey = vapidPublicKey
  }
}

@JS public struct ApplicationPushInfo {
  public let credentialsURL: String
  public let apns: ApplicationAPNSInfo?
  public let webPush: ApplicationWebPushInfo?

  public init(credentialsURL: String, apns: ApplicationAPNSInfo?, webPush: ApplicationWebPushInfo?) {
    self.credentialsURL = credentialsURL; self.apns = apns; self.webPush = webPush
  }
}

/// An application profile's decoded content. Version boundaries are decimal strings.
@JS public struct ApplicationInfo {
  public let name: String
  public let downloadURL: String?
  public let bot: ApplicationBotInfo?
  public let oauth: ApplicationOAuthInfo?
  public let push: ApplicationPushInfo?
  public let versions: [String]?
  /// `read`, `readWrite`, or nil when user sessions have no access.
  public let attributeAccess: String?

  public init(name: String, downloadURL: String?, bot: ApplicationBotInfo?,
    oauth: ApplicationOAuthInfo?, push: ApplicationPushInfo?, versions: [String]?,
    attributeAccess: String?) {
    self.name = name; self.downloadURL = downloadURL; self.bot = bot
    self.oauth = oauth; self.push = push; self.versions = versions
    self.attributeAccess = attributeAccess
  }

  init(_ content: ApplicationProfile.Content) {
    self.init(name: content.name, downloadURL: content.downloadURL,
      bot: content.bot.map { ApplicationBotInfo(id: $0.id.description, dc: $0.dc.description) },
      oauth: content.oauth.map { oauth in
        ApplicationOAuthInfo(publicClient: oauth.publicClient, redirectURIs: oauth.redirectURIs,
          clientKeys: oauth.clientKeys.map { key in
            ApplicationClientKeyInfo(keyID: key.keyID,
              algorithm: clientKeyAlgorithm(key.algorithm), publicKey: key.rawRepresentation)
          })
      },
      push: content.push.map { push in
        ApplicationPushInfo(credentialsURL: push.credentialsURL,
          apns: push.apns.map {
            ApplicationAPNSInfo(topic: $0.topic, productionURL: $0.productionURL, sandboxURL: $0.sandboxURL)
          },
          webPush: push.webPush.map {
            ApplicationWebPushInfo(proxyURL: $0.proxyURL, vapidPublicKey: $0.vapidPublicKey)
          })
      },
      versions: content.versions.map { $0.map(String.init) },
      attributeAccess: content.attributeAccess.map(attributeAccessName))
  }

  func content(domains: [DomainName]) throws -> ApplicationProfile.Content {
    ApplicationProfile.Content(
      domains: domains,
      name: name,
      downloadURL: downloadURL,
      bot: try bot.map {
        ApplicationProfile.Bot(id: try digest(hex: $0.id), dc: try digest(hex: $0.dc))
      },
      oauth: try oauth.map { oauth in
        ApplicationProfile.OAuth(
          publicClient: oauth.publicClient,
          redirectURIs: oauth.redirectURIs,
          clientKeys: try oauth.clientKeys.map { key in
            ApplicationProfile.ClientKey(
              keyID: key.keyID,
              algorithm: try clientKeyAlgorithm(key.algorithm),
              rawRepresentation: key.publicKey)
          })
      },
      push: push.map { push in
        ApplicationProfile.Push(
          credentialsURL: push.credentialsURL,
          apns: push.apns.map {
            ApplicationProfile.Push.APNS(
              topic: $0.topic, productionURL: $0.productionURL, sandboxURL: $0.sandboxURL)
          },
          webPush: push.webPush.map {
            ApplicationProfile.Push.WebPush(
              proxyURL: $0.proxyURL, vapidPublicKey: $0.vapidPublicKey)
          })
      },
      versions: try versions.map { try $0.map(parseVersion) },
      attributeAccess: try attributeAccess.map(parseAttributeAccess))
  }
}

/// The JWS name of a client key's algorithm. Stored profiles still list EdDSA and ES256 keys;
/// they display and verify, while new content takes only ES384.
func clientKeyAlgorithm(_ algorithm: ApplicationProfile.ClientKey.Algorithm) -> String {
  switch algorithm {
  case .edDSA: "EdDSA"
  case .es256: "ES256"
  case .es384: "ES384"
  }
}

private func clientKeyAlgorithm(_ name: String) throws -> ApplicationProfile.ClientKey.Algorithm {
  switch name {
  case "EdDSA": .edDSA
  case "ES256": .es256
  case "ES384": .es384
  default: throw BlahError.invalidProfile
  }
}

private func attributeAccessName(_ access: ApplicationProfile.AttributeAccess) -> String {
  switch access {
  case .read: "read"
  case .readWrite: "readWrite"
  }
}

private func parseAttributeAccess(_ name: String) throws -> ApplicationProfile.AttributeAccess {
  switch name {
  case "read": .read
  case "readWrite": .readWrite
  default: throw BlahError.invalidProfile
  }
}

private func hexNibble(_ byte: UInt8) throws -> UInt8 {
  switch byte {
  case 0x30...0x39: byte - 0x30
  case 0x61...0x66: byte - 0x61 + 10
  default: throw BlahError.invalidProfile
  }
}

private func digest(hex: String) throws -> Digest {
  let utf8 = Array(hex.utf8)
  guard utf8.count == 64 else { throw BlahError.invalidProfile }
  var bytes: [UInt8] = []
  bytes.reserveCapacity(32)
  var index = 0
  while index < 64 {
    let hi = try hexNibble(utf8[index])
    let lo = try hexNibble(utf8[index + 1])
    bytes.append((hi << 4) | lo)
    index += 2
  }
  return try Digest(bytes: bytes)
}

private func parseVersion(_ text: String) throws -> Int64 {
  let utf8 = Array(text.utf8)
  guard let first = utf8.first else { throw BlahError.invalidProfile }
  let negative = first == 0x2D
  let start = negative ? 1 : 0
  guard start < utf8.count else { throw BlahError.invalidProfile }
  if negative {
    guard utf8[start] != 0x30 else { throw BlahError.invalidProfile }
  } else if utf8.count > 1 {
    guard utf8[start] != 0x30 else { throw BlahError.invalidProfile }
  }
  for byte in utf8[start...] {
    guard (0x30...0x39).contains(byte) else { throw BlahError.invalidProfile }
  }
  guard let value = Int64(text) else { throw BlahError.invalidProfile }
  return value
}

/// The MTProto `api_id` and `api_hash` derived from an application identity.
@JS public struct ApplicationWirePairInfo {
  public let apiID: Double
  public let apiHash: String

  public init(apiID: Double, apiHash: String) { self.apiID = apiID; self.apiHash = apiHash }
}

/// Derives an application's wire pair from its 32-byte identity ID. The caller decides
/// whether that identity is a verified application; see `verifyProfile`.
@JS public func applicationWirePair(id: [UInt8]) throws(JSException) -> ApplicationWirePairInfo {
  do {
    let pair = ApplicationWirePair(application: try Digest(bytes: id))
    return ApplicationWirePairInfo(apiID: Double(pair.apiID), apiHash: pair.apiHash)
  } catch {
    throw JSException(message: blahBridgeError(error))
  }
}

/// Verifies public profiles without a discovery domain or any private keys.
@JS public func verifyProfile(encoding: [UInt8], now: Double,
  crypto: JSObject) async throws(JSException) -> ProfileInfo {
  do {
    guard let time = seconds(now) else {
      throw BlahError.invalidProfile
    }
    let profile = try await AnyBlahProfile(verifying: encoding,
      using: BrowserBackend(now: time, crypto: crypto))
    let kind: String
    switch profile {
    case .user: kind = "user"
    case .channel: kind = "channel"
    case .community: kind = "community"
    case .bot: kind = "bot"
    case .stickerSet: kind = "stickerSet"
    case .dc: kind = "dc"
    case .application: kind = "application"
    }
    var application: ApplicationInfo?
    if case .application(let content) = profile.content { application = ApplicationInfo(content) }
    var recommendedTraits: [String]?
    if case .bot(let content) = profile.content { recommendedTraits = content.recommendedTraits }
    return ProfileInfo(id: profile.id.description, kind: kind,
      generation: String(profile.generation), revision: String(profile.revision),
      notBefore: String(profile.validity.notBefore), expiresAt: String(profile.validity.expiresAt),
      lapsed: !profile.validity.contains(time), domains: profile.domains.map { $0.name },
      home: profile.home.map {
        ProfileHomeInfo(dc: $0.dc.description, account: $0.account.map(String.init), epoch: String($0.epoch))
      }, application: application, recommendedTraits: recommendedTraits,
      identityKey: profile.identityKey.key.encoding)
  } catch {
    throw JSException(message: blahBridgeError(error))
  }
}
