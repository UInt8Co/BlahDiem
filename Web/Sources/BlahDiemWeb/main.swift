import BlahDiem
import DiemWeb
import JavaScriptKit
import JavaScriptEventLoop

// Diem's web library supplies the WebCrypto `BrowserBackend`, the byte bridges, hosting,
// generic device linking and their `@JS` exports; this executable adds Blah's operations.
// The WASM target is single-threaded; each call retains its own signer.

/// Decimal strings preserve 64-bit identifiers across the JavaScript boundary.
@JS public struct IdentityRequest {
  public let operation: String
  public let domain: String
  public let profile: [UInt8]
  public let now: Double
  public let dc: [UInt8]
  public let dcDomain: String
  public let generation: String
  public let profileLifetime: Double
  public let deviceLifetime: Double
  public let account: String?
  public let device: [UInt8]?
  public let challenge: [UInt8]?
  public let query: [UInt8]?
  public let keyID: String?
  public let sessionID: String?
  public let expiresAt: Double?
  public let kind: String
  public let challengeKind: String?
  public let approvedChallenge: [UInt8]?
  public let domains: [String]?
  public let fields: [UInt8]?
  /// The caller's own user profile, for a relayed invocation proof: its identity and home
  /// epoch are signed as the acting user (statement version 2).
  public let actorProfile: [UInt8]?
  /// For `prove`: the connected DC's current profile. When it carries the DC's succession
  /// (key 6), a home naming the DC's predecessor proves for it until the legacy cutoff.
  /// For `repoint`: the successor DC's profile, fetched from `dcDomain`, which the home's DC
  /// ID must follow to `dc` (`DCProfile.following`).
  public let dcProfile: [UInt8]?

  public init(operation: String, domain: String, profile: [UInt8], now: Double, dc: [UInt8], dcDomain: String, generation: String, profileLifetime: Double, deviceLifetime: Double, account: String?, device: [UInt8]?, challenge: [UInt8]?, query: [UInt8]?, keyID: String?, sessionID: String?, expiresAt: Double?, kind: String, challengeKind: String?, approvedChallenge: [UInt8]?, domains: [String]? = nil, fields: [UInt8]? = nil, actorProfile: [UInt8]? = nil, dcProfile: [UInt8]? = nil) {
    self.operation = operation
    self.domain = domain
    self.profile = profile
    self.now = now
    self.dc = dc
    self.dcDomain = dcDomain
    self.generation = generation
    self.profileLifetime = profileLifetime
    self.deviceLifetime = deviceLifetime
    self.account = account
    self.device = device
    self.challenge = challenge
    self.query = query
    self.keyID = keyID
    self.sessionID = sessionID
    self.expiresAt = expiresAt
    self.kind = kind
    self.challengeKind = challengeKind
    self.approvedChallenge = approvedChallenge
    self.domains = domains
    self.fields = fields
    self.actorProfile = actorProfile
    self.dcProfile = dcProfile
  }
}

@JS public struct DeviceInfo {
  public let id: String
  public let key: [UInt8]
  public let current: Bool
  public let notBefore: Double
  public let expiresAt: Double

  public init(id: String, key: [UInt8], current: Bool, notBefore: Double, expiresAt: Double) {
    self.id = id
    self.key = key
    self.current = current
    self.notBefore = notBefore
    self.expiresAt = expiresAt
  }
}

@JS public struct IdentityResult {
  public let id: String
  public let namespace: String
  public let domains: [String]
  public let profile: [UInt8]
  public let proof: [UInt8]
  public let account: String
  public let notBefore: Double
  public let expiresAt: Double
  public let devices: [DeviceInfo]

  public init(id: String, namespace: String, domains: [String], profile: [UInt8], proof: [UInt8], account: String, notBefore: Double, expiresAt: Double, devices: [DeviceInfo]) {
    self.id = id
    self.namespace = namespace
    self.domains = domains
    self.profile = profile
    self.proof = proof
    self.account = account
    self.notBefore = notBefore
    self.expiresAt = expiresAt
    self.devices = devices
  }
}

JavaScriptEventLoop.installGlobalExecutor()
@JS public func identityOperation(input: IdentityRequest, crypto: JSObject) async throws(JSException) -> IdentityResult {
    do {
      guard let now = seconds(input.now),
        let generation = UInt64(input.generation), generation > 0,
        let profileLifetime = UInt64(exactly: input.profileLifetime), profileLifetime > 0,
        let deviceLifetime = UInt64(exactly: input.deviceLifetime), deviceLifetime >= profileLifetime,
        deviceLifetime <= 9_007_199_254_740_991 - now else {
        throw BlahError.invalidProfile
      }
      // Only an invocation proof names an acting user.
      guard input.actorProfile == nil || (input.operation == "prove" && input.challengeKind == "invocation")
      else { throw BlahError.invalidChallenge }
      guard input.dcProfile == nil || input.operation == "prove" || input.operation == "repoint"
      else { throw BlahError.invalidProfile }
      let backend = BrowserBackend(now: now, crypto: crypto)
      // The crypto object's keys, held in JavaScript, name their algorithms by length: new
      // identities are ML-DSA-65 and devices ML-DSA-65 or P-384, while a restored legacy
      // identity or stored P-256 device still signs (`restoring: nil` uses the key as held,
      // where the generating overload refuses legacy algorithms); proofs end at the cutoff.
      let deviceKey = try await DevicePrivateKey(
        backend.makePrivateKey(backend.signingAlgorithm(role: "device"), for: .device, restoring: nil))
      let identityKey = input.operation != "prove" && !bytes(crypto.publicKey!("identity")).isEmpty
        ? try await IdentityPrivateKey(
          backend.makePrivateKey(backend.signingAlgorithm(role: "identity"), for: .identity, restoring: nil)) : nil
      let dc = try Digest(bytes: input.dc)
      let domain = input.domain
      let kind = input.kind
      var identity: BasicIdentity<AnyBlahProfile>
      if input.operation == "succeed" {
        // The successor's first profile: the verified predecessor's kind, domains, home epoch
        // and account, homed at `dc` (the home DC's current ID) and naming the predecessor.
        // Only an Ed25519 identity is succeeded, by an ML-DSA-65 one; the home DC accepts it.
        let predecessor = try await AnyBlahProfile(verifying: input.profile, using: backend)
        guard let identityKey else { throw DiemError.identityKeyRequired }
        guard predecessor.identityKey.key.algorithm == .ed25519,
          identityKey.publicKey.key.algorithm == .mlDSA65,
          !deviceKey.publicKey.key.algorithm.isLegacy
        else { throw BlahError.invalidProfile }
        identity = try await BasicIdentity(AnyBlahProfile.Content(succeeding: predecessor, homeDC: dc),
          identityKey: identityKey, deviceKey: deviceKey,
          profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
      } else if input.operation == "create" {
        var created: HostedProfile
        if let fields = input.fields {
          // Exactly the caller's content, whatever its home epoch and account; only the
          // home delegation is re-stamped, as `renew` does.
          created = try HostedProfile(AnyBlahProfile.Content(fields: ProfileFields(encoding: fields)), kind: kind)
          guard let home = created.home, created.domains.contains(where: { $0.name == domain })
          else { throw BlahError.wrongHome }
          created.home = Home(dc: home.dc, epoch: home.epoch, expiresAt: backend.now + deviceLifetime, account: home.account)
        } else {
          created = try HostedProfile(kind: kind,
            home: Home(dc: dc, epoch: 1, expiresAt: backend.now + deviceLifetime),
            domains: [DomainName(domain)])
        }
        let content = try created.content
        guard let identityKey else { throw DiemError.identityKeyRequired }
        identity = try await BasicIdentity(content, identityKey: identityKey, deviceKey: deviceKey,
          profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
      } else {
        var profile = try AnyBlahProfile(encoding: input.profile)
        if input.operation == "enroll" {
          guard let identityKey else { throw DiemError.identityKeyRequired }
          profile = try await profile.enrolling(deviceKey, identityKey: identityKey,
            profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
        }
        identity = try await BasicIdentity(profile: profile,
          deviceKey: deviceKey, identityKey: identityKey,
          profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
      }
      var hosted = try HostedProfile(identity.profile, kind: kind)
      guard let home = hosted.home, hosted.domains.contains(where: { $0.name == domain })
      else { throw BlahError.wrongHome }
      // Custody works wherever the identity is hosted; only acting as this DC's account,
      // or numbering it, requires `dc` to be its home.
      let atHome = home.dc == dc
      var proof: [UInt8] = []
      switch input.operation {
      case "renew":
        hosted.home = Home(dc: home.dc, epoch: home.epoch, expiresAt: backend.now + deviceLifetime, account: home.account)
        try await identity.renew()
        try await identity.update(hosted.content)
      case "enroll":
        hosted.home = Home(dc: home.dc, epoch: home.epoch, expiresAt: backend.now + deviceLifetime, account: home.account)
        try await identity.update(hosted.content)
      case "home":
        // A home change is a new hosting: a later epoch at `dc`, which allocates its own account.
        guard kind == "user", !atHome, home.epoch < UInt64.max else { throw BlahError.wrongHome }
        hosted.home = Home(dc: dc, epoch: home.epoch + 1, expiresAt: backend.now + deviceLifetime)
        try await identity.update(hosted.content)
      case "repoint":
        // The home DC re-keyed: an ordinary revision naming its successor ID at the same
        // epoch and account, which the DC takes as the same hosting, never as a move. No
        // seed is needed, so a seedless device or an identity that succeeded before its DC
        // re-points this way.
        guard let encoding = input.dcProfile, home.dc != dc else { throw BlahError.wrongHome }
        let followed = try await DCProfile(encoding: encoding).following(
          pinned: DCAddress(domain: DomainName(input.dcDomain), id: home.dc), using: backend)
        guard followed.id == dc else { throw BlahError.wrongHome }
        hosted.home = Home(dc: dc, epoch: home.epoch, expiresAt: backend.now + deviceLifetime, account: home.account)
        try await identity.update(hosted.content)
      case "domains":
        guard let names = input.domains, !names.isEmpty else { throw BlahError.invalidName }
        try await identity.update(identity.profile.content.replacingDomains(names.map { try DomainName($0) }))
      case "account":
        guard atHome else { throw BlahError.wrongHome }
        guard let account = Int64(input.account ?? ""), account > 0,
          home.account == nil || home.account == account else { throw BlahError.wrongNamespace }
        hosted.home = Home(dc: home.dc, epoch: home.epoch, expiresAt: home.expiresAt, account: account)
        try await identity.update(hosted.content)
      case "removeDevice":
        try await identity.remove(Digest(bytes: input.device ?? []))
      case "addDevice":
        try await identity.add(DevicePublicKey(PublicKey(encoding: input.device ?? [])))
      case "prove":
        // The connected DC's own succession, when it has re-keyed since this home was named.
        var dcSuccession: DCSuccession?
        if let encoding = input.dcProfile {
          let dcProfile = try DCProfile(encoding: encoding)
          guard dcProfile.id == dc else { throw BlahError.wrongHome }
          dcSuccession = try await dcProfile.verifiedSuccession(using: backend)
        }
        let relayedInvocation =
          input.challengeKind == "invocation" && identity.profile.allowsRelayedInvocation
        let homeFollowed = atHome || dcSuccession?.homes(home.dc, at: dc, time: backend.now) == true
        guard homeFollowed || relayedInvocation
        else { throw BlahError.wrongHome }
        proof = try await proveChallenge(input, identity: identity, home: home, connectedDC: dc,
          dcSuccession: dcSuccession, backend: backend)
      case "create", "succeed", "inspect": break
      default: throw BlahError.invalidProfile
      }
      // An identity hosted elsewhere has no namespace at `dc`.
      var namespace = ""
      if hosted.home?.dc == dc {
        namespace = try ClientNamespace(profile: identity.profile,
          dc: DCAddress(domain: DomainName(input.dcDomain), id: dc), generation: generation).identifier
      }
      return IdentityResult(id: identity.id.description, namespace: namespace, domains: identity.profile.domains.map { $0.name },
        profile: identity.profile.encoding, proof: proof,
        account: hosted.home?.account.map(String.init) ?? "",
        notBefore: Double(identity.profile.validity.notBefore),
        expiresAt: Double(identity.profile.validity.expiresAt),
        devices: deviceInfo(identity))
    } catch {
      throw JSException(message: blahBridgeError(error))
    }
}

func deviceInfo(_ identity: some Identity) -> [DeviceInfo] {
  identity.profile.devices.map { certificate in
    DeviceInfo(id: certificate.device.id.description, key: certificate.device.key.encoding,
      current: certificate.device == identity.deviceKey.publicKey,
      notBefore: Double(certificate.validity.notBefore), expiresAt: Double(certificate.validity.expiresAt))
  }
}

/// The JavaScript error code for a failed Blah operation: a ``BlahError`` case name, else
/// Diem's code (see DiemWeb's `bridgeError`).
// Explicit codes avoid pulling Swift reflection into the browser binary.
func blahBridgeError(_ error: any Error) -> String {
  guard let error = error as? BlahError else { return bridgeError(error) }
  switch error {
  case .invalidProfile: return "invalidProfile"
  case .invalidName: return "invalidName"
  case .wrongHome: return "wrongHome"
  case .invalidChallenge: return "invalidChallenge"
  case .challengeExpired: return "challengeExpired"
  case .wrongNamespace: return "wrongNamespace"
  case .invalidDeviceLink: return "invalidDeviceLink"
  case .legacyAlgorithm: return "legacyAlgorithm"
  }
}
