/// A DC's one-use challenge for an identity-proven MTProto call. ``domain`` serves the
/// profile the DC verifies the proof against.
public struct InvocationChallenge: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = BlahTag.cborKeyTag
  public static let cborKeyVersion: UInt64 = BlahTag.cborKeyVersion
  public static let cborKeyDomain: UInt64 = 2
  public static let cborKeyNonce: UInt64 = 3
  public static let cborKeyExpiresAt: UInt64 = 4
  public static let cborKeyDC: UInt64 = 5
  public static let cborKeyTransportKeyID: UInt64 = 6
  public static let cborKeySessionID: UInt64 = 7

  private var extensionFields = CBOR.Record()

  public let domain: DomainName
  public let nonce: [UInt8]
  public let expiresAt: UInt64
  /// The issuing DC's identity ID.
  public let dc: Digest
  public let transportKeyID: Int64
  public let sessionID: UInt64

  public init(
    domain: DomainName, nonce: [UInt8], expiresAt: UInt64, dc: Digest, transportKeyID: Int64,
    sessionID: UInt64
  ) throws(BlahError) {
    guard nonce.count == 32, expiresAt <= UInt64(Int64.max),
      transportKeyID != 0, sessionID != 0
    else { throw .invalidChallenge }
    self.domain = domain
    self.nonce = nonce
    self.expiresAt = expiresAt
    self.dc = dc
    self.transportKeyID = transportKeyID
    self.sessionID = sessionID
  }

  public init(encoding: [UInt8]) throws(BlahError) {
    let e = BlahError.invalidChallenge
    let a = try CBOR.record(
      encoding, tag: .invocationChallenge,
      requiredKeys: Self.cborKeyTag..<(Self.cborKeySessionID + 1), error: e)
    try self.init(
      domain: a[Self.cborKeyDomain]!.domain(e), nonce: a[Self.cborKeyNonce]!.bytes(e),
      expiresAt: a[Self.cborKeyExpiresAt]!.unsigned(e), dc: a[Self.cborKeyDC]!.digest(e),
      transportKeyID: Int64(bitPattern: a[Self.cborKeyTransportKeyID]!.unsigned(e)),
      sessionID: a[Self.cborKeySessionID]!.unsigned(e))
    extensionFields = a.extensions(above: Self.cborKeySessionID)
  }

  public var encoding: [UInt8] {
    CBOR.record(
      [
        Self.cborKeyTag: .unsigned(BlahTag.invocationChallenge.rawValue),
        Self.cborKeyVersion: .unsigned(1), Self.cborKeyDomain: .text(domain.name),
        Self.cborKeyNonce: .bytes(nonce),
        Self.cborKeyExpiresAt: .unsigned(expiresAt), Self.cborKeyDC: .bytes(dc.bytes),
        Self.cborKeyTransportKeyID: .unsigned(UInt64(bitPattern: transportKeyID)),
        Self.cborKeySessionID: .unsigned(sessionID),
      ], retaining: extensionFields
    ).encoded
  }
}

/// A challenge and the SHA-512 digest of the exact wrapped MTProto query it authorizes.
///
/// Version 1 authorizes those query bytes only. Version 2 also carries a ``UserBinding``:
/// the canonical user the caller acts as, and the canonical user behind each listed user
/// number of the query. The query keeps the issuing DC's own numbering, so a DC that runs a
/// relayed call can check the binding against the numbering its peer used. BlahDiem knows no
/// MTProto schema; the verifier checks the binding against the query it runs.
public struct InvocationStatement: BlahStatement {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = BlahTag.cborKeyTag
  public static let cborKeyVersion: UInt64 = BlahTag.cborKeyVersion
  public static let cborKeyChallenge: UInt64 = 2
  public static let cborKeyDigestAlgorithm: UInt64 = 3
  public static let cborKeyPayloadDigest: UInt64 = 4
  /// Version 2: the acting user's ``Hosting``.
  public static let cborKeyActor: UInt64 = 5
  /// Version 2: the bound user numbers, as ``UserBinding/User`` entries.
  public static let cborKeyUsers: UInt64 = 6

  /// The record version of a statement without a binding.
  public static let unboundVersion: UInt64 = 1
  /// The record version of a statement with a ``UserBinding``. A version-1 decoder rejects
  /// it rather than ignoring the binding.
  public static let boundVersion: UInt64 = 2

  /// A canonical user: an identity ID and the epoch of its home. A later epoch is a new
  /// account, so the pair names one account wherever its number is local.
  public struct Hosting: Hashable, Sendable {
    /// The user's identity ID.
    public let identity: Digest
    /// The epoch of the user's home, at least 1.
    public let epoch: UInt64

    public init(identity: Digest, epoch: UInt64) throws(BlahError) {
      guard (1...UInt64(Int64.max)).contains(epoch) else { throw .invalidChallenge }
      self.identity = identity
      self.epoch = epoch
    }

    /// The hosting of `profile`'s current home. Throws ``BlahError/wrongHome`` when the
    /// profile has no home.
    public init(_ profile: some BlahProfile) throws(BlahError) {
      guard let home = profile.home else { throw .wrongHome }
      try self.init(identity: profile.id, epoch: home.epoch)
    }

    init(value: CBOR) throws(BlahError) {
      let e = BlahError.invalidChallenge
      let a = try value.array(e, count: 2)
      try self.init(identity: a[0].digest(e), epoch: a[1].unsigned(e))
    }

    var value: CBOR { .array([.bytes(identity.bytes), .unsigned(epoch)]) }
  }

  /// What a version-2 statement binds besides the query bytes.
  public struct UserBinding: Hashable, Sendable {
    /// The most users one statement binds.
    public static let maxUsers = 16
    /// The largest user number a binding lists: 2^53 − 1.
    public static let maxUserNumber: Int64 = 9_007_199_254_740_991

    /// A user number as it appears in the signed query, and the user it names.
    public struct User: Hashable, Sendable {
      public let number: Int64
      public let hosting: Hosting

      public init(number: Int64, hosting: Hosting) {
        self.number = number
        self.hosting = hosting
      }
    }

    /// The user the caller acts as.
    public let actor: Hosting
    /// Bound users: distinct numbers in ascending order.
    public let users: [User]

    /// Sorts `users` by number. Throws ``BlahError/invalidChallenge`` for more than
    /// ``maxUsers`` entries, a repeated number, or a number outside 1...``maxUserNumber``.
    public init(actor: Hosting, users: [User] = []) throws(BlahError) {
      guard users.count <= Self.maxUsers else { throw .invalidChallenge }
      // Insertion into a sorted list: at most 16 entries, and small in WebAssembly.
      var sorted: [User] = []
      for user in users {
        guard (1...Self.maxUserNumber).contains(user.number) else { throw .invalidChallenge }
        var index = sorted.count
        while index > 0, sorted[index - 1].number > user.number { index -= 1 }
        guard index == 0 || sorted[index - 1].number != user.number else { throw .invalidChallenge }
        sorted.insert(user, at: index)
      }
      self.actor = actor
      self.users = sorted
    }

    /// The user bound to `number`, if listed.
    public func hosting(of number: Int64) -> Hosting? {
      users.first { $0.number == number }?.hosting
    }
  }

  private var extensionFields = CBOR.Record()

  public let challenge: InvocationChallenge
  public let payloadDigest: [UInt8]
  /// The version-2 binding; `nil` for a version-1 statement.
  public let binding: UserBinding?

  /// The record version: ``boundVersion`` with a binding, else ``unboundVersion``.
  public var version: UInt64 { binding == nil ? Self.unboundVersion : Self.boundVersion }

  /// The statement authorizing `payload` under `challenge`; version 2 when `binding` is
  /// given.
  public init(challenge: InvocationChallenge, payload: [UInt8], binding: UserBinding? = nil) {
    self.challenge = challenge
    payloadDigest = SHA2.sha512(payload)
    self.binding = binding
  }

  /// Decodes a version-1 or version-2 statement from its proof value. A version-1 record
  /// keeps keys 5 and 6 as unknown fields: it is unbound whatever they hold.
  public init(value: CBOR) throws(BlahError) {
    let e = BlahError.invalidChallenge
    let a = try value.record(e, requiredKeys: Self.cborKeyTag..<(Self.cborKeyPayloadDigest + 1))
    guard a[Self.cborKeyTag]! == .unsigned(BlahTag.invocationStatement.rawValue),
      // Digest algorithm code 1 is SHA-512.
      a[Self.cborKeyDigestAlgorithm]! == .unsigned(1)
    else { throw e }
    challenge = try InvocationChallenge(encoding: a[Self.cborKeyChallenge]!.bytes(e))
    payloadDigest = try a[Self.cborKeyPayloadDigest]!.bytes(e, count: 64)
    switch a[Self.cborKeyVersion]! {
    case .unsigned(Self.unboundVersion):
      binding = nil
      extensionFields = a.extensions(above: Self.cborKeyPayloadDigest)
    case .unsigned(Self.boundVersion):
      guard let actor = a[Self.cborKeyActor], let entries = a[Self.cborKeyUsers] else { throw e }
      var users: [UserBinding.User] = []
      for entry in try entries.array(e) {
        let user = try entry.array(e, count: 3)
        let number = try user[0].unsigned(e)
        guard number <= UInt64(UserBinding.maxUserNumber) else { throw e }
        users.append(.init(number: Int64(number),
          hosting: try Hosting(identity: user[1].digest(e), epoch: user[2].unsigned(e))))
      }
      let binding = try UserBinding(actor: Hosting(value: actor), users: users)
      // Exactly the canonical order, so the record re-encodes to the signed bytes.
      guard binding.users == users else { throw e }
      self.binding = binding
      extensionFields = a.extensions(above: Self.cborKeyUsers)
    default: throw e
    }
  }

  /// The proof value: the canonical record.
  public var value: CBOR {
    var fields: [UInt64: CBOR] = [
      Self.cborKeyTag: .unsigned(BlahTag.invocationStatement.rawValue),
      Self.cborKeyVersion: .unsigned(version), Self.cborKeyChallenge: .bytes(challenge.encoding),
      Self.cborKeyDigestAlgorithm: .unsigned(1), Self.cborKeyPayloadDigest: .bytes(payloadDigest),
    ]
    if let binding {
      fields[Self.cborKeyActor] = binding.actor.value
      fields[Self.cborKeyUsers] = .array(binding.users.map { user in
        .array([.unsigned(UInt64(user.number)), .bytes(user.hosting.identity.bytes),
          .unsigned(user.hosting.epoch)])
      })
    }
    return CBOR.record(fields, retaining: extensionFields)
  }

  /// Whether this statement authorizes exactly `payload`.
  public func matches(_ payload: [UInt8]) -> Bool {
    constantTimeEqual(payloadDigest, SHA2.sha512(payload))
  }

  /// Requires a live challenge from this identity's home DC for a domain that serves its
  /// profile.
  public func validate<I: Identity>(for identity: I, following dcSuccession: DCSuccession?)
    throws(BlahError) where I.Profile: BlahProfile
  {
    try identity.requireLive(until: challenge.expiresAt)
    try identity.requireHome(challenge.dc, following: dcSuccession)
    guard identity.profile.serves(challenge.domain) else { throw .invalidChallenge }
  }

  /// Requires a live challenge for a domain that serves this identity's profile, issued by
  /// either its home DC or—for a hosted channel or community—the explicitly expected
  /// `relayDC`.
  public func validate<I: Identity>(for identity: I, relayDC: Digest) throws(BlahError)
    where I.Profile: BlahProfile
  {
    try identity.requireLive(until: challenge.expiresAt)
    guard let home = identity.profile.home else { throw .wrongHome }
    if home.dc != challenge.dc {
      guard identity.profile.allowsRelayedInvocation, challenge.dc == relayDC else {
        throw .wrongHome
      }
    }
    guard identity.profile.serves(challenge.domain) else { throw .invalidChallenge }
  }
}
