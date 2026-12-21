// Diem's `IdentitySuccession` proves only that two identity keys signed; Blah decides who
// accepts one. A hosted identity's home DC accepts it (`accept(from:to:at:dc:dcSuccession:using:)`);
// a DC carries its own in its profile (`DCProfile.Content.succession`).

/// A DC's verified succession: the DC identity ``predecessor`` was replaced by
/// ``successor``. Until ``LegacyCutoff`` a home naming the predecessor counts as a home at
/// the successor.
public struct DCSuccession: Hashable, Sendable {
  /// The DC's former identity ID.
  public let predecessor: Digest
  /// The DC's current identity ID.
  public let successor: Digest

  /// The DC succession that `succession` states, after verifying it.
  public init(verifying succession: IdentitySuccession, using backend: some CryptoBackend)
    async throws
  {
    try await succession.verify(using: backend)
    predecessor = succession.predecessor.id
    successor = succession.successor.id
  }

  /// Whether a home naming `home` is a home at `dc` at `time`: the same ID, or, before
  /// ``LegacyCutoff``, this succession's predecessor for its successor.
  public func homes(_ home: Digest, at dc: Digest, time: UInt64) -> Bool {
    home == dc || (home == predecessor && dc == successor && !LegacyCutoff.isClosed(at: time))
  }
}

extension Optional where Wrapped == DCSuccession {
  /// ``DCSuccession/homes(_:at:time:)``, or plain equality without a succession.
  func homes(_ home: Digest, at dc: Digest, time: UInt64) -> Bool {
    self?.homes(home, at: dc, time: time) ?? (home == dc)
  }
}

extension AnyBlahProfile.Content {
  /// The first content of the identity that succeeds `predecessor`: its kind and domains,
  /// a home at `homeDC` with the predecessor's epoch, account and expiry, and
  /// ``HostedContent/predecessor`` set to the predecessor's ID.
  ///
  /// `homeDC` is the home DC's current identity ID, which differs from the predecessor's
  /// home when that DC has itself succeeded. Throws ``BlahError/invalidProfile`` for a DC
  /// or application profile, which a home DC does not accept, and ``BlahError/wrongHome``
  /// when the predecessor has no home with an allocated account.
  public init(succeeding predecessor: AnyBlahProfile, homeDC: Digest) throws(BlahError) {
    guard let home = predecessor.home, home.account != nil else { throw .wrongHome }
    let successorHome = Home(dc: homeDC, epoch: home.epoch, expiresAt: home.expiresAt,
      account: home.account)
    switch predecessor.content {
    case .user(let c):
      self = .user(HostedContent(home: successorHome, domains: c.domains, predecessor: predecessor.id))
    case .bot(let c):
      self = .bot(BotProfile.Content(
        home: successorHome, domains: c.domains, predecessor: predecessor.id,
        recommendedTraits: c.recommendedTraits))
    case .channel(let c):
      self = .channel(HostedContent(home: successorHome, domains: c.domains, predecessor: predecessor.id))
    case .community(let c):
      self = .community(
        HostedContent(home: successorHome, domains: c.domains, predecessor: predecessor.id))
    case .stickerSet(let c):
      self = .stickerSet(.init(home: successorHome, shortName: c.shortName, predecessor: predecessor.id))
    case .dc, .application: throw .invalidProfile
    }
  }

  /// The identity ID a hosted identity succeeded; nil for a DC or application.
  public var predecessor: Digest? {
    switch self {
    case .user(let c), .channel(let c), .community(let c): c.predecessor
    case .bot(let c): c.predecessor
    case .stickerSet(let c): c.predecessor
    case .dc, .application: nil
    }
  }

  var kind: ProfileKind {
    switch self {
    case .user: .user
    case .bot: .bot
    case .channel: .channel
    case .community: .community
    case .stickerSet: .stickerSet
    case .dc: .dc
    case .application: .application
    }
  }
}

extension IdentitySuccession {
  /// The home DC's acceptance of this succession for a hosted identity: the user, bot,
  /// channel, community or sticker set `predecessor`, as the DC stores it, is replaced by
  /// `successor`, its first profile as fetched from its domains.
  ///
  /// It requires, at `time`:
  /// - a hosted predecessor whose identity key is this record's Ed25519 predecessor, before
  ///   ``LegacyCutoff`` (from it, ``BlahError/legacyAlgorithm``);
  /// - a successor profile of the same kind whose identity key is this record's ML-DSA-87
  ///   successor, that verifies and is valid at `time`, whose
  ///   ``HostedContent/predecessor`` is the predecessor's ID and whose devices are all
  ///   ML-DSA-65 or P-384 (else ``BlahError/invalidProfile``);
  /// - this record and the successor profile verify (Diem's errors);
  /// - a predecessor home at `dc` with an allocated account, or at the DC's predecessor
  ///   when `dcSuccession` links it to `dc` before the cutoff, and a successor home active
  ///   at `time` at `dc` itself with the predecessor's epoch and account (else
  ///   ``BlahError/wrongHome``).
  ///
  /// `dc` is the accepting DC's current identity ID and `dcSuccession` its own recorded
  /// succession, if any. The rest belongs to the DC: the predecessor is its current account
  /// there and live, the request arrives on a session authorized for it with its password,
  /// and acceptance is final.
  public func accept(from predecessor: AnyBlahProfile, to successor: AnyBlahProfile,
    at time: UInt64, dc: Digest, dcSuccession: DCSuccession?, using backend: some CryptoBackend)
    async throws
  {
    switch predecessor {
    case .dc, .application: throw BlahError.invalidProfile
    case .user, .bot, .channel, .community, .stickerSet: break
    }
    guard predecessor.identityKey == self.predecessor,
      self.predecessor.key.algorithm == .ed25519
    else { throw BlahError.invalidProfile }
    guard !LegacyCutoff.isClosed(at: time) else { throw BlahError.legacyAlgorithm }
    guard successor.identityKey == self.successor, self.successor.key.algorithm == .mlDSA87,
      successor.content.kind == predecessor.content.kind,
      successor.content.predecessor == predecessor.id,
      successor.devices.allSatisfy({ [.mlDSA65, .p384].contains($0.device.key.algorithm) })
    else { throw BlahError.invalidProfile }
    try await verify(using: backend)
    try await successor.verify(using: backend, at: time)
    guard let old = predecessor.home, old.account != nil,
      dcSuccession.homes(old.dc, at: dc, time: time),
      let new = successor.home, new.dc == dc, new.epoch == old.epoch, new.account == old.account,
      new.isActive(at: time)
    else { throw BlahError.wrongHome }
  }
}
