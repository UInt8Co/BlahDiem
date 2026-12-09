/// DC-issued data that a device signs as a ``BlahProof``: a Diem `Statement` of
/// application ``ApplicationID/blah``, whose proof value is the statement's record.
///
/// A conforming type decodes and encodes its record as ``Statement/value``;
/// ``encoding`` is that record's canonical bytes, exactly as the DC issued them.
public protocol BlahStatement: Statement {
  /// Checks that `identity` may sign this statement now. With `dcSuccession`, a home
  /// naming that DC's predecessor counts as a home at its successor before
  /// ``LegacyCutoff`` (see ``DCSuccession/homes(_:at:time:)``).
  func validate<I: Identity>(for identity: I, following dcSuccession: DCSuccession?)
    throws(BlahError) where I.Profile: BlahProfile
}

extension BlahStatement {
  public static var application: ApplicationID { .blah }

  /// Decodes a statement from its ``encoding``.
  public init(encoding: [UInt8]) throws(BlahError) {
    // Statements throw only ``BlahError/invalidChallenge`` when decoding.
    do { try self.init(value: CBOR(decoding: encoding)) } catch { throw .invalidChallenge }
  }

  /// The canonical encoding: the bytes of ``Statement/value``.
  public var encoding: [UInt8] { value.encoded }

  /// Checks that `identity` may sign this statement now, from its home as named.
  public func validate<I: Identity>(for identity: I) throws(BlahError)
    where I.Profile: BlahProfile
  {
    try validate(for: identity, following: nil)
  }
}

/// A Diem proof whose value is a ``BlahStatement``.
public typealias BlahProof<S: BlahStatement> = StatementProof<S>

extension Identity where Profile: BlahProfile {
  /// A proof of `statement` by this device, after the statement's own checks.
  public func prove<S: BlahStatement>(_ statement: S) async throws -> BlahProof<S> {
    try await prove(statement, following: nil)
  }

  /// A proof of `statement` by this device, where the profile's home may still name the
  /// DC's former ID: with the DC's verified `dcSuccession`, a challenge from the successor
  /// is accepted for a home at the predecessor, before ``LegacyCutoff`` (the backend's
  /// time). A holder that has not re-pointed its home since the DC's re-key signs this
  /// way; without a succession the check is ``prove(_:)``'s.
  public func prove<S: BlahStatement>(_ statement: S, following dcSuccession: DCSuccession?)
    async throws -> BlahProof<S>
  {
    try statement.validate(for: self, following: dcSuccession)
    return try BlahProof(record: await prove(statement.value, for: S.application))
  }

  /// A proof of an invocation `statement` issued by `relayDC` (an administrator's home DC)
  /// for a hosted channel or community whose own home is a different DC.
  ///
  /// Throws ``BlahError/wrongHome`` for non-channel/community profiles, unhosted profiles,
  /// or any challenge whose `dc` is neither the identity's home DC nor `relayDC`.
  public func prove(_ statement: InvocationStatement, viaRelayDC relayDC: Digest) async throws
    -> BlahProof<InvocationStatement>
  {
    try statement.validate(for: self, relayDC: relayDC)
    return try BlahProof(record: await prove(statement.value, for: InvocationStatement.application))
  }

  /// Signing-time check shared by DC challenges: the challenge expires within the
  /// signing window.
  func requireLive(until expiresAt: UInt64) throws(BlahError) {
    // The longest time before its expiry that a device signs a challenge.
    let challengeWindow: UInt64 = 120
    do { try requireLive(until: expiresAt, window: challengeWindow) } catch {
      throw .challengeExpired
    }
  }

  /// Signing-time check shared by DC challenges: `dc` hosts this identity, directly or,
  /// before the cutoff, through `dcSuccession`.
  func requireHome(_ dc: Digest, following dcSuccession: DCSuccession?) throws(BlahError) {
    guard let home = profile.home, dcSuccession.homes(home.dc, at: dc, time: backend.now)
    else { throw .wrongHome }
  }
}
