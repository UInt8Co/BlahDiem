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

extension BlahProfile {
  /// Throws ``BlahError/legacyAlgorithm`` when `time` is at or after ``LegacyCutoff`` and
  /// this profile's identity key, its content signer or `signer` (the device signing a
  /// proof) is legacy (Ed25519 or P-256). Every profile kind is covered, DCs and
  /// applications included.
  ///
  /// This is the rule for a fresh use of a profile: a proof, signed or verified, and a
  /// profile taken as an authority (a client adopting a DC, a DC admitting an application).
  /// Verifying a stored profile does not call it, so legacy profiles keep verifying for
  /// display and history.
  public func requireCurrentAlgorithms(at time: UInt64, signer: DevicePublicKey? = nil)
    throws(BlahError)
  {
    guard LegacyCutoff.isClosed(at: time) else { return }
    guard !identityKey.key.algorithm.isLegacy, !self.signer.key.algorithm.isLegacy,
      !(signer?.key.algorithm.isLegacy ?? false)
    else { throw .legacyAlgorithm }
  }
}

extension StatementProof where S: BlahStatement {
  /// A DC's verification of a fresh Blah proof: ``requireCurrentAlgorithms(at:signer:)``
  /// for `profile` and the signing device at `time`, then Diem's verification of the
  /// profile at `time` and of the proof's signature by one of its devices.
  ///
  /// DCs use this instead of Diem's `verify(against:using:at:)`, which knows no cutoff.
  public func verify<P: BlahProfile>(against profile: P, at time: UInt64,
    using backend: some CryptoBackend) async throws
  {
    try profile.requireCurrentAlgorithms(at: time, signer: profile.device(deviceID))
    try await verify(against: profile, using: backend, at: time)
  }
}

extension Identity where Profile: BlahProfile {
  /// A proof of `statement` by this device, after the statement's own checks. From
  /// ``LegacyCutoff`` (the backend's time) a legacy identity key, content signer or device
  /// key throws ``BlahError/legacyAlgorithm`` before anything is signed.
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
    try requireCurrentAlgorithms()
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
    try requireCurrentAlgorithms()
    try statement.validate(for: self, relayDC: relayDC)
    return try BlahProof(record: await prove(statement.value, for: InvocationStatement.application))
  }

  /// Signing-time check of every Blah proof: from ``LegacyCutoff`` (the backend's time),
  /// neither the profile's keys nor this device's key may be legacy.
  func requireCurrentAlgorithms() throws(BlahError) {
    try profile.requireCurrentAlgorithms(at: backend.now, signer: deviceKey.publicKey)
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
