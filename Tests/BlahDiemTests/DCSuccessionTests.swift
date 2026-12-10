import BlahDiem
import DiemTesting
import Testing

/// A DC's own succession: carried in its profile at key 6, followed by clients, and
/// letting homes that still name the DC's former ID sign its challenges until the cutoff.
@Suite struct DCSuccessionTests {
  let backend = TestBackend(now: LegacyCutoff.time - 3600)
  let domain = try! DomainName("one.example")
  var content: DCProfile.Content {
    DCProfile.Content(domains: [domain],
      endpoints: [.init(host: "one.example", port: 443, tls: true)], bidcomEndpoints: [],
      transportPublicKey: "rsa", namespaceGeneration: 3)
  }

  struct DC {
    var old: DCProfile
    var succession: IdentitySuccession
    var key: IdentityPrivateKey
    var new: BasicIdentity<DCProfile>
  }

  /// A seed-derived Ed25519 DC and its ML-DSA-87 successor, renewing the same fields.
  func rekey() async throws -> DC {
    let seed = try IdentitySeed.generate(using: backend)
    let old = try await DCProfile(publishing: content,
      identityKey: seed.identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    var next = old.content
    next.succession = succession
    let new = try await BasicIdentity<DCProfile>(next, identityKey: key,
      deviceKey: .generate(using: backend), using: backend)
    return DC(old: old, succession: succession, key: key, new: new)
  }

  @Test func successorProfileRoundTripsAndKeepsItsRecord() async throws {
    var dc = try await rekey()
    let decoded = try await AnyBlahProfile(verifying: dc.new.profile.encoding, using: backend)
    guard case .dc(let profile) = decoded else { throw BlahError.invalidProfile }
    #expect(profile.content.succession == dc.succession && profile == dc.new.profile)
    #expect(try await profile.verifiedPredecessor(using: backend) == dc.old.identityKey)
    #expect(try await profile.verifiedSuccession(using: backend)
      == DCSuccession(verifying: dc.succession, using: backend))
    #expect(try await dc.old.verifiedPredecessor(using: backend) == nil)
    // The DC's own account follows its ID; number and epoch do not change.
    #expect(profile.home?.dc == dc.new.id && profile.home?.account == DCProfile.accountID)
    // Renewals, updates and domain changes keep key 6.
    #expect(try await dc.new.renew().content.succession == dc.succession)
    var next = dc.new.profile.content
    next.domains.append(try DomainName("two.example"))
    #expect(try await dc.new.update(next).content.succession == dc.succession)
    #expect(try DCProfile.content(next, replacingDomains: [domain]).succession == dc.succession)
  }

  @Test func refusesARecordForAnotherKey() async throws {
    let dc = try await rekey()
    var next = content
    next.succession = dc.succession
    await #expect(throws: BlahError.invalidProfile) {
      try await DCProfile(publishing: next, identityKey: .generate(using: backend),
        deviceKey: .generate(using: backend), using: backend)
    }
    // Spliced into another DC's signed fields, it does not decode either.
    let other = try await DCProfile(publishing: content, identityKey: .generate(using: backend),
      deviceKey: .generate(using: backend), using: backend)
    let spliced = try other.encoding.editingBlah { $0[.unsigned(6)] = .bytes(dc.succession.encoding) }
    #expect(throws: BlahError.invalidProfile) { try DCProfile(encoding: spliced) }
  }

  @Test func followingRepinsOnlyThroughTheRecord() async throws {
    let dc = try await rekey()
    let pinned = DCAddress(domain: domain, id: dc.old.id)
    #expect(try await dc.new.profile.following(pinned: pinned, using: backend)
      == DCAddress(domain: domain, id: dc.new.id))
    let current = DCAddress(domain: domain, id: dc.new.id)
    #expect(try await dc.new.profile.following(pinned: current, using: backend) == current)
    #expect(try await dc.old.following(pinned: pinned, using: backend) == pinned)
    // A record recorded before the cutoff is followed after it.
    let later = TestBackend(now: LegacyCutoff.time + 60)
    #expect(try await dc.new.profile.following(pinned: pinned, using: later).id == dc.new.id)

    // An unrelated DC, a domain the profile does not serve.
    await #expect(throws: BlahError.wrongHome) {
      try await dc.new.profile.following(
        pinned: DCAddress(domain: domain, id: Digest(hashing: [1])), using: backend)
    }
    await #expect(throws: BlahError.wrongHome) {
      try await dc.new.profile.following(
        pinned: DCAddress(domain: DomainName("two.example"), id: dc.old.id), using: backend)
    }
    // The same key without key 6.
    let dropped = try await DCProfile(publishing: content, identityKey: dc.key,
      deviceKey: .generate(using: backend), using: backend)
    await #expect(throws: BlahError.wrongHome) {
      try await dropped.following(pinned: pinned, using: backend)
    }
    // A record whose predecessor is another DC.
    let stranger = try await IdentityPrivateKey.restored(.ed25519, using: backend)
    var swapped = content
    swapped.succession = try await IdentitySuccession(from: stranger, to: dc.key)
    let swappedProfile = try await DCProfile(publishing: swapped, identityKey: dc.key,
      deviceKey: .generate(using: backend), using: backend)
    await #expect(throws: BlahError.wrongHome) {
      try await swappedProfile.following(pinned: pinned, using: backend)
    }
    // A record whose signature does not verify.
    var bytes = dc.succession.encoding
    bytes[bytes.count - 1] ^= 1
    var forged = content
    forged.succession = try IdentitySuccession(encoding: bytes)
    let forgedProfile = try await DCProfile(publishing: forged, identityKey: dc.key,
      deviceKey: .generate(using: backend), using: backend)
    await #expect(throws: DiemError.invalidSignature) {
      try await forgedProfile.following(pinned: pinned, using: backend)
    }
  }

  @Test func proveSignsANewIDChallengeForAnOldIDHomeUntilTheCutoff() async throws {
    let dc = try await rekey()
    let succession = try await DCSuccession(verifying: dc.succession, using: backend)
    let alice = try await BasicIdentity<UserProfile>(HostedContent(
      home: Home(dc: dc.old.id, epoch: 1, expiresAt: LegacyCutoff.time + 86_400, account: 42),
      domains: [DomainName("alice.one.example")]), using: backend)
    func statement(from issuer: Digest) throws -> InvocationStatement {
      try InvocationStatement(challenge: InvocationChallenge(
        domain: DomainName("alice.one.example"), nonce: Fixture.nonce,
        expiresAt: backend.now + 120, dc: issuer, transportKeyID: 1, sessionID: 2), payload: [1])
    }
    await #expect(throws: BlahError.wrongHome) { try await alice.prove(statement(from: dc.new.id)) }
    _ = try await alice.prove(statement(from: dc.new.id), following: succession)
    _ = try await alice.prove(statement(from: dc.old.id), following: succession)
    let login = try LoginChallenge(operation: .signIn, nonce: Fixture.nonce,
      expiresAt: backend.now + 60, identityID: alice.id, deviceID: alice.deviceKey.publicKey.id,
      profileDigest: alice.profile.digest, dc: DCAddress(domain: domain, id: dc.new.id),
      authKeyID: 1, sessionID: 2)
    _ = try await alice.prove(login, following: succession)
    await #expect(throws: BlahError.wrongHome) { try await alice.prove(login) }

    backend.advance(by: 3599)
    _ = try await alice.prove(statement(from: dc.new.id), following: succession)
    backend.advance(by: 1)
    await #expect(throws: BlahError.wrongHome) {
      try await alice.prove(statement(from: dc.new.id), following: succession)
    }
  }

  @Test func deviceLinkExpectationFollowsTheSuccessionUntilTheCutoff() async throws {
    let dc = try await rekey()
    let succession = try await DCSuccession(verifying: dc.succession, using: backend)
    let alice = try await AnyBlahProfile(publishing: .user(HostedContent(
      home: Home(dc: dc.old.id, epoch: 1, expiresAt: LegacyCutoff.time + 86_400, account: 42))),
      identityKey: .generate(using: backend), deviceKey: .generate(using: backend), using: backend)
    let grant = try DeviceLinkGrant(profile: alice, domain: DomainName("alice.one.example"),
      metadata: nil)
    let before = LegacyCutoff.time - 1
    try grant.acceptLink(of: alice, at: before, expectedDC: dc.new.id, following: succession)
    try grant.acceptLink(of: alice, at: before, expectedDC: dc.old.id, following: succession)
    #expect(throws: BlahError.wrongHome) {
      try grant.acceptLink(of: alice, at: before, expectedDC: dc.new.id)
    }
    #expect(throws: BlahError.wrongHome) {
      try grant.acceptLink(of: alice, at: LegacyCutoff.time, expectedDC: dc.new.id,
        following: succession)
    }
  }
}
