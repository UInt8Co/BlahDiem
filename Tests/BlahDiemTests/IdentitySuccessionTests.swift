import BlahDiem
import DiemTesting
import Testing

/// A home DC's acceptance of a hosted identity's succession: each rule fails alone.
@Suite struct IdentitySuccessionTests {
  /// Before the cutoff, so a legacy predecessor may still succeed.
  let backend = TestBackend(now: LegacyCutoff.time - 10 * 86_400)
  let dc = Fixture.dcID
  let domain = try! DomainName("alice.one.example")

  func home(dc: Digest? = nil, epoch: UInt64 = 3, account: Int64? = 42) -> Home {
    Home(dc: dc ?? self.dc, epoch: epoch, expiresAt: backend.now + 30 * 86_400, account: account)
  }

  /// A seed-derived Ed25519 identity with an Ed25519 device, as identities were before.
  func legacy(_ content: AnyBlahProfile.Content, seed: IdentitySeed? = nil) async throws
    -> (seed: IdentitySeed, profile: AnyBlahProfile)
  {
    let seed = try seed ?? IdentitySeed.generate(using: backend)
    let profile = try await AnyBlahProfile(publishing: content,
      identityKey: seed.identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    return (seed, profile)
  }

  /// The successor's first profile with `content`, signed by `identityKey` and `device`.
  func successor(_ content: AnyBlahProfile.Content, identityKey: IdentityPrivateKey,
    device: DevicePrivateKey? = nil) async throws -> AnyBlahProfile
  {
    let deviceKey: DevicePrivateKey = if let device { device } else { try await .generate(using: backend) }
    return try await AnyBlahProfile(publishing: content, identityKey: identityKey,
      deviceKey: deviceKey, using: backend)
  }

  struct Case {
    var old: AnyBlahProfile
    var succession: IdentitySuccession
    var key: IdentityPrivateKey
    var new: AnyBlahProfile
  }

  func succeed(_ content: AnyBlahProfile.Content, homeDC: Digest? = nil) async throws -> Case {
    let (seed, old) = try await legacy(content)
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    let new = try await successor(
      AnyBlahProfile.Content(succeeding: old, homeDC: homeDC ?? dc), identityKey: key)
    return Case(old: old, succession: succession, key: key, new: new)
  }

  func accept(_ c: Case, at time: UInt64? = nil, dc: Digest? = nil,
    dcSuccession: DCSuccession? = nil) async throws
  {
    try await c.succession.accept(from: c.old, to: c.new, at: time ?? backend.now,
      dc: dc ?? self.dc, dcSuccession: dcSuccession, using: backend)
  }

  @Test func acceptsEveryHostedKind() async throws {
    let hosted = HostedContent(home: home(), domains: [domain])
    let contents: [AnyBlahProfile.Content] = [
      .user(hosted), .bot(.init(hosted, recommendedTraits: ["guestchat", "message_hook"])), .channel(hosted),
      .community(.init(home: home(account: 1_002_147_483_649), domains: [domain])),
      .stickerSet(.init(home: home(), shortName: domain)),
    ]
    for content in contents {
      let c = try await succeed(content)
      try await accept(c)
      #expect(c.new.content.predecessor == c.old.id && c.new.domains == c.old.domains)
      #expect(c.new.home == c.old.home && c.new.identityKey.key.algorithm == .mlDSA87)
      if case .bot(let oldBot) = c.old.content, case .bot(let newBot) = c.new.content {
        #expect(newBot.recommendedTraits == oldBot.recommendedTraits)
      }
    }
  }

  @Test func predecessorSurvivesRepublishing() async throws {
    let c = try await succeed(.user(HostedContent(home: home(), domains: [domain])))
    let decoded = try UserProfile(encoding: c.new.encoding)
    #expect(decoded.content.predecessor == c.old.id)
    var identity = try await BasicIdentity<UserProfile>(
      .init(home: home(), domains: [domain], predecessor: c.old.id), using: backend)
    var content = identity.profile.content
    content.username = try DomainName("bob.one.example")
    #expect(try await identity.update(content).content.predecessor == c.old.id)
    #expect(try await identity.renew().content.predecessor == c.old.id)
    let renamed = try UserProfile.content(identity.profile.content, replacingDomains: [])
    #expect(renamed.predecessor == c.old.id)
    let set = try StickerSetProfile.content(
      .init(home: home(), shortName: domain, predecessor: c.old.id), replacingDomains: [domain])
    #expect(try StickerSetProfile.fields(for: set).blah[2] == .bytes(c.old.id.bytes))
  }

  @Test func refusesDCsAndApplications() async throws {
    let dcContent = AnyBlahProfile.Content.dc(.init(domains: [domain],
      endpoints: [.init(host: "dc.example", port: 443, tls: true)], bidcomEndpoints: [],
      transportPublicKey: "rsa"))
    let (seed, old) = try await legacy(dcContent)
    #expect(throws: BlahError.invalidProfile) {
      try AnyBlahProfile.Content(succeeding: old, homeDC: dc)
    }
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    let new = try await successor(dcContent, identityKey: key)
    await #expect(throws: BlahError.invalidProfile) {
      try await succession.accept(from: old, to: new, at: backend.now, dc: dc, dcSuccession: nil,
        using: backend)
    }
  }

  @Test func refusesAnotherOrNonEd25519Predecessor() async throws {
    let content = AnyBlahProfile.Content.user(HostedContent(home: home(), domains: [domain]))
    var c = try await succeed(content)
    c.old = try await legacy(content).profile
    await #expect(throws: BlahError.invalidProfile) { try await accept(c) }

    // A P-256 identity key is legacy too, but no seed derives one: refused.
    let p256 = try await IdentityPrivateKey.restored(.p256, using: backend)
    let old = try await AnyBlahProfile(publishing: content, identityKey: p256,
      deviceKey: .restored(.p256, using: backend), using: backend)
    let key = try await IdentityPrivateKey.generate(using: backend)
    let succession = try await IdentitySuccession(from: p256, to: key)
    let new = try await successor(.init(succeeding: old, homeDC: dc), identityKey: key)
    await #expect(throws: BlahError.invalidProfile) {
      try await accept(Case(old: old, succession: succession, key: key, new: new))
    }
  }

  @Test func refusesASuccessorThatIsNotTheRecordsMLDSAKey() async throws {
    let content = AnyBlahProfile.Content.user(HostedContent(home: home(), domains: [domain]))
    var c = try await succeed(content)
    // The profile of another ML-DSA-87 key.
    c.new = try await successor(.init(succeeding: c.old, homeDC: dc),
      identityKey: .generate(using: backend))
    await #expect(throws: BlahError.invalidProfile) { try await accept(c) }

    // The seed's ML-DSA-65 key or a P-384 key: not legacy, so Diem signs the record, but
    // Blah wants ML-DSA-87.
    let (seed, old) = try await legacy(content)
    let keys = try await [seed.identityKey(.mlDSA65, using: backend),
      IdentityPrivateKey.restored(.p384, using: backend)]
    for key in keys {
      let succession = try await IdentitySuccession(
        from: seed.identityKey(matching: old.identityKey, using: backend), to: key)
      let new = try await successor(.init(succeeding: old, homeDC: dc), identityKey: key)
      await #expect(throws: BlahError.invalidProfile) {
        try await accept(Case(old: old, succession: succession, key: key, new: new))
      }
    }
  }

  @Test func refusesABadSignature() async throws {
    var c = try await succeed(.user(HostedContent(home: home(), domains: [domain])))
    var bytes = c.succession.encoding
    bytes[bytes.count - 1] ^= 1
    c.succession = try IdentitySuccession(encoding: bytes)
    await #expect(throws: DiemError.invalidSignature) { try await accept(c) }
  }

  @Test func refusesASuccessorProfileThatIsNotValidNow() async throws {
    let c = try await succeed(.user(HostedContent(home: home(), domains: [domain])))
    await #expect(throws: DiemError.expired) {
      try await accept(c, at: backend.now + ProfileRecord.defaultLifetime)
    }
  }

  @Test func refusesAnotherKindOrPredecessorField() async throws {
    let hosted = HostedContent(home: home(), domains: [domain])
    var c = try await succeed(.user(hosted))
    var content = hosted
    content.predecessor = c.old.id
    c.new = try await successor(.bot(.init(content)), identityKey: c.key)
    await #expect(throws: BlahError.invalidProfile) { try await accept(c) }
    for predecessor in [nil, Digest(hashing: [1])] {
      content.predecessor = predecessor
      c.new = try await successor(.user(content), identityKey: c.key)
      await #expect(throws: BlahError.invalidProfile) { try await accept(c) }
    }
  }

  @Test func refusesLegacyDevices() async throws {
    var c = try await succeed(.user(HostedContent(home: home(), domains: [domain])))
    let content = c.new.content
    for algorithm in [PublicKey.Algorithm.ed25519, .p256] {
      c.new = try await successor(content, identityKey: c.key,
        device: .restored(algorithm, using: backend))
      await #expect(throws: BlahError.invalidProfile) { try await accept(c) }
    }
    c.new = try await successor(content, identityKey: c.key,
      device: .restored(.p384, using: backend))
    try await accept(c)
  }

  @Test func refusesAnotherHome() async throws {
    let other = Digest(hashing: [99])
    // The predecessor is homed elsewhere, or has no account.
    var c = try await succeed(.user(HostedContent(home: home(dc: other), domains: [domain])))
    await #expect(throws: BlahError.wrongHome) { try await accept(c) }
    // The successor names another DC, epoch or account, or an expired home.
    c = try await succeed(.user(HostedContent(home: home(), domains: [domain])))
    for successorHome in [home(dc: other), home(epoch: 4), home(account: 43),
      Home(dc: dc, epoch: 3, expiresAt: backend.now, account: 42)]
    {
      c.new = try await successor(
        .user(HostedContent(home: successorHome, domains: [domain], predecessor: c.old.id)),
        identityKey: c.key)
      await #expect(throws: BlahError.wrongHome) { try await accept(c) }
    }
    // A predecessor without an account.
    let (seed, old) = try await legacy(.user(HostedContent(home: home(account: nil), domains: [domain])))
    #expect(throws: BlahError.wrongHome) { try AnyBlahProfile.Content(succeeding: old, homeDC: dc) }
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    let new = try await successor(
      .user(HostedContent(home: home(account: nil), domains: [domain], predecessor: old.id)),
      identityKey: key)
    await #expect(throws: BlahError.wrongHome) {
      try await accept(Case(old: old, succession: succession, key: key, new: new))
    }
  }

  @Test func followsTheDCsOwnSuccessionToItsNewID() async throws {
    let dcSeed = try IdentitySeed.generate(using: backend)
    let oldDC = try await dcSeed.identityKey(.ed25519, using: backend).publicKey
    let recorded = try await dcSeed.succession(of: oldDC, using: backend).succession
    let dcSuccession = try await DCSuccession(verifying: recorded, using: backend)
    #expect(dcSuccession.predecessor == oldDC.id && dcSuccession.successor != oldDC.id)
    let newDC = dcSuccession.successor

    // Homed at the DC's old ID, naming the new one.
    let c = try await succeed(.user(HostedContent(home: home(dc: oldDC.id), domains: [domain])),
      homeDC: newDC)
    try await accept(c, dc: newDC, dcSuccession: dcSuccession)
    await #expect(throws: BlahError.wrongHome) { try await accept(c, dc: newDC) }
    // The successor must name the new ID.
    let stale = try await succeed(
      .user(HostedContent(home: home(dc: oldDC.id), domains: [domain])), homeDC: oldDC.id)
    await #expect(throws: BlahError.wrongHome) {
      try await accept(stale, dc: newDC, dcSuccession: dcSuccession)
    }
    // An unrelated DC succession links nothing.
    let unrelated = try IdentitySeed.generate(using: backend)
    let unrelatedRecord = try await unrelated.succession(
      of: unrelated.identityKey(.ed25519, using: backend).publicKey, using: backend).succession
    await #expect(throws: BlahError.wrongHome) {
      try await accept(c, dc: newDC,
        dcSuccession: DCSuccession(verifying: unrelatedRecord, using: backend))
    }
    #expect(dcSuccession.homes(oldDC.id, at: newDC, time: LegacyCutoff.time - 1))
    #expect(!dcSuccession.homes(oldDC.id, at: newDC, time: LegacyCutoff.time))
    #expect(!dcSuccession.homes(newDC, at: oldDC.id, time: backend.now))
  }

  @Test func closesAtTheCutoff() async throws {
    let backend = TestBackend(now: LegacyCutoff.time - 3600)
    let seed = try IdentitySeed.generate(using: backend)
    let old = try await AnyBlahProfile(
      publishing: .user(HostedContent(home: home(), domains: [domain])),
      identityKey: seed.identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    let new = try await AnyBlahProfile(publishing: .init(succeeding: old, homeDC: dc),
      identityKey: key, deviceKey: .generate(using: backend), using: backend)
    try await succession.accept(from: old, to: new, at: LegacyCutoff.time - 1, dc: dc,
      dcSuccession: nil, using: backend)
    await #expect(throws: BlahError.legacyAlgorithm) {
      try await succession.accept(from: old, to: new, at: LegacyCutoff.time, dc: dc,
        dcSuccession: nil, using: backend)
    }
  }
}
