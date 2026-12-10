import BlahDiem
import DiemTesting
import Testing

/// The legacy cutoff: from ``LegacyCutoff/time`` a legacy identity key, content signer or
/// signing device is refused for fresh proofs and as an authority, for every profile kind;
/// stored profiles keep verifying.
@Suite struct LegacyCutoffTests {
  /// One second before the cutoff.
  var backend = TestBackend(now: LegacyCutoff.time - 1)
  let domain = try! DomainName("alice.one.example")

  func user(identity: PublicKey.Algorithm, device: PublicKey.Algorithm) async throws
    -> BasicIdentity<UserProfile>
  {
    let identityKey: IdentityPrivateKey = if identity == .mlDSA87 {
      try await .generate(using: backend)
    } else { try await .restored(identity, using: backend) }
    let deviceKey: DevicePrivateKey = if device == .mlDSA65 {
      try await .generate(using: backend)
    } else { try await .restored(device, using: backend) }
    return try await BasicIdentity<UserProfile>(
      HostedContent(home: Fixture.home(account: 42), domains: [domain]),
      identityKey: identityKey, deviceKey: deviceKey, using: backend)
  }

  /// An invocation statement from the home DC, live from one second before the cutoff.
  func statement() throws -> InvocationStatement {
    try InvocationStatement(challenge: InvocationChallenge(domain: domain,
      nonce: Fixture.nonce, expiresAt: LegacyCutoff.time + 60, dc: Fixture.dcID,
      transportKeyID: 1, sessionID: 2), payload: [1])
  }

  /// A proof signed and verified one second before the cutoff; from it, verifying the same
  /// proof and signing a new one are refused.
  func expectRefusedAtTheCutoff(_ identity: BasicIdentity<UserProfile>) async throws {
    let before = LegacyCutoff.time - 1
    let proof = try await identity.prove(statement())
    try await proof.verify(against: identity.profile, at: before, using: backend)
    await #expect(throws: BlahError.legacyAlgorithm) {
      try await proof.verify(against: identity.profile, at: LegacyCutoff.time, using: backend)
    }
    // Diem's bare verification knows no cutoff.
    try await proof.verify(against: identity.profile, using: backend, at: LegacyCutoff.time)
    backend.advance(by: 1)
    await #expect(throws: BlahError.legacyAlgorithm) { try await identity.prove(statement()) }
  }

  @Test func refusesALegacyIdentityKeyWithACurrentDevice() async throws {
    try await expectRefusedAtTheCutoff(user(identity: .ed25519, device: .mlDSA65))
  }

  @Test func refusesALegacyDeviceOfACurrentIdentity() async throws {
    try await expectRefusedAtTheCutoff(user(identity: .mlDSA87, device: .p256))
  }

  @Test func refusesALegacySigningDeviceEvenWhenTheProfileIsCurrent() async throws {
    let alice = try await user(identity: .mlDSA87, device: .mlDSA65)
    let p256 = try await DevicePrivateKey.restored(.p256, using: backend).publicKey
    try alice.profile.requireCurrentAlgorithms(at: LegacyCutoff.time - 1, signer: p256)
    #expect(throws: BlahError.legacyAlgorithm) {
      try alice.profile.requireCurrentAlgorithms(at: LegacyCutoff.time, signer: p256)
    }
  }

  @Test func currentAlgorithmsPassAfterTheCutoff() async throws {
    for (identity, device) in [(PublicKey.Algorithm.mlDSA87, PublicKey.Algorithm.mlDSA65),
      (.mlDSA87, .p384), (.mlDSA65, .mlDSA65), (.p384, .p384)]
    {
      let backend = TestBackend(now: LegacyCutoff.time - 1)
      let alice = try await LegacyCutoffTests(backend: backend).user(identity: identity, device: device)
      backend.advance(by: 1)
      let proof = try await alice.prove(statement())
      try await proof.verify(against: alice.profile, at: LegacyCutoff.time, using: backend)
      try alice.profile.requireCurrentAlgorithms(at: LegacyCutoff.time + 86_400,
        signer: alice.deviceKey.publicKey)
    }
  }

  @Test func refusesLegacyDCAndApplicationProfilesAsAuthorities() async throws {
    let dcDomain = try DomainName("one.example")
    let dc = try await DCProfile(publishing: DCProfile.Content(domains: [dcDomain],
      endpoints: [.init(host: "one.example", port: 443, tls: true)], bidcomEndpoints: [],
      transportPublicKey: "rsa", namespaceGeneration: 1),
      identityKey: .restored(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    let pinned = DCAddress(domain: dcDomain, id: dc.id)
    #expect(try await dc.following(pinned: pinned, at: LegacyCutoff.time - 1, using: backend)
      == pinned)
    await #expect(throws: BlahError.legacyAlgorithm) {
      try await dc.following(pinned: pinned, at: LegacyCutoff.time, using: backend)
    }

    let application = try await ApplicationProfile(publishing: ApplicationProfile.Content(
      domains: [DomainName("app.example")], name: "App"),
      identityKey: .restored(.ed25519, using: backend),
      deviceKey: .generate(using: backend), using: backend)
    try application.requireCurrentAlgorithms(at: LegacyCutoff.time - 1)
    #expect(throws: BlahError.legacyAlgorithm) {
      try application.requireCurrentAlgorithms(at: LegacyCutoff.time)
    }
  }

  @Test func storedLegacyProfilesKeepVerifyingAfterTheCutoff() async throws {
    let alice = try await user(identity: .ed25519, device: .ed25519)
    let later = TestBackend(now: LegacyCutoff.time + 86_400)
    let any = try await AnyBlahProfile(verifying: alice.profile.encoding, using: later)
    #expect(any.id == alice.id)
    #expect(throws: BlahError.legacyAlgorithm) {
      try any.requireCurrentAlgorithms(at: later.now)
    }
  }
}
