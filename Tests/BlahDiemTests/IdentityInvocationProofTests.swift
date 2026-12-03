import BlahDiem
import DiemTesting
import Testing

/// Blah proofs: a device signs a DC's statement for the identity it acts for.
@Suite struct IdentityInvocationProofTests {
  let backend = TestBackend()

  func identity(home: Home? = Fixture.home()) async throws -> BasicIdentity<UserProfile> {
    try await BasicIdentity(
      HostedContent(home: home, domains: [try DomainName("alice.one.example")]), using: backend)
  }

  @Test func blahIdentitiesUsePostQuantumKeysForSeparatePurposes() async throws {
    let alice = try await identity()
    let identityKey = alice.profile.identityKey.key, deviceKey = alice.deviceKey.publicKey.key
    #expect(identityKey.purpose == .identity && identityKey.algorithm == .mlDSA65)
    #expect(deviceKey.purpose == .device && deviceKey.algorithm == .mlDSA65)
    let consent = try await alice.prove(OAuthConsentChallenge.sample(expiresAt: backend.now + 60))
    #expect(consent.deviceID == alice.deviceKey.publicKey.id)
  }

  @Test func invocationProofBindsTheChallengeAndExactQuery() async throws {
    let alice = try await identity()
    let challenge = try InvocationChallenge(
      domain: DomainName("alice.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: Fixture.dcID, transportKeyID: 42, sessionID: 73)
    let query: [UInt8] = [1, 2, 3, 4, 5]
    let proof = try await alice.prove(InvocationStatement(challenge: challenge, payload: query))

    let received = try BlahProof<InvocationStatement>(encoding: proof.encoding)
    try await received.verify(against: alice.profile, using: backend)
    #expect(received.statement.challenge == challenge)
    #expect(received.statement.matches(query) && !received.statement.matches([1, 2, 3, 4, 6]))

    let elsewhere = try InvocationChallenge(
      domain: DomainName("bob.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: Fixture.dcID, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.invalidChallenge) {
      try await alice.prove(InvocationStatement(challenge: elsewhere, payload: query))
    }

    // Wrong DC is rejected for non-channel profiles even when the domain matches.
    let otherDC = Digest(hashing: [99])
    let foreignChallenge = try InvocationChallenge(
      domain: DomainName("alice.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: otherDC, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.wrongHome) {
      try await alice.prove(InvocationStatement(challenge: foreignChallenge, payload: query))
    }
    await #expect(throws: BlahError.wrongHome) {
      try await alice.prove(
        InvocationStatement(challenge: foreignChallenge, payload: query), viaRelayDC: otherDC)
    }

    // Bot, sticker set, DC, and unhosted profiles also reject foreign invocation challenges.
    let bot = try await BasicIdentity<BotProfile>(
      HostedContent(home: Fixture.home(), domains: [DomainName("bot.one.example")]), using: backend)
    let botForeign = try InvocationChallenge(
      domain: DomainName("bot.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: otherDC, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.wrongHome) {
      try await bot.prove(InvocationStatement(challenge: botForeign, payload: query))
    }
    await #expect(throws: BlahError.wrongHome) {
      try await bot.prove(InvocationStatement(challenge: botForeign, payload: query), viaRelayDC: otherDC)
    }
    let sticker = try await BasicIdentity<StickerSetProfile>(
      .init(home: Fixture.home(), shortName: DomainName("cats.one.example")), using: backend)
    let stickerForeign = try InvocationChallenge(
      domain: DomainName("cats.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: otherDC, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.wrongHome) {
      try await sticker.prove(InvocationStatement(challenge: stickerForeign, payload: query))
    }
    let dcIdentity = try await BasicIdentity<DCProfile>(
      DCProfile.Content(
        domains: [DomainName("dc.one.example")],
        endpoints: [.init(host: "dc.one.example", port: 443, tls: true)],
        bidcomEndpoints: [], transportPublicKey: "rsa"),
      using: backend)
    let dcForeign = try InvocationChallenge(
      domain: DomainName("dc.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: otherDC, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.wrongHome) {
      try await dcIdentity.prove(InvocationStatement(challenge: dcForeign, payload: query))
    }
    let unhostedUser = try await identity(home: nil)
    await #expect(throws: BlahError.wrongHome) {
      try await unhostedUser.prove(InvocationStatement(challenge: challenge, payload: query))
    }
  }

  @Test func channelAndCommunityRelayedInvocationRequiresExplicitRelayDC() async throws {
    let relayDC = Digest(hashing: [77])
    let thirdDC = Digest(hashing: [88])
    let query: [UInt8] = [9, 8, 7]

    let channel = try await BasicIdentity<ChannelProfile>(
      HostedContent(home: Fixture.home(), domains: [DomainName("news.one.example")]), using: backend)
    let community = try await BasicIdentity<CommunityProfile>(
      HostedContent(home: Fixture.home(), domains: [DomainName("hub.one.example")]), using: backend)
    let anyChannel = try await BasicIdentity<AnyBlahProfile>(
      .channel(HostedContent(home: Fixture.home(), domains: [DomainName("any.one.example")])),
      using: backend)
    let unhostedChannel = try await BasicIdentity<ChannelProfile>(
      HostedContent(home: nil, domains: [DomainName("unhosted.one.example")]), using: backend)

    let channelRelay = try InvocationChallenge(
      domain: DomainName("news.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: relayDC, transportKeyID: 42, sessionID: 73)
    // Default prove(_:) still rejects non-home DC even for channels.
    await #expect(throws: BlahError.wrongHome) {
      try await channel.prove(InvocationStatement(challenge: channelRelay, payload: query))
    }
    // Wrong expected relay DC is rejected.
    await #expect(throws: BlahError.wrongHome) {
      try await channel.prove(
        InvocationStatement(challenge: channelRelay, payload: query), viaRelayDC: thirdDC)
    }
    // Matching explicit relay DC succeeds and verifies against the channel profile.
    let channelProof = try await channel.prove(
      InvocationStatement(challenge: channelRelay, payload: query), viaRelayDC: relayDC)
    try await channelProof.verify(against: channel.profile, using: backend)

    // Community and AnyBlahProfile.channel also support explicit relay DC.
    let communityRelay = try InvocationChallenge(
      domain: DomainName("hub.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: relayDC, transportKeyID: 42, sessionID: 73)
    let communityProof = try await community.prove(
      InvocationStatement(challenge: communityRelay, payload: query), viaRelayDC: relayDC)
    try await communityProof.verify(against: community.profile, using: backend)

    let anyRelay = try InvocationChallenge(
      domain: DomainName("any.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: relayDC, transportKeyID: 42, sessionID: 73)
    let anyProof = try await anyChannel.prove(
      InvocationStatement(challenge: anyRelay, payload: query), viaRelayDC: relayDC)
    try await anyProof.verify(against: anyChannel.profile, using: backend)

    // Unhosted channels cannot sign relayed invocations.
    let unhostedChallenge = try InvocationChallenge(
      domain: DomainName("unhosted.one.example"), nonce: Fixture.nonce, expiresAt: backend.now + 120,
      dc: relayDC, transportKeyID: 42, sessionID: 73)
    await #expect(throws: BlahError.wrongHome) {
      try await unhostedChannel.prove(
        InvocationStatement(challenge: unhostedChallenge, payload: query), viaRelayDC: relayDC)
    }
  }

  @Test func oauthConsentBindsDiemApplicationIdentityAndValidatesRedirectURI() async throws {
    let alice = try await identity()
    let appIdentity = try await BasicIdentity<ApplicationProfile>(
      ApplicationProfile.Content(
        domains: [DomainName("notes.example")], name: "Notes",
        oauth: .init(publicClient: true, redirectURIs: ["https://notes.example/callback"])),
      using: backend)
    let app = appIdentity.profile
    let diemConsent = try OAuthConsentChallenge(
      dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60, application: app,
      appVersion: 3, redirectURI: "https://notes.example/callback", scopes: ["openid", "profile"],
      codeChallenge: String(repeating: "a", count: 43), state: "s", oidcNonce: "n")
    #expect(diemConsent.appIdentityID == app.id)
    #expect(diemConsent.appDomain == app.domains.first)
    #expect(diemConsent.matches(application: app))
    let decoded = try OAuthConsentChallenge(encoding: diemConsent.encoding)
    #expect(decoded == diemConsent && decoded.matches(application: app))
    try await alice.prove(diemConsent).verify(against: alice.profile, using: backend)

    // Derived api_id without appIdentityID/appDomain is rejected.
    #expect(throws: BlahError.invalidChallenge) {
      try OAuthConsentChallenge(
        dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60,
        appID: UInt64(app.wirePair.apiID), appName: "Notes", appVersion: 3,
        redirectURI: "https://notes.example/callback", scopes: ["profile"],
        codeChallenge: String(repeating: "a", count: 43), state: "", oidcNonce: "")
    }
    // Mismatched appIdentityID for a derived api_id is rejected.
    #expect(throws: BlahError.invalidChallenge) {
      try OAuthConsentChallenge(
        dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60,
        appID: UInt64(app.wirePair.apiID), appName: "Notes", appVersion: 3,
        redirectURI: "https://notes.example/callback", scopes: ["profile"],
        codeChallenge: String(repeating: "a", count: 43), state: "", oidcNonce: "",
        appIdentityID: Digest(hashing: [1, 2, 3]), appDomain: DomainName("notes.example"))
    }
    // Legacy api_id (< firstAPIID) with appIdentityID attached is rejected.
    #expect(throws: BlahError.invalidChallenge) {
      try OAuthConsentChallenge(
        dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60,
        appID: 17, appName: "Legacy", appVersion: 1,
        redirectURI: "https://notes.example/callback", scopes: ["profile"],
        codeChallenge: String(repeating: "a", count: 43), state: "", oidcNonce: "",
        appIdentityID: app.id, appDomain: DomainName("notes.example"))
    }
    // Unsafe redirect URIs are rejected in OAuthConsentChallenge too.
    for badRedirect in [
      "javascript:alert(1)", "data:text/html,hi", "http://notes.example/callback",
      "https://user@notes.example/callback", "https://notes.example/callback#frag",
      "https://notes.example/callback?code=123", "https://notes.example/callback?%63ode=123",
      "https://notes.example/callback?state=x", "https://notes.example/callback?iss=x",
      "https://notes.example/callback?error=x", "com.example.notes://onlyhost",
      "https://notes.example/cb\n", "x:y",
    ] {
      #expect(throws: BlahError.invalidChallenge) {
        try OAuthConsentChallenge(
          dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60,
          appID: 17, appName: "Notes", appVersion: 2, redirectURI: badRedirect,
          scopes: ["profile"], codeChallenge: String(repeating: "a", count: 43), state: "",
          oidcNonce: "")
      }
    }
  }

  @Test func loginProofNamesThisDeviceProfileAndHome() async throws {
    let alice = try await identity()
    func challenge(dc: DCAddress = Fixture.dc, expiresAt: UInt64? = nil, digest: Digest? = nil)
      throws -> LoginChallenge
    {
      try LoginChallenge(
        operation: .signUp, nonce: Fixture.nonce, expiresAt: expiresAt ?? backend.now + 120,
        identityID: alice.id, deviceID: alice.deviceKey.publicKey.id,
        profileDigest: digest ?? alice.profile.digest, dc: dc, authKeyID: 42, sessionID: 73)
    }
    let proof = try await alice.prove(challenge())
    try await BlahProof<LoginChallenge>(encoding: proof.encoding)
      .verify(against: alice.profile, using: backend)
    // A login proof is not an OAuth consent.
    #expect(throws: BlahError.invalidChallenge) {
      try BlahProof<OAuthConsentChallenge>(encoding: proof.encoding)
    }

    let otherDC = DCAddress(domain: try DomainName("two.example"), id: Digest(hashing: [8]))
    await #expect(throws: BlahError.wrongHome) { try await alice.prove(challenge(dc: otherDC)) }
    await #expect(throws: BlahError.invalidChallenge) {
      try await alice.prove(challenge(digest: Digest(hashing: [])))
    }
    await #expect(throws: BlahError.challengeExpired) {
      try await alice.prove(challenge(expiresAt: backend.now + 121))
    }
    await #expect(throws: BlahError.challengeExpired) {
      try await alice.prove(challenge(expiresAt: backend.now))
    }
    let unhosted = try await identity(home: nil)
    await #expect(throws: BlahError.wrongHome) {
      try await unhosted.prove(OAuthConsentChallenge.sample(expiresAt: backend.now + 60))
    }
  }

  @Test func approvalsRoundTripAndBindTheirHome() async throws {
    let alice = try await identity()
    let consent = try OAuthConsentChallenge.sample(expiresAt: backend.now + 60)
    #expect(try OAuthConsentChallenge(encoding: consent.encoding) == consent)
    try await alice.prove(consent).verify(against: alice.profile, using: backend)

    let link = try AccountLinkChallenge(
      dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60, operation: .confirm,
      identityID: alice.id, requestID: Fixture.nonce, externalID: "12345", label: "Work")
    #expect(try AccountLinkChallenge(encoding: link.encoding) == link)
    try await alice.prove(link).verify(against: alice.profile, using: backend)
    #expect(throws: BlahError.invalidChallenge) {
      try AccountLinkChallenge(
        dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: 1, operation: .read, externalID: "1")
    }
    #expect(throws: BlahError.invalidChallenge) {
      try AccountLinkChallenge(
        dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: 1, operation: .unlink, externalID: "01")
    }

    let admin = try DCAdminChallenge(
      dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: backend.now + 60, operation: .replace,
      revision: 3, document: [1])
    #expect(try DCAdminChallenge(encoding: admin.encoding) == admin)
    try await alice.prove(admin).verify(against: alice.profile, using: backend)
    #expect(throws: BlahError.invalidChallenge) {
      try DCAdminChallenge(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: 1, operation: .replace)
    }
  }

  @Test func aRemovedDevicesProofFailsAgainstTheNewProfile() async throws {
    var alice = try await identity()
    let phoneKey = try await DevicePrivateKey.generate(using: backend)
    let phone = try await BasicIdentity(
      profile: try await alice.add(phoneKey.publicKey), deviceKey: phoneKey, using: backend)
    let proof = try await phone.prove(OAuthConsentChallenge.sample(expiresAt: backend.now + 60))
    try await proof.verify(against: phone.profile, using: backend)
    let current = try await alice.remove(phoneKey.publicKey.id)
    await #expect(throws: DiemError.deviceNotListed) {
      try await proof.verify(against: current, using: backend)
    }
  }
}

extension OAuthConsentChallenge {
  static func sample(expiresAt: UInt64) throws -> Self {
    try Self(
      dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: expiresAt, appID: 17, appName: "Notes",
      appVersion: 2, redirectURI: "https://notes.example/callback", scopes: ["openid", "profile"],
      codeChallenge: String(repeating: "a", count: 43), state: "s", oidcNonce: "n")
  }
}
