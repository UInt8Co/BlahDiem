import BlahDiem
import DiemTesting
import Foundation
import Testing

/// Encodings of every record in `CDDL/blahdiem.cddl`, written by the code. Valid samples
/// come from BlahDiem's encoders and decode; invalid samples are altered encodings that
/// BlahDiem's decoders or acceptance checks reject. With `CDDL_SAMPLES` set to a path, the
/// samples are written there for Diem's `Scripts/check-cddl.rb`, which checks that the
/// CDDL agrees with both.
@Suite struct CDDLSampleTests {
  let backend = TestBackend()

  @Test func samplesMatchTheDecoders() async throws {
    var samples = CDDLSamples()
    let d = { (name: String) in try! DomainName(name) }

    // Hosted profiles.
    let decodeUser: ([UInt8]) throws -> Void = { _ = try UserProfile(encoding: $0) }
    let decodeChannel: ([UInt8]) throws -> Void = { _ = try ChannelProfile(encoding: $0) }
    let hosted: [(String, HostedContent)] = [
      ("unhosted", HostedContent(home: nil)),
      ("pending", HostedContent(home: Fixture.home(), domains: [d("alice.one.example")])),
      ("allocated", HostedContent(home: Fixture.home(account: 42), domains: [d("a.example"), d("b.example")])),
    ]
    let decodeBot: ([UInt8]) throws -> Void = { _ = try BotProfile(encoding: $0) }
    for (label, content) in hosted {
      try samples.valid("user-profile", "user-\(label)",
        await BasicIdentity<UserProfile>(content, using: backend).profile.encoding, decodeUser)
      try samples.valid("bot-profile", "bot-\(label)",
        await BasicIdentity<BotProfile>(.init(content), using: backend).profile.encoding, decodeBot)
      try samples.valid("channel-profile", "channel-\(label)",
        await BasicIdentity<ChannelProfile>(content, using: backend).profile.encoding, decodeChannel)
    }
    let botWithTraits = try await BasicIdentity<BotProfile>(
      .init(hosted[2].1, recommendedTraits: ["guestchat", "message_hook"]), using: backend).profile.encoding
    try samples.valid("bot-profile", "bot-traits", botWithTraits, decodeBot)
    try samples.valid("bot-profile", "bot-successor-with-traits",
      await BasicIdentity<BotProfile>(.init(home: Fixture.home(account: 42),
        domains: [d("a.example")], predecessor: Digest(hashing: [1]),
        recommendedTraits: ["connect", "guestchat"]), using: backend).profile.encoding, decodeBot)
    let user = try await BasicIdentity<UserProfile>(hosted[2].1, using: backend).profile.encoding
    let channel = try await BasicIdentity<ChannelProfile>(hosted[2].1, using: backend).profile.encoding
    try samples.valid("user-profile", "user-traits-ignored-as-unknown",
      user.editingBlah { $0[.unsigned(3)] = .array([.text("guestchat")]) }, decodeUser)
    try samples.invalid("bot-profile", "bot-traits-null",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .null }, decodeBot)
    try samples.invalid("bot-profile", "bot-traits-empty",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .array([]) }, decodeBot)
    // CDDL cannot say that array items are distinct, so only the decoder refuses this one.
    let duplicateTraits = try botWithTraits.editingBlah {
      $0[.unsigned(3)] = .array([.text("guestchat"), .text("guestchat")])
    }
    #expect(throws: (any Error).self) { try decodeBot(duplicateTraits) }
    try samples.invalid("bot-profile", "bot-traits-uppercase",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .array([.text("GuestChat")]) }, decodeBot)
    try samples.invalid("bot-profile", "bot-traits-invalid-char",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .array([.text("bad-trait")]) }, decodeBot)
    try samples.invalid("bot-profile", "bot-traits-too-many",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .array((0...16).map { .text("t\($0)") }) }, decodeBot)
    try samples.invalid("bot-profile", "bot-traits-non-string",
      botWithTraits.editingBlah { $0[.unsigned(3)] = .array([.unsigned(1)]) }, decodeBot)
    try samples.valid("user-profile", "user-unknown-keys",
      user.editingBlah { $0[.unsigned(9)] = .text("future"); $0[.text("org.example.x")] = .unsigned(1) }, decodeUser)
    try samples.valid("user-profile", "user-other-application",
      user.editingContent { $0[.text("org.example.other")] = .array([.unsigned(1)]) }, decodeUser)
    let successor = try await BasicIdentity<UserProfile>(HostedContent(home: Fixture.home(account: 42),
      domains: [d("a.example")], predecessor: Digest(hashing: [1])), using: backend).profile.encoding
    try samples.valid("user-profile", "user-successor", successor, decodeUser)
    try samples.valid("sticker-set-profile", "sticker-set-successor",
      await BasicIdentity<StickerSetProfile>(.init(home: Fixture.home(account: 9),
        shortName: d("cats.one.example"), predecessor: Digest(hashing: [1])), using: backend)
        .profile.encoding) { _ = try StickerSetProfile(encoding: $0) }
    try samples.invalid("user-profile", "user-predecessor-not-a-digest",
      successor.editingBlah { $0[.unsigned(2)] = .bytes([1, 2, 3]) }, decodeUser)
    try samples.invalid("user-profile", "user-predecessor-null",
      successor.editingBlah { $0[.unsigned(2)] = .null }, decodeUser)
    try samples.invalid("user-profile", "user-without-home-key", user.editingBlah { $0[.unsigned(1)] = nil }, decodeUser)
    try samples.invalid("user-profile", "user-account-0", user.editingHome { $0[.unsigned(3)] = .unsigned(0) }, decodeUser)
    try samples.invalid("user-profile", "user-account-2^53-1",
      user.editingHome { $0[.unsigned(3)] = .unsigned(9_007_199_254_740_991) }, decodeUser)
    try samples.invalid("user-profile", "user-epoch-0", user.editingHome { $0[.unsigned(1)] = .unsigned(0) }, decodeUser)
    try samples.invalid("user-profile", "user-blah-field-not-a-map",
      user.editingContent { $0[.text("com.blahim")] = .unsigned(5) }, decodeUser)
    try samples.invalid("user-profile", "user-without-blah-field",
      user.editingContent { $0[.text("com.blahim")] = nil }, decodeUser)
    try samples.valid("channel-profile", "channel-account-below-limit",
      channel.editingHome { $0[.unsigned(3)] = .unsigned(997_852_516_351) }, decodeChannel)
    try samples.invalid("channel-profile", "channel-account-at-limit",
      channel.editingHome { $0[.unsigned(3)] = .unsigned(997_852_516_352) }, decodeChannel)

    // Communities take Telegram's non-regular channel ID band, both ends inclusive.
    let decodeCommunity: ([UInt8]) throws -> Void = { _ = try CommunityProfile(encoding: $0) }
    var communityHosted = hosted
    communityHosted[2].1.home?.account = 1_002_147_483_649
    for (label, content) in communityHosted {
      try samples.valid("community-profile", "community-\(label)",
        await BasicIdentity<CommunityProfile>(content, using: backend).profile.encoding, decodeCommunity)
    }
    let community = try await BasicIdentity<CommunityProfile>(communityHosted[2].1, using: backend)
      .profile.encoding
    for (label, account) in [("first", 1_002_147_483_649), ("last", 2_999_999_999_999)] as [(String, UInt64)] {
      try samples.valid("community-profile", "community-account-\(label)",
        community.editingHome { $0[.unsigned(3)] = .unsigned(account) }, decodeCommunity)
    }
    for (label, account) in [("below-band", 1_002_147_483_648), ("above-band", 3_000_000_000_000),
      ("regular-channel", 5)] as [(String, UInt64)]
    {
      try samples.invalid("community-profile", "community-account-\(label)",
        community.editingHome { $0[.unsigned(3)] = .unsigned(account) }, decodeCommunity)
    }
    try samples.invalid("channel-profile", "channel-account-in-community-band",
      channel.editingHome { $0[.unsigned(3)] = .unsigned(1_002_147_483_649) }, decodeChannel)

    let decodeSticker: ([UInt8]) throws -> Void = { _ = try StickerSetProfile(encoding: $0) }
    let sticker = try await BasicIdentity<StickerSetProfile>(
      .init(home: Fixture.home(account: 9), shortName: d("cats.one.example")), using: backend).profile.encoding
    try samples.valid("sticker-set-profile", "sticker-set", sticker, decodeSticker)
    try samples.invalid("sticker-set-profile", "sticker-set-two-domains",
      sticker.editingContent { $0[.unsigned(9)] = .array([.text("a.example"), .text("b.example")]) }, decodeSticker)

    // DCs.
    let decodeDC: ([UInt8]) throws -> Void = { _ = try DCProfile(encoding: $0) }
    let dcContent = DCProfile.Content(domains: [d("one.example")],
      endpoints: [.init(host: "one.example", port: 443, tls: true),
        .init(host: "one.example", port: 443, tls: true, transport: .webSocket, path: "/apiws?x=1"),
        .init(host: "2001:db8::1", port: 80, tls: false)],
      bidcomEndpoints: [.init(host: "peer.one.example", port: 8443, tls: true)],
      transportPublicKey: "-----BEGIN RSA PUBLIC KEY-----\nMIIB\n-----END RSA PUBLIC KEY-----",
      namespaceGeneration: 12)
    let dcIdentity = try await BasicIdentity<DCProfile>(dcContent, using: backend)
    let dc = dcIdentity.profile.encoding
    try samples.valid("dc-profile", "dc", dc, decodeDC)
    var bare = dcContent
    bare.bidcomEndpoints = []
    bare.namespaceGeneration = nil
    try samples.valid("dc-profile", "dc-bare", await BasicIdentity<DCProfile>(bare, using: backend).profile.encoding, decodeDC)
    func endpoint(_ list: UInt64, _ index: Int, _ edit: @escaping (inout [CBOR: CBOR]) -> Void) throws -> [UInt8] {
      try dc.editingBlah { blah in
        var entries = try blah[.unsigned(list)]!.arrayValue()
        var entry = try entries[index].mapValue()
        edit(&entry)
        entries[index] = .map(entry)
        blah[.unsigned(list)] = .array(entries)
      }
    }
    // A successor DC carries the succession record at key 6.
    let dcSeed = try IdentitySeed.generate(using: backend)
    let (dcSuccession, dcSuccessor) = try await dcSeed.succession(
      of: dcSeed.identityKey(.ed25519, using: backend).publicKey, using: backend)
    var successorContent = dcContent
    successorContent.succession = dcSuccession
    let successorDC = try await BasicIdentity<DCProfile>(successorContent, identityKey: dcSuccessor,
      deviceKey: .generate(using: backend), using: backend).profile.encoding
    try samples.valid("dc-profile", "dc-successor", successorDC, decodeDC)
    try samples.invalid("dc-profile", "dc-succession-not-bytes",
      successorDC.editingBlah { $0[.unsigned(6)] = .unsigned(1) }, decodeDC)
    try samples.invalid("dc-profile", "dc-succession-not-a-succession",
      successorDC.editingBlah { $0[.unsigned(6)] = .bytes(CBOR.record([:]).encoded) }, decodeDC)
    try samples.invalid("dc-profile", "dc-succession-null",
      successorDC.editingBlah { $0[.unsigned(6)] = .null }, decodeDC)
    // Media endpoints sit at key 7, absent rather than empty.
    let media = { (index: Int) in
      DCProfile.Endpoint(host: "media\(index).one.example", port: 443, tls: true)
    }
    var mediaContent = dcContent
    mediaContent.mediaEndpoints = [dcContent.endpoints[1]] + (1..<8).map(media)
    let mediaDC = try await BasicIdentity<DCProfile>(mediaContent, using: backend).profile.encoding
    try samples.valid("dc-profile", "dc-media-endpoints", mediaDC, decodeDC)
    func mediaList(_ edit: @escaping (inout [CBOR]) -> Void) throws -> [UInt8] {
      try mediaDC.editingBlah { blah in
        var entries = try blah[.unsigned(7)]!.arrayValue()
        edit(&entries)
        blah[.unsigned(7)] = .array(entries)
      }
    }
    try samples.valid("dc-profile", "dc-media-endpoint-single", mediaList { $0 = [$0[1]] }, decodeDC)
    try samples.invalid("dc-profile", "dc-media-endpoints-empty", mediaList { $0 = [] }, decodeDC)
    try samples.invalid("dc-profile", "dc-media-endpoints-too-many",
      mediaList { $0.append(.map([.unsigned(0): .text("media8.one.example"), .unsigned(1): .unsigned(443),
        .unsigned(2): .bool(true), .unsigned(3): .unsigned(0), .unsigned(4): .null])) }, decodeDC)
    try samples.invalid("dc-profile", "dc-media-endpoints-null",
      mediaDC.editingBlah { $0[.unsigned(7)] = .null }, decodeDC)
    try samples.invalid("dc-profile", "dc-media-endpoint-not-a-map", mediaList { $0[0] = .null }, decodeDC)
    try samples.valid("dc-profile", "dc-ignored-key-1", dc.editingBlah { $0[.unsigned(1)] = .text("ignored") }, decodeDC)
    try samples.valid("dc-profile", "dc-websocket-root-path", endpoint(2, 1) { $0[.unsigned(4)] = .text("/") }, decodeDC)
    try samples.invalid("dc-profile", "dc-without-domains", dc.editingContent { $0[.unsigned(9)] = .array([]) }, decodeDC)
    try samples.invalid("dc-profile", "dc-without-client-endpoints",
      dc.editingBlah { $0[.unsigned(2)] = .array([]) }, decodeDC)
    try samples.invalid("dc-profile", "dc-websocket-bidcom-endpoint", endpoint(3, 0) {
      $0[.unsigned(3)] = .unsigned(1)
      $0[.unsigned(4)] = .text("/ws")
    }, decodeDC)
    try samples.invalid("dc-profile", "dc-tcp-endpoint-with-path", endpoint(2, 0) { $0[.unsigned(4)] = .text("/x") }, decodeDC)
    try samples.invalid("dc-profile", "dc-websocket-path-//", endpoint(2, 1) { $0[.unsigned(4)] = .text("//x") }, decodeDC)
    try samples.invalid("dc-profile", "dc-websocket-path-fragment",
      endpoint(2, 1) { $0[.unsigned(4)] = .text("/a#b") }, decodeDC)
    try samples.invalid("dc-profile", "dc-endpoint-port-0", endpoint(2, 0) { $0[.unsigned(1)] = .unsigned(0) }, decodeDC)
    try samples.invalid("dc-profile", "dc-endpoint-host-space",
      endpoint(2, 0) { $0[.unsigned(0)] = .text("bad host") }, decodeDC)
    try samples.invalid("dc-profile", "dc-empty-transport-key", dc.editingBlah { $0[.unsigned(4)] = .text("") }, decodeDC)

    // Applications.
    let decodeApp: ([UInt8]) throws -> Void = { _ = try ApplicationProfile(encoding: $0) }
    let full = ApplicationProfile.Content(
      domains: [d("app.example"), d("alias.example")], name: "Example Messenger",
      downloadURL: "https://app.example/download",
      bot: .init(id: Digest(hashing: [1]), dc: Fixture.dcID),
      oauth: .init(publicClient: false,
        redirectURIs: ["https://app.example/callback", "com.example.app:/oauth", "http://127.0.0.1/cb"],
        clientKeys: [
          .init(keyID: "p384-1", algorithm: .es384, rawRepresentation: [4] + [UInt8](repeating: 3, count: 96)),
        ]),
      push: .init(credentialsURL: "https://push.app.example/credentials",
        apns: .init(topic: "com.example.app", productionURL: "https://push.app.example/apns",
          sandboxURL: "https://push.app.example/apns-sandbox"),
        webPush: .init(proxyURL: "https://push.app.example/web",
          vapidPublicKey: [4] + [UInt8](repeating: 6, count: 64))),
      versions: [-5, 0, 100, 200, 300])
    let app = try await BasicIdentity<ApplicationProfile>(full, using: backend).profile.encoding
    try samples.valid("application-profile", "app-full", app, decodeApp)
    try samples.valid("application-profile", "app-minimal", await BasicIdentity<ApplicationProfile>(
      .init(domains: [d("min.example")], name: "M", oauth: .init(publicClient: true, redirectURIs: ["com.example.min:/cb"]),
        push: .init(credentialsURL: "https://p.example"), versions: []), using: backend).profile.encoding, decodeApp)
    // Applications have no succession: a record at the next key is an unknown key, ignored.
    try samples.valid("application-profile", "app-unknown-key-9",
      app.editingBlah { $0[.unsigned(9)] = .bytes(dcSuccession.encoding) }, decodeApp)
    for (label, access) in [("read", ApplicationProfile.AttributeAccess.read), ("read-write", .readWrite)] {
      var content = full
      content.attributeAccess = access
      try samples.valid("application-profile", "app-attribute-access-\(label)",
        await BasicIdentity<ApplicationProfile>(content, using: backend).profile.encoding, decodeApp)
    }
    for (label, value) in [("null", CBOR.null), ("unknown-code", .unsigned(3))] {
      try samples.valid("application-profile", "app-attribute-access-\(label)",
        app.editingBlah { $0[.unsigned(8)] = value }, decodeApp)
    }
    for (label, value) in [("negative", CBOR.negative(-1)), ("text", .text("read")), ("bool", .bool(true))] {
      try samples.invalid("application-profile", "app-attribute-access-\(label)",
        app.editingBlah { $0[.unsigned(8)] = value }, decodeApp)
    }
    func nested(_ key: UInt64, _ edit: @escaping (inout [CBOR: CBOR]) throws -> Void) throws -> [UInt8] {
      try app.editingBlah { blah in
        var map = try blah[.unsigned(key)]!.mapValue()
        try edit(&map)
        blah[.unsigned(key)] = .map(map)
      }
    }
    try samples.invalid("application-profile", "app-http-download-url",
      app.editingBlah { $0[.unsigned(3)] = .text("http://app.example") }, decodeApp)
    try samples.invalid("application-profile", "app-url-without-host",
      app.editingBlah { $0[.unsigned(3)] = .text("https:///x") }, decodeApp)
    try samples.invalid("application-profile", "app-empty-name", app.editingBlah { $0[.unsigned(2)] = .text("") }, decodeApp)
    try samples.invalid("application-profile", "app-oauth-without-redirects",
      nested(5) { $0[.unsigned(1)] = .array([]) }, decodeApp)
    try samples.invalid("application-profile", "app-redirect-without-scheme",
      nested(5) { $0[.unsigned(1)] = .array([.text("no-scheme")]) }, decodeApp)
    try samples.invalid("application-profile", "app-redirect-javascript",
      nested(5) { $0[.unsigned(1)] = .array([.text("javascript:alert(1)")]) }, decodeApp)
    try samples.invalid("application-profile", "app-redirect-plaintext-http",
      nested(5) { $0[.unsigned(1)] = .array([.text("http://app.example/cb")]) }, decodeApp)
    try samples.invalid("application-profile", "app-redirect-userinfo",
      nested(5) { $0[.unsigned(1)] = .array([.text("https://user@app.example/cb")]) }, decodeApp)
    func clientKey(_ algorithm: UInt64, _ bytes: [UInt8]) throws -> [UInt8] {
      try nested(5) { oauth in
        var keys = try oauth[.unsigned(2)]!.arrayValue()
        var key = try keys[0].mapValue()
        key[.unsigned(1)] = .unsigned(algorithm)
        key[.unsigned(2)] = .bytes(bytes)
        keys[0] = .map(key)
        oauth[.unsigned(2)] = .array(keys)
      }
    }
    // Published profiles may list legacy EdDSA and ES256 keys; new content lists ES384 only.
    try samples.valid("application-profile", "app-published-eddsa-key",
      clientKey(1, [UInt8](repeating: 3, count: 32)), decodeApp)
    try samples.valid("application-profile", "app-published-es256-key",
      clientKey(2, [4] + [UInt8](repeating: 3, count: 64)), decodeApp)
    try samples.invalid("application-profile", "app-eddsa-key-65-bytes",
      clientKey(1, [UInt8](repeating: 3, count: 65)), decodeApp)
    try samples.invalid("application-profile", "app-es256-key-97-bytes",
      clientKey(2, [4] + [UInt8](repeating: 3, count: 96)), decodeApp)
    try samples.invalid("application-profile", "app-es384-key-65-bytes",
      clientKey(7, [4] + [UInt8](repeating: 3, count: 64)), decodeApp)
    try samples.invalid("application-profile", "app-es384-key-98-bytes",
      clientKey(7, [4] + [UInt8](repeating: 3, count: 97)), decodeApp)
    try samples.invalid("application-profile", "app-client-key-algorithm-5",
      clientKey(5, [UInt8](repeating: 3, count: 1952)), decodeApp)
    try samples.invalid("application-profile", "app-vapid-key-64-bytes", nested(6) { push in
      var web = try push[.unsigned(2)]!.mapValue()
      web[.unsigned(1)] = .bytes([UInt8](repeating: 4, count: 64))
      push[.unsigned(2)] = .map(web)
    }, decodeApp)

    // Statements and proofs, from a user hosted at Fixture.dc.
    let alice = try await BasicIdentity<UserProfile>(
      HostedContent(home: Fixture.home(account: 42), domains: [d("alice.one.example")]), using: backend)
    let soon = backend.now + 60
    func statement<S: BlahStatement>(_ rule: String, _ label: String, _ value: S) async throws {
      try samples.valid(rule, label, value.encoding) { _ = try S(encoding: $0) }
      try samples.valid("blah-proof", "\(label)-proof", await alice.prove(value).encoding) {
        _ = try BlahProof<S>(encoding: $0)
      }
    }
    func rejected<S: BlahStatement>(_ type: S.Type, _ rule: String, _ label: String, _ value: S,
      _ edit: (inout [CBOR: CBOR]) -> Void) throws
    {
      var map = try CBOR(decoding: value.encoding).mapValue()
      edit(&map)
      try samples.invalid(rule, label, CBOR.map(map).encoded) { _ = try S(encoding: $0) }
    }

    let login = try LoginChallenge(operation: .signIn, nonce: Fixture.nonce, expiresAt: soon,
      identityID: alice.id, deviceID: alice.deviceKey.publicKey.id, profileDigest: alice.profile.digest,
      dc: Fixture.dc, authKeyID: -1, sessionID: 73)
    try await statement("login-challenge", "login", login)
    var extended = try CBOR(decoding: login.encoding).mapValue()
    extended[.unsigned(12)] = .unsigned(1)
    extended[.text("org.example.x")] = .unsigned(2)
    try samples.valid("login-challenge", "login-extensions", CBOR.map(extended).encoded) {
      _ = try LoginChallenge(encoding: $0)
    }
    try rejected(LoginChallenge.self, "login-challenge", "login-text-tag", login) { $0[.unsigned(0)] = .text("Blah/login") }
    try rejected(LoginChallenge.self, "login-challenge", "login-uppercase-domain", login) {
      $0[.unsigned(8)] = .text("One.example")
    }
    try rejected(LoginChallenge.self, "login-challenge", "login-session-0", login) { $0[.unsigned(11)] = .unsigned(0) }
    try rejected(LoginChallenge.self, "login-challenge", "login-short-nonce", login) {
      $0[.unsigned(3)] = .bytes(Array(repeating: 0, count: 31))
    }

    let invocation = try InvocationChallenge(domain: d("alice.one.example"), nonce: Fixture.nonce,
      expiresAt: soon, dc: Fixture.dcID, transportKeyID: 42, sessionID: 73)
    try samples.valid("invocation-challenge", "invocation-challenge", invocation.encoding) {
      _ = try InvocationChallenge(encoding: $0)
    }
    let invocationStatement = InvocationStatement(challenge: invocation, payload: [1, 2, 3])
    try await statement("invocation-statement", "invocation-statement", invocationStatement)
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-digest-algorithm-2",
      invocationStatement) { $0[.unsigned(3)] = .unsigned(2) }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-not-a-challenge",
      invocationStatement) { $0[.unsigned(2)] = .bytes([0]) }
    // Version 2 binds the actor and listed users; version 1 treats keys 5 and 6 as unknown.
    // CDDL cannot state the users' order; IdentityInvocationProofTests checks it.
    let actor = try InvocationStatement.Hosting(identity: alice.id, epoch: 1)
    let bound = InvocationStatement(challenge: invocation, payload: [1, 2, 3], binding: try .init(
      actor: actor, users: [.init(number: 42, hosting: actor),
        .init(number: 9_007_199_254_740_991, hosting: try .init(identity: Fixture.dcID, epoch: 3))]))
    try await statement("invocation-statement", "invocation-statement-v2", bound)
    try await statement("invocation-statement", "invocation-statement-v2-actor-only",
      InvocationStatement(challenge: invocation, payload: [1, 2, 3], binding: try .init(actor: actor)))
    var boundExtended = try CBOR(decoding: bound.encoding).mapValue()
    boundExtended[.unsigned(7)] = .text("future")
    try samples.valid("invocation-statement", "invocation-statement-v2-extensions",
      CBOR.map(boundExtended).encoded) { _ = try InvocationStatement(encoding: $0) }
    var legacy = try CBOR(decoding: bound.encoding).mapValue()
    legacy[.unsigned(1)] = .unsigned(1)
    try samples.valid("invocation-statement", "invocation-statement-v1-with-keys-5-6",
      CBOR.map(legacy).encoded) { bytes throws in
      let decoded = try InvocationStatement(encoding: bytes)
      #expect(decoded.binding == nil)
    }
    let id = CBOR.bytes(alice.id.bytes)
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v3", bound) {
      $0[.unsigned(1)] = .unsigned(3)
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-without-actor", bound) {
      $0[.unsigned(5)] = nil
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-without-users", bound) {
      $0[.unsigned(6)] = nil
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-actor-epoch-0", bound) {
      $0[.unsigned(5)] = .array([id, .unsigned(0)])
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-user-0", bound) {
      $0[.unsigned(6)] = .array([.array([.unsigned(0), id, .unsigned(1)])])
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-user-2^53", bound) {
      $0[.unsigned(6)] = .array([.array([.unsigned(1 << 53), id, .unsigned(1)])])
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-17-users", bound) {
      $0[.unsigned(6)] = .array((1...17).map { .array([.unsigned(UInt64($0)), id, .unsigned(1)]) })
    }
    try rejected(InvocationStatement.self, "invocation-statement", "invocation-v2-short-identity", bound) {
      $0[.unsigned(5)] = .array([.bytes([UInt8](repeating: 1, count: 31)), .unsigned(1)])
    }

    let consent = try OAuthConsentChallenge(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon,
      appID: 17, appName: "Notes", appVersion: 2, redirectURI: "https://notes.example/callback",
      scopes: ["openid", "profile"], codeChallenge: String(repeating: "a", count: 43), state: "",
      oidcNonce: "n")
    try await statement("oauth-consent-challenge", "consent", consent)
    let appProfile = try ApplicationProfile(encoding: app)
    let diemConsent = try OAuthConsentChallenge(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon,
      application: appProfile, appVersion: 2, redirectURI: "https://app.example/callback",
      scopes: ["openid", "profile"], codeChallenge: String(repeating: "a", count: 43), state: "",
      oidcNonce: "n")
    try await statement("oauth-consent-challenge", "consent-diem-app", diemConsent)
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-v1", consent) {
      $0[.unsigned(1)] = .unsigned(1)
    }
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-derived-without-identity", diemConsent) {
      $0[.unsigned(14)] = .null
      $0[.unsigned(15)] = .null
    }
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-javascript-redirect", consent) {
      $0[.unsigned(9)] = .text("javascript:alert(1)")
    }
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-pkce-42", consent) {
      $0[.unsigned(11)] = .text(String(repeating: "a", count: 42))
    }
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-api-id-above-int32", consent) {
      $0[.unsigned(6)] = .unsigned(2_147_483_648)
    }
    try rejected(OAuthConsentChallenge.self, "oauth-consent-challenge", "consent-without-scopes", consent) {
      $0[.unsigned(10)] = .array([])
    }

    let links: [(String, AccountLinkChallenge)] = [
      ("read", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .read)),
      ("start", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .start)),
      ("start-replacing", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .start,
        previousExternalID: "77")),
      ("confirm", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .confirm,
        identityID: alice.id, requestID: Fixture.nonce, externalID: "12345", label: "Work")),
      ("confirm-replacing", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .confirm,
        identityID: alice.id, requestID: Fixture.nonce, externalID: "12345", previousExternalID: "9")),
      ("unlink", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .unlink,
        externalID: "9223372036854775807")),
    ]
    for (label, link) in links { try await statement("account-link-challenge", "link-\(label)", link) }
    let link = { (index: Int) in links[index].1 }
    let rule = "account-link-challenge"
    try rejected(AccountLinkChallenge.self, rule, "link-read-with-account", link(0)) { $0[.unsigned(10)] = .text("1") }
    try rejected(AccountLinkChallenge.self, rule, "link-unlink-leading-zero", link(5)) { $0[.unsigned(10)] = .text("01") }
    try rejected(AccountLinkChallenge.self, rule, "link-unlink-without-account", link(5)) { $0[.unsigned(10)] = .text("") }
    try rejected(AccountLinkChallenge.self, rule, "link-confirm-without-identity", link(3)) { $0[.unsigned(8)] = .bytes([]) }
    try rejected(AccountLinkChallenge.self, rule, "link-unknown-provider", link(3)) { $0[.unsigned(7)] = .unsigned(2) }
    try rejected(AccountLinkChallenge.self, rule, "link-unknown-operation", link(1)) { $0[.unsigned(6)] = .unsigned(5) }

    let admins: [(String, DCAdminChallenge)] = [
      ("read", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .read)),
      ("replace", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .replace,
        revision: 3, document: [1, 2])),
      ("link-bot", try .init(dc: Fixture.dc, nonce: Fixture.nonce, expiresAt: soon, operation: .linkBot,
        document: [1])),
    ]
    for (label, admin) in admins { try await statement("dc-admin-challenge", "admin-\(label)", admin) }
    try rejected(DCAdminChallenge.self, "dc-admin-challenge", "admin-read-with-document", admins[0].1) {
      $0[.unsigned(8)] = .bytes([1])
    }
    try rejected(DCAdminChallenge.self, "dc-admin-challenge", "admin-replace-revision-0", admins[1].1) {
      $0[.unsigned(7)] = .unsigned(0)
    }
    try rejected(DCAdminChallenge.self, "dc-admin-challenge", "admin-link-bot-with-revision", admins[2].1) {
      $0[.unsigned(7)] = .unsigned(1)
    }

    let proof = try await alice.prove(login)
    func proofMessage(_ edit: (inout [CBOR: CBOR]) throws -> Void) throws -> [UInt8] {
      var message = try CBOR(decoding: proof.record.signedMessage.message).mapValue()
      try edit(&message)
      var signed = try CBOR(decoding: proof.encoding).mapValue()
      signed[.unsigned(0)] = .bytes(CBOR.map(message).encoded)
      return CBOR.map(signed).encoded
    }
    let decodeLoginProof: ([UInt8]) throws -> Void = { _ = try BlahProof<LoginChallenge>(encoding: $0) }
    try samples.invalid("blah-proof", "proof-second-application",
      proofMessage { $0[.text("org.example.x")] = .unsigned(1) }, decodeLoginProof)
    try samples.invalid("blah-proof", "proof-unknown-statement-tag", proofMessage { message in
      var statement = try message[.text("com.blahim")]!.mapValue()
      statement[.unsigned(0)] = .unsigned(99)
      message[.text("com.blahim")] = .map(statement)
    }, decodeLoginProof)

    // Client namespaces: encoded only, as storage names.
    try samples.valid("client-namespace", "namespace-dc", ClientNamespace(
      profile: dcIdentity.profile, dc: DCAddress(domain: d("one.example"), id: dcIdentity.id),
      generation: 12).encoding) { _ in }
    try samples.valid("client-namespace", "namespace-user", ClientNamespace(
      profile: alice.profile, dc: Fixture.dc, generation: 1).encoding) { _ in }

    // Device-link grants, as Blah accepts them.
    let seed = try IdentitySeed(entropy: Array(repeating: 8, count: 32))
    let linked = try await BasicIdentity<AnyBlahProfile>(
      .user(HostedContent(home: Fixture.home(account: 42), domains: [d("link.example")])),
      identityKey: seed.identityKey(.mlDSA87, using: backend),
      deviceKey: .generate(using: backend), using: backend)
    let recipient = try await DeviceLinkRequest.makeRecipientKey(using: backend)
    let sealed = try await seed.sealed(to: recipient.publicKey, identity: linked.profile.identityKey,
      using: backend)
    let now = backend.now
    let accept: ([UInt8]) throws -> Void = {
      let grant = try DeviceLinkGrant(encoding: $0)
      try grant.acceptLink(of: AnyBlahProfile(encoding: grant.profile), at: now, expectedDC: nil)
    }
    let plain = try DeviceLinkGrant(profile: linked.profile, domain: d("link.example"), metadata: nil).encoding
    let withMetadata = try DeviceLinkGrant(profile: linked.profile, domain: d("link.example"), seed: sealed,
      metadata: [1, 2, 3]).encoding
    try samples.valid("blah-device-link-grant", "grant", plain, accept)
    try samples.valid("blah-device-link-grant", "grant-seed-metadata", withMetadata, accept)
    func grant(_ bytes: [UInt8], _ edit: (inout [CBOR: CBOR]) -> Void) throws -> [UInt8] {
      var map = try CBOR(decoding: bytes).mapValue()
      edit(&map)
      return CBOR.map(map).encoded
    }
    try samples.invalid("blah-device-link-grant", "grant-metadata-over-16384", grant(withMetadata) {
      $0[.text("com.blahim")] = .bytes(Array(repeating: 0, count: 16_385))
    }, accept)
    try samples.invalid("blah-device-link-grant", "grant-metadata-text",
      grant(withMetadata) { $0[.text("com.blahim")] = .text("x") }, accept)
    let bot = try await BasicIdentity<BotProfile>(.init(hosted[2].1), using: backend).profile.encoding
    try samples.invalid("blah-device-link-grant", "grant-of-bot",
      grant(plain) { $0[.unsigned(2)] = .bytes(bot) }, accept)

    try samples.write()
  }
}

/// Samples for Diem's `Scripts/check-cddl.rb`: `valid|invalid RULE LABEL HEX` lines.
struct CDDLSamples {
  private var lines: [String] = []

  /// Records an encoding that `decode` accepts.
  mutating func valid(_ rule: String, _ label: String, _ bytes: [UInt8],
    _ decode: ([UInt8]) throws -> Void) throws
  {
    try decode(bytes)
    append("valid", rule, label, bytes)
  }

  /// Records an encoding that `decode` rejects.
  mutating func invalid(_ rule: String, _ label: String, _ bytes: [UInt8],
    _ decode: ([UInt8]) throws -> Void)
  {
    #expect(throws: (any Error).self, "\(label) decodes") { try decode(bytes) }
    append("invalid", rule, label, bytes)
  }

  private mutating func append(_ expectation: String, _ rule: String, _ label: String, _ bytes: [UInt8]) {
    let digits = Array("0123456789abcdef".utf8)
    let hex = String(decoding: bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] }, as: UTF8.self)
    lines.append("\(expectation) \(rule) \(label) \(hex)")
  }

  /// Writes the samples to `CDDL_SAMPLES`, if set.
  func write() throws {
    guard let path = ProcessInfo.processInfo.environment["CDDL_SAMPLES"] else { return }
    try (lines.joined(separator: "\n") + "\n").write(toFile: path, atomically: true, encoding: .utf8)
  }
}

extension [UInt8] {
  /// This profile with its signed content map edited. The signature no longer matches,
  /// which decoding does not check.
  func editingContent(_ edit: (inout [CBOR: CBOR]) throws -> Void) throws -> [UInt8] {
    var profile = try CBOR(decoding: self).mapValue()
    var signed = try CBOR(decoding: profile[.unsigned(4)]!.bytesValue()).mapValue()
    var content = try CBOR(decoding: signed[.unsigned(0)]!.bytesValue()).mapValue()
    try edit(&content)
    signed[.unsigned(0)] = .bytes(CBOR.map(content).encoded)
    profile[.unsigned(4)] = .bytes(CBOR.map(signed).encoded)
    return CBOR.map(profile).encoded
  }

  /// This profile with Blah's map edited.
  func editingBlah(_ edit: (inout [CBOR: CBOR]) throws -> Void) throws -> [UInt8] {
    try editingContent { content in
      var blah = try content[.text("com.blahim")]!.mapValue()
      try edit(&blah)
      content[.text("com.blahim")] = .map(blah)
    }
  }

  /// This hosted profile with its home record edited.
  func editingHome(_ edit: (inout [CBOR: CBOR]) throws -> Void) throws -> [UInt8] {
    try editingBlah { blah in
      var home = try blah[.unsigned(1)]!.mapValue()
      try edit(&home)
      blah[.unsigned(1)] = .map(home)
    }
  }
}
