import BlahDiem
import DiemTesting
import Testing

/// Application profiles: client data, version ranges and the derived MTProto wire pair.
@Suite struct ApplicationProfileTests {
  let backend = TestBackend()

  static let full = ApplicationProfile.Content(
    domains: [try! DomainName("app.example"), try! DomainName("alias.example")],
    name: "Example Messenger",
    downloadURL: "https://app.example/download",
    bot: .init(id: Digest(hashing: [1]), dc: Fixture.dcID),
    oauth: .init(publicClient: false,
      redirectURIs: ["https://app.example/callback", "com.example.app:/oauth", "http://127.0.0.1/cb"],
      clientKeys: [
        .init(keyID: "p384-1", algorithm: .es384, rawRepresentation: [4] + [UInt8](repeating: 3, count: 96)),
        .init(keyID: "p384-2", algorithm: .es384, rawRepresentation: [4] + [UInt8](repeating: 5, count: 96)),
      ]),
    push: .init(credentialsURL: "https://push.app.example/credentials",
      apns: .init(topic: "com.example.app", productionURL: "https://push.app.example/apns",
        sandboxURL: "https://push.app.example/apns-sandbox"),
      webPush: .init(proxyURL: "https://push.app.example/web",
        vapidPublicKey: [4] + [UInt8](repeating: 6, count: 64))),
    versions: [-5, 0, 100, 200, 300], attributeAccess: .readWrite)

  static let legacyKeys: [ApplicationProfile.ClientKey] = [
    .init(keyID: "ed-1", algorithm: .edDSA, rawRepresentation: [UInt8](repeating: 3, count: 32)),
    .init(keyID: "p256-1", algorithm: .es256, rawRepresentation: [4] + [UInt8](repeating: 5, count: 64)),
  ]

  @Test func roundTripsEveryFieldAndDecodesAsAnyKind() async throws {
    let minimal = ApplicationProfile.Content(domains: [try DomainName("min.example")], name: "M")
    for content in [Self.full, minimal] {
      var identity = try await BasicIdentity<ApplicationProfile>(content, using: backend)
      let decoded = try ApplicationProfile(encoding: identity.profile.encoding)
      #expect(decoded.content == content && decoded.home == nil && decoded.name == content.name)
      let any = try await AnyBlahProfile(verifying: identity.profile.encoding, using: backend)
      #expect(any.content == .application(content) && any.home == nil)
      #expect(try AnyBlahProfile.fields(for: .application(content)) == ApplicationProfile.fields(for: content))
      #expect(identity.profile.record.fields.blah[ApplicationProfile.cborKeyKind] == .unsigned(6))
      var next = content
      next.versions = []
      #expect(try await identity.update(next).content.versions == [])
    }
    let user = try await BasicIdentity<UserProfile>(HostedContent(home: nil), using: backend)
    #expect(throws: BlahError.invalidProfile) { try ApplicationProfile(record: user.profile.record) }
    let app = try await BasicIdentity<ApplicationProfile>(Self.full, using: backend)
    #expect(throws: BlahError.invalidProfile) { try BotProfile(record: app.profile.record) }
  }

  @Test func clientKeyAlgorithmsAreDiemCodes() {
    #expect(ApplicationProfile.ClientKey.Algorithm.allCases.map(\.rawValue) == [1, 2, 7])
    #expect(ApplicationProfile.ClientKey.Algorithm.allCases.map(\.isLegacy) == [true, true, false])
    #expect(ApplicationProfile.ClientKey.Algorithm.es384.rawValue == PublicKey.Algorithm.p384.rawValue)
  }

  /// A profile published with `EdDSA` and `ES256` client keys, signed as stored fields.
  @Test func publishedLegacyClientKeysVerifyButNewContentRefusesThem() async throws {
    var fields = try ApplicationProfile.fields(for: Self.full)
    fields.blah[ApplicationProfile.cborKeyOAuth] = .record([
      ApplicationProfile.OAuth.cborKeyPublicClient: .bool(false),
      ApplicationProfile.OAuth.cborKeyRedirectURIs: .array([.text("https://app.example/callback")]),
      ApplicationProfile.OAuth.cborKeyClientKeys: .array(Self.legacyKeys.map {
        .record([0: .text($0.keyID), 1: .unsigned($0.algorithm.rawValue), 2: .bytes($0.rawRepresentation)])
      }),
    ])
    let identityKey = try await IdentityPrivateKey.generate(using: backend)
    let deviceKey = try await DevicePrivateKey.generate(using: backend)
    let published = try await BasicIdentity<ProfileRecord>(fields, identityKey: identityKey,
      deviceKey: deviceKey, using: backend).profile
    let verified = try await ApplicationProfile(verifying: published.encoding, using: backend)
    #expect(verified.content.oauth?.clientKeys == Self.legacyKeys)
    let any = try await AnyBlahProfile(verifying: published.encoding, using: backend)
    #expect(any.content == .application(verified.content))

    // Building content from it is refused, also through the hosting client's domain change.
    #expect(throws: BlahError.invalidProfile) { try ApplicationProfile.fields(for: verified.content) }
    #expect(throws: BlahError.invalidProfile) {
      try ApplicationProfile.content(verified.content, replacingDomains: [DomainName("new.example")])
    }
    #expect(throws: BlahError.invalidProfile) {
      try any.content.replacingDomains([DomainName("new.example")])
    }
    var identity = try await BasicIdentity<ApplicationProfile>(profile: verified, deviceKey: deviceKey,
      identityKey: identityKey, using: backend)
    await #expect(throws: BlahError.invalidProfile) { try await identity.update(verified.content) }

    // Renewal re-signs the stored fields unchanged; replacing the keys makes content again.
    #expect(try await identity.renew().record.fields == published.record.fields)
    var replaced = verified.content
    replaced.oauth?.clientKeys = Self.full.oauth!.clientKeys
    #expect(try await identity.update(replaced).content.oauth?.clientKeys == Self.full.oauth?.clientKeys)
  }

  @Test func replacingDomainsKeepsTheApplication() throws {
    let content: AnyBlahProfile.Content = .application(Self.full)
    let replacement = try DomainName("new.example")
    var expected = Self.full
    expected.domains = [replacement]
    #expect(try content.replacingDomains([replacement]) == .application(expected))
    #expect(throws: BlahError.invalidName) { try content.replacingDomains([]) }
  }

  @Test func rejectsInvalidFields() throws {
    var invalid: [ApplicationProfile.Content] = []
    func with(_ change: (inout ApplicationProfile.Content) -> Void) {
      var content = Self.full
      change(&content)
      invalid.append(content)
    }
    with { $0.name = "" }
    with { $0.name = String(repeating: "x", count: 257) }
    for url in ["http://app.example/", "https://", "https:///path", "https://a.example/#x",
      "https://a .example/", "ftp://a.example/", "https://a.example/\\", "https://user@a.example/",
      "https://a.example:0/", "https://a.example:70000/"] {
      with { $0.downloadURL = url }
      with { $0.push?.credentialsURL = url }
      with { $0.push?.apns?.productionURL = url }
      with { $0.push?.apns?.sandboxURL = url }
      with { $0.push?.webPush?.proxyURL = url }
    }
    for uri in [
      "", "/relative", "1app:/x", "https://a.example/#frag", "app: x", "noscheme",
      "javascript:alert(1)", "JAVASCRIPT:alert(1)", "data:text/html,<script>", "vbscript:msgbox(1)",
      "file:///etc/passwd", "http://app.example/cb", "http://localhost/cb", "http://127.0.0.2/cb",
      "http://user@127.0.0.1/cb", "https://user:pass@app.example/cb", "https://user@app.example/cb",
      "https://app.example/cb?code=1", "https://app.example/cb?%63ode=1",
      "https://app.example/cb?state=1", "https://app.example/cb?iss=1",
      "https://app.example/cb?error=1", "x:y", "com.example.app://onlyhost",
      "com.example.app://user@host/cb", "com.example.app:", "com.example.app:?a=1",
      ".com.example:/cb", "com.example.:/cb", "com..example:/cb",
    ] {
      with { $0.oauth?.redirectURIs = [uri] }
    }
    with { $0.oauth?.redirectURIs = [] }
    with { $0.oauth?.redirectURIs = ["https://a.example/", "https://a.example/"] }
    with { $0.oauth?.clientKeys[1].keyID = "p384-1" }
    with { $0.oauth?.clientKeys[0].keyID = "" }
    with { $0.oauth?.clientKeys[0].rawRepresentation = [4] + [UInt8](repeating: 3, count: 95) }
    with { $0.oauth?.clientKeys[0].rawRepresentation = [4] + [UInt8](repeating: 3, count: 97) }
    with { $0.oauth?.clientKeys[1].rawRepresentation[0] = 2 }
    with { $0.oauth?.clientKeys[1].algorithm = .es256 }
    // Well-formed legacy keys: published profiles may list them, new content may not.
    with { $0.oauth?.clientKeys[0] = Self.legacyKeys[0] }
    with { $0.oauth?.clientKeys[1] = Self.legacyKeys[1] }
    with { $0.push?.apns?.topic = "" }
    with { $0.push?.webPush?.vapidPublicKey = [4] + [UInt8](repeating: 6, count: 32) }
    with { $0.versions = [1, 1] }
    with { $0.versions = [2, 1] }
    with { $0.versions = (0...Int64(ApplicationProfile.maximumVersions)).map { $0 } }
    for content in invalid {
      #expect(throws: BlahError.invalidProfile) { try ApplicationProfile.fields(for: content) }
    }
    var unnamed = Self.full
    unnamed.domains = []
    #expect(throws: BlahError.invalidName) { try ApplicationProfile.fields(for: unnamed) }
  }

  @Test func rejectsMalformedSignedFields() async throws {
    let fields = try ApplicationProfile.fields(for: Self.full)
    var cases: [ProfileFields] = []
    for key in ApplicationProfile.cborKeyName...ApplicationProfile.cborKeyVersions {
      var missing = fields
      missing.blah[key] = nil
      cases.append(missing)
    }
    var overflow = fields
    overflow.blah[ApplicationProfile.cborKeyVersions] = .array([.unsigned(UInt64(Int64.max) + 1)])
    cases.append(overflow)
    var unordered = fields
    unordered.blah[ApplicationProfile.cborKeyVersions] = .array([.unsigned(2), .negative(-1)])
    cases.append(unordered)
    var algorithm = fields
    algorithm.blah[ApplicationProfile.cborKeyOAuth] = .record([
      0: .bool(true), 1: .array([.text("https://a.example/")]),
      2: .array([.record([0: .text("k"), 1: .unsigned(5), 2: .bytes([UInt8](repeating: 0, count: 32))])]),
    ])
    cases.append(algorithm)
    for invalid in cases {
      let identity = try await BasicIdentity<ProfileRecord>(invalid, using: backend)
      #expect(throws: BlahError.invalidProfile) { try ApplicationProfile(record: identity.profile) }
      #expect(throws: BlahError.invalidProfile) { try AnyBlahProfile(record: identity.profile) }
    }
    // Unknown keys are accepted.
    var extended = fields
    extended.blah[ApplicationProfile.cborKeyAttributeAccess + 1] = .text("future")
    let identity = try await BasicIdentity<ProfileRecord>(extended, using: backend)
    #expect(try ApplicationProfile(record: identity.profile).content == Self.full)
  }

  @Test func attributeAccessIsAnOptionalCode() async throws {
    #expect(ApplicationProfile.AttributeAccess.allCases.map(\.rawValue) == [1, 2])
    let key = ApplicationProfile.cborKeyAttributeAccess
    #expect(key == 8)
    var content = ApplicationProfile.Content(domains: [try DomainName("min.example")], name: "M")
    #expect(content.attributeAccess == nil)
    for access in ApplicationProfile.AttributeAccess.allCases {
      content.attributeAccess = access
      let fields = try ApplicationProfile.fields(for: content)
      #expect(fields.blah[key] == .unsigned(access.rawValue))
      #expect(try AnyBlahProfile.Content(fields: fields) == .application(content))
      // A domain change and renewal keep it.
      let moved = try ApplicationProfile.content(content, replacingDomains: [DomainName("new.example")])
      #expect(moved.attributeAccess == access)
      var identity = try await BasicIdentity<ApplicationProfile>(content, using: backend)
      #expect(try await identity.renew().content == content)
      // Removing it removes the key.
      var closed = content
      closed.attributeAccess = nil
      #expect(try await identity.update(closed).record.fields.blah[key] == nil)
    }
  }

  /// The bytes were recorded from the encoder before key 8 existed.
  @Test func profilesWithoutAttributeAccessKeepTheirBytes() throws {
    let content = ApplicationProfile.Content(domains: [try DomainName("min.example")], name: "M",
      downloadURL: "https://min.example/", versions: [-5, 10])
    let encoding = try ApplicationProfile.fields(for: content).encoding
    let hex = encoding.map { String($0 >> 4, radix: 16) + String($0 & 15, radix: 16) }.joined()
    #expect(hex == """
      a209816b6d696e2e6578616d706c656a636f6d2e626c6168696da7000602614d037468747470733a2f2f6d696e\
      2e6578616d706c652f04f605f606f60782240a
      """)
  }

  @Test func unknownAttributeAccessGrantsNothing() async throws {
    let key = ApplicationProfile.cborKeyAttributeAccess
    var closed = Self.full
    closed.attributeAccess = nil
    var fields = try ApplicationProfile.fields(for: closed)
    for value: CBOR in [.null, .unsigned(0), .unsigned(3), .unsigned(.max)] {
      fields.blah[key] = value
      var identity = try await BasicIdentity<ProfileRecord>(fields, using: backend)
      let profile = try ApplicationProfile(encoding: identity.profile.encoding)
      try await profile.verify(using: backend)
      #expect(profile.content == closed)
      #expect(try AnyBlahProfile(record: identity.profile).content == .application(closed))
      // Renewal re-signs the stored value; content built from what was decoded drops it.
      #expect(try await identity.renew().fields.blah[key] == value)
      #expect(try ApplicationProfile.fields(for: profile.content).blah[key] == nil)
    }
    for value: CBOR in [.negative(-1), .bool(true), .text("read"), .bytes([1]), .array([.unsigned(1)]),
      .map([:])] {
      fields.blah[key] = value
      let identity = try await BasicIdentity<ProfileRecord>(fields, using: backend)
      #expect(throws: BlahError.invalidProfile) { try ApplicationProfile(record: identity.profile) }
      #expect(throws: BlahError.invalidProfile) { try AnyBlahProfile(record: identity.profile) }
    }
  }

  @Test func versionRangesAlternateFromEnabled() throws {
    func app(_ versions: [Int64]?) -> ApplicationProfile.Content {
      .init(domains: [try! DomainName("v.example")], name: "V", versions: versions)
    }
    for version: Int64 in [.min, -1, 0, 1, .max] {
      #expect(app(nil).isEnabled(version: version))
      #expect(!app([]).isEnabled(version: version))
      #expect(app([.min]).isEnabled(version: version))
    }
    let ranges = app([10, 20, 30])
    let expected: [(Int64, Bool)] = [
      (.min, false), (0, false), (9, false), (10, true), (19, true), (20, false), (29, false),
      (30, true), (.max, true),
    ]
    for (version, enabled) in expected {
      #expect(ranges.isEnabled(version: version) == enabled, "version \(version)")
    }
    #expect(!app([0, .max]).isEnabled(version: .max) && app([0, .max]).isEnabled(version: .max - 1))
    #expect(!Self.full.isEnabled(version: -6) && Self.full.isEnabled(version: -5))
    #expect(!Self.full.isEnabled(version: 0) && Self.full.isEnabled(version: 150))
    #expect(!Self.full.isEnabled(version: 250) && Self.full.isEnabled(version: 300))
    try ApplicationProfile.validate(versions: [.min, -1, 0, .max])
    #expect(throws: BlahError.invalidProfile) { try ApplicationProfile.validate(versions: [0, -1]) }
  }

  @Test func wirePairVectors() async throws {
    let vectors: [([UInt8], Int32, String)] = [
      (Array(0..<32), 1_705_667_788, "b99b5108426a9bfdbcf8dda934047b31"),
      ([UInt8](repeating: 0, count: 32), 1_937_526_107, "a63ac8864bd11244cce21727a68eade1"),
      ([UInt8](repeating: 0xff, count: 32), 1_957_165_822, "86fa24c1b11713250836e330034bbd13"),
      (Fixture.dcID.bytes, 1_644_300_822, "225a712e43a8be5a3b0ac15c68dab47e"),
    ]
    for (bytes, apiID, apiHash) in vectors {
      let id = try Digest(bytes: bytes)
      let pair = ApplicationWirePair(application: id)
      #expect(pair.applicationID == id && pair.apiID == apiID && pair.apiHash == apiHash)
      #expect(pair.apiID >= ApplicationWirePair.firstAPIID)
      #expect(pair.matches(apiID: apiID, apiHash: apiHash))
      #expect(!pair.matches(apiID: apiID, apiHash: String(repeating: "0", count: 32)))
      #expect(!pair.matches(apiID: apiID - 1, apiHash: apiHash))
    }
    let identity = try await BasicIdentity<ApplicationProfile>(Self.full, using: backend)
    #expect(identity.profile.wirePair == ApplicationWirePair(application: identity.id))

    // Valid strict redirect URI forms.
    for valid in [
      "https://app.example/callback", "https://app.example:8443/cb?mode=web",
      "https://[2001:db8::1]:8443/cb", "http://127.0.0.1/cb", "http://127.0.0.1:8080/cb?x=1",
      "http://[::1]/cb", "http://[::1]:8080/cb", "com.example.app:/oauth",
      "com.example.app://callback/done", "com.example.app:oauth",
    ] {
      #expect(ApplicationProfile.isValidRedirectURI(valid), "expected valid: \(valid)")
    }
  }
}
