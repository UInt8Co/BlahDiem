import BlahDiem
import DiemTesting
import Testing

/// A DC's media endpoints: optional at key 7 of its Blah map, for file traffic only.
@Suite struct MediaEndpointTests {
  let backend = TestBackend(now: LegacyCutoff.time - 3600)
  let tcp = DCProfile.Endpoint(host: "media.one.example", port: 443, tls: false)
  let webSocket = DCProfile.Endpoint(host: "media.one.example", port: 443, tls: true,
    transport: .webSocket, path: "/apiws?media=1")
  var content: DCProfile.Content {
    DCProfile.Content(domains: [try! DomainName("one.example")],
      endpoints: [.init(host: "one.example", port: 443, tls: true),
        .init(host: "one.example", port: 443, tls: true, transport: .webSocket, path: "/apiws")],
      bidcomEndpoints: [.init(host: "peer.one.example", port: 8443, tls: true)],
      transportPublicKey: "rsa", namespaceGeneration: 3)
  }
  func content(media: [DCProfile.Endpoint]) -> DCProfile.Content {
    var content = content
    content.mediaEndpoints = media
    return content
  }
  func endpoints(_ count: Int) -> [DCProfile.Endpoint] {
    (0..<count).map { .init(host: "media\($0).one.example", port: 443, tls: true) }
  }

  @Test func roundTripsBothTransports() async throws {
    let content = content(media: [tcp, webSocket])
    let identity = try await BasicIdentity<DCProfile>(content, using: backend)
    try await identity.profile.verify(using: backend)
    let decoded = try DCProfile(encoding: identity.profile.encoding)
    #expect(decoded.content == content && decoded.mediaEndpoints == [tcp, webSocket])
    #expect(decoded.endpoints == self.content.endpoints)
    // The records are those of keys 2 and 3.
    #expect(try DCProfile.fields(for: content).blah[7] == .array([
      .map([.unsigned(0): .text("media.one.example"), .unsigned(1): .unsigned(443),
        .unsigned(2): .bool(false), .unsigned(3): .unsigned(0), .unsigned(4): .null]),
      .map([.unsigned(0): .text("media.one.example"), .unsigned(1): .unsigned(443),
        .unsigned(2): .bool(true), .unsigned(3): .unsigned(1), .unsigned(4): .text("/apiws?media=1")]),
    ]))
  }

  /// The bytes were recorded from the encoder before key 7 existed.
  @Test func profilesWithoutThemKeepTheirBytes() throws {
    let encoding = try DCProfile.fields(for: content).encoding
    let hex = encoding.map { String($0 >> 4, radix: 16) + String($0 & 15, radix: 16) }.joined()
    #expect(hex == """
      a209816b6f6e652e6578616d706c656a636f6d2e626c6168696da500050282a5006b6f6e652e6578616d706c\
      65011901bb02f5030004f6a5006b6f6e652e6578616d706c65011901bb02f5030104662f61706977730381a5\
      0070706565722e6f6e652e6578616d706c65011920fb02f5030004f604637273610503
      """)
    #expect(try DCProfile.fields(for: content(media: [])).encoding == encoding)
    #expect(try DCProfile.Content(domains: content.domains, endpoints: content.endpoints,
      bidcomEndpoints: content.bidcomEndpoints, transportPublicKey: "rsa").mediaEndpoints.isEmpty)
  }

  /// What lets a verifier from before key 7 accept a profile with it: integer keys the
  /// decoder does not know are ignored, whatever their value, and stay under the signature.
  @Test func unknownKeysOfASignedDCProfileAreIgnored() async throws {
    var fields = try DCProfile.fields(for: content(media: [tcp]))
    fields.blah[8] = fields.blah[7]
    fields.blah[9] = .null
    let identity = try await BasicIdentity<ProfileRecord>(fields, using: backend)
    let profile = try DCProfile(encoding: identity.profile.encoding)
    try await profile.verify(using: backend)
    #expect(profile.content == content(media: [tcp]))
  }

  @Test func listsOneToEightDistinctValidEndpoints() async throws {
    let base = try await BasicIdentity<DCProfile>(content(media: [tcp]), using: backend).profile.encoding
    func record(_ endpoint: DCProfile.Endpoint) -> CBOR {
      .record([0: .text(endpoint.host), 1: .unsigned(UInt64(endpoint.port)), 2: .bool(endpoint.tls),
        3: .unsigned(endpoint.transport.rawValue), 4: endpoint.path.map(CBOR.text) ?? .null])
    }
    func decode(_ value: CBOR) throws -> [DCProfile.Endpoint] {
      try DCProfile(encoding: base.editingBlah { $0[.unsigned(7)] = value }).mediaEndpoints
    }
    for count in [1, 8] {
      let list = endpoints(count)
      #expect(try AnyBlahProfile.Content(
        fields: DCProfile.fields(for: content(media: list))) == .dc(content(media: list)))
      #expect(try decode(.array(list.map(record))) == list)
    }
    var badHost = tcp, badPort = tcp, tcpPath = tcp, noPath = webSocket
    badHost.host = "user@host"
    badPort.port = 0
    tcpPath.path = "/apiws"
    noPath.path = nil
    for list in [endpoints(9), [tcp, tcp], [webSocket, tcp, webSocket], [badHost], [badPort],
      [tcp, tcpPath], [noPath]] {
      #expect(throws: BlahError.invalidProfile) { try DCProfile.fields(for: content(media: list)) }
      #expect(throws: BlahError.invalidProfile) { try decode(.array(list.map(record))) }
    }
    // Present but holding no endpoints, or not a list of them.
    for value: CBOR in [.array([]), .null, .array([.null]), record(tcp)] {
      #expect(throws: BlahError.invalidProfile) { try decode(value) }
    }
    // They never replace the client endpoints.
    var alone = content(media: [tcp])
    alone.endpoints = []
    #expect(throws: BlahError.invalidProfile) { try DCProfile.fields(for: alone) }
  }

  @Test func renewalAndRepublishingKeepThem() async throws {
    let content = content(media: [tcp, webSocket])
    var dc = try await BasicIdentity<DCProfile>(content, using: backend)
    #expect(try await dc.renew().content == content)
    let old = try DCProfile(encoding: dc.profile.encoding)
    let renewed = try await BasicIdentity.enrolling(.generate(using: backend), in: old,
      identityKey: dc.identityKey!, publishing: old.content, using: backend)
    #expect(renewed.profile.content == content)
    let moved = [try DomainName("two.example")]
    #expect(try DCProfile.content(content, replacingDomains: moved).mediaEndpoints == content.mediaEndpoints)
    guard case .dc(let any) = try AnyBlahProfile.content(.dc(content), replacingDomains: moved)
    else { throw BlahError.invalidProfile }
    #expect(any.mediaEndpoints == content.mediaEndpoints)
  }

  @Test func aSuccessorKeepsThem() async throws {
    let seed = try IdentitySeed.generate(using: backend)
    let old = try await DCProfile(publishing: content(media: [tcp, webSocket]),
      identityKey: seed.identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    let (succession, key) = try await seed.succession(of: old.identityKey, using: backend)
    var next = old.content
    next.succession = succession
    var new = try await BasicIdentity<DCProfile>(next, identityKey: key,
      deviceKey: .generate(using: backend), using: backend)
    let decoded = try DCProfile(encoding: new.profile.encoding)
    #expect(decoded.mediaEndpoints == [tcp, webSocket] && decoded.content.succession == succession)
    #expect(try await new.renew().content == next)
  }
}
