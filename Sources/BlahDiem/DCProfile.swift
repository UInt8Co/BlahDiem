/// A DC's public profile: where clients and peer DCs reach it.
public struct DCProfile: BlahProfile {
  /// A DC's user account is permanently hosted by that same identity.
  public static let accountID: Int64 = 777000
  public static let accountEpoch: UInt64 = 1
  /// CBOR field keys in the map at ``BlahProfile/application`` in the signed profile
  /// content.
  public static let cborKeyKind: UInt64 = UserProfile.cborKeyKind
  public static let cborKeyEndpoints: UInt64 = UserProfile.cborKeyHome + 1
  public static let cborKeyBIDCOMEndpoints: UInt64 = cborKeyEndpoints + 1
  public static let cborKeyTransportPublicKey: UInt64 = cborKeyBIDCOMEndpoints + 1
  public static let cborKeyNamespaceGeneration: UInt64 = cborKeyTransportPublicKey + 1
  public static let cborKeySuccession: UInt64 = cborKeyNamespaceGeneration + 1
  public static let cborKeyMediaEndpoints: UInt64 = cborKeySuccession + 1

  /// The transport carrying MTProto; TLS is independent of the transport.
  public enum Transport: UInt64, Sendable {
    case tcp = 0
    case webSocket = 1
  }

  /// A network address and, for WebSocket, its exact HTTP request path.
  public struct Endpoint: Hashable, Sendable {
    /// CBOR field keys.
    public static let cborKeyHost: UInt64 = 0
    public static let cborKeyPort: UInt64 = 1
    public static let cborKeyTLS: UInt64 = 2
    public static let cborKeyTransport: UInt64 = 3
    public static let cborKeyPath: UInt64 = 4

    public var host: String
    public var port: UInt16
    public var tls: Bool
    public var transport: Transport
    public var path: String?

    public init(host: String, port: UInt16, tls: Bool,
      transport: Transport = .tcp, path: String? = nil) {
      self.host = host
      self.port = port
      self.tls = tls
      self.transport = transport
      self.path = path
    }
  }

  public static let maximumEndpoints = 8
  public static var domainCount: ClosedRange<Int> { 1...ProfileFields.maximumDomains }

  public struct Content: Hashable, Sendable {
    /// The DC's discovery domains.
    public var domains: [DomainName]
    /// MTProto endpoints for clients.
    public var endpoints: [Endpoint]
    /// BIDCOM endpoints for peer DCs.
    public var bidcomEndpoints: [Endpoint]
    /// The MTProto RSA public key, PEM-encoded.
    public var transportPublicKey: String
    /// The DC's database generation. A new generation starts a new client namespace.
    public var namespaceGeneration: UInt64?
    /// The succession that made this identity the DC's successor, if it is one. A DC has no
    /// home to keep the record, so its profile carries it from the successor's first
    /// revision on, unchanged. Decoding checks its structure and that its successor is the
    /// profile's identity key; ``DCProfile/verifiedSuccession(using:)`` verifies it.
    public var succession: IdentitySuccession?
    /// Extra MTProto endpoints for file traffic only (Telegram's `media_only`). They never
    /// replace ``endpoints``: a client that does not know them sends its file requests
    /// there. Empty when the profile lists none.
    public var mediaEndpoints: [Endpoint]

    public init(
      domains: [DomainName], endpoints: [Endpoint], bidcomEndpoints: [Endpoint],
      transportPublicKey: String, namespaceGeneration: UInt64? = nil,
      succession: IdentitySuccession? = nil, mediaEndpoints: [Endpoint] = []
    ) {
      self.domains = domains
      self.endpoints = endpoints
      self.bidcomEndpoints = bidcomEndpoints
      self.transportPublicKey = transportPublicKey
      self.namespaceGeneration = namespaceGeneration
      self.succession = succession
      self.mediaEndpoints = mediaEndpoints
    }

    init(fields: ProfileFields) throws(BlahError) {
      let e = BlahError.invalidProfile
      let a = try HostedRecord.blah(fields)
      guard try HostedRecord.kind(of: a) == .dc,
        (DCProfile.cborKeyEndpoints...DCProfile.cborKeyNamespaceGeneration).allSatisfy({ a[$0] != nil })
      else { throw e }
      func endpoints(_ value: CBOR) throws(BlahError) -> [Endpoint] {
        var result: [Endpoint] = []
        for entry in try value.array(e) {
          let a = try entry.record(e, requiredKeys: Endpoint.cborKeyHost..<(Endpoint.cborKeyPath + 1))
          guard let port = UInt16(exactly: try a[Endpoint.cborKeyPort]!.unsigned(e)),
            case .bool(let tls) = a[Endpoint.cborKeyTLS]!,
            let transport = Transport(rawValue: try a[Endpoint.cborKeyTransport]!.unsigned(e))
          else {
            throw e
          }
          result.append(
            Endpoint(
              host: try a[Endpoint.cborKeyHost]!.text(e), port: port, tls: tls,
              transport: transport,
              path: a[Endpoint.cborKeyPath]! == .null ? nil : try a[Endpoint.cborKeyPath]!.text(e)))
        }
        return result
      }
      var succession: IdentitySuccession?
      if let value = a[DCProfile.cborKeySuccession] {
        do { succession = try IdentitySuccession(encoding: try value.bytesValue()) } catch {
          throw e
        }
      }
      var mediaEndpoints: [Endpoint] = []
      if let value = a[DCProfile.cborKeyMediaEndpoints] {
        mediaEndpoints = try endpoints(value)
        // No media endpoints is spelled by leaving the key out.
        guard !mediaEndpoints.isEmpty else { throw e }
      }
      self.init(
        domains: fields.domains,
        endpoints: try endpoints(a[DCProfile.cborKeyEndpoints]!),
        bidcomEndpoints: try endpoints(a[DCProfile.cborKeyBIDCOMEndpoints]!),
        transportPublicKey: try a[DCProfile.cborKeyTransportPublicKey]!.text(e),
        namespaceGeneration: a[DCProfile.cborKeyNamespaceGeneration]! == .null
          ? nil : try a[DCProfile.cborKeyNamespaceGeneration]!.unsigned(e),
        succession: succession, mediaEndpoints: mediaEndpoints)
      try validate()
    }

    var fields: ProfileFields {
      get throws(BlahError) {
        try validate()
        func encode(_ endpoints: [Endpoint]) -> CBOR {
          .array(
            endpoints.map {
              .record([
                Endpoint.cborKeyHost: .text($0.host), Endpoint.cborKeyPort: .unsigned(UInt64($0.port)),
                Endpoint.cborKeyTLS: .bool($0.tls),
                Endpoint.cborKeyTransport: .unsigned($0.transport.rawValue),
                Endpoint.cborKeyPath: $0.path.map(CBOR.text) ?? .null,
              ])
            })
        }
        var blah: [UInt64: CBOR] = [
          DCProfile.cborKeyKind: .unsigned(ProfileKind.dc.rawValue),
          DCProfile.cborKeyEndpoints: encode(endpoints),
          DCProfile.cborKeyBIDCOMEndpoints: encode(bidcomEndpoints),
          DCProfile.cborKeyTransportPublicKey: .text(transportPublicKey),
          DCProfile.cborKeyNamespaceGeneration: namespaceGeneration.map(CBOR.unsigned) ?? .null,
        ]
        if let succession { blah[DCProfile.cborKeySuccession] = .bytes(succession.encoding) }
        if !mediaEndpoints.isEmpty {
          blah[DCProfile.cborKeyMediaEndpoints] = encode(mediaEndpoints)
        }
        return HostedRecord.fields(domains: domains, blah: blah)
      }
    }

    private func validate() throws(BlahError) {
      try HostedRecord.validate(domains: domains, count: DCProfile.domainCount)
      let valid = [endpoints, bidcomEndpoints, mediaEndpoints].allSatisfy { list in
        list.count <= DCProfile.maximumEndpoints && Set(list).count == list.count
          && list.allSatisfy { $0.isValid }
      }
      guard valid, !endpoints.isEmpty, bidcomEndpoints.allSatisfy({ $0.transport == .tcp }),
        !transportPublicKey.isEmpty, transportPublicKey.utf8.count <= 8192,
        namespaceGeneration.map({ (1...UInt64(Int64.max)).contains($0) }) ?? true
      else { throw .invalidProfile }
    }
  }

  public let record: ProfileRecord
  public let content: Content

  public init(record: ProfileRecord) throws(BlahError) {
    content = try Content(fields: record.fields)
    guard content.succession.map({ $0.successor == record.identityKey }) ?? true else {
      throw .invalidProfile
    }
    self.record = record
  }

  public static func fields(for content: Content) throws(BlahError) -> ProfileFields {
    try content.fields
  }

  /// Replaces the discovery domains, of which a DC keeps at least one.
  public static func content(_ content: Content, replacingDomains domains: [DomainName])
    throws(BlahError) -> Content
  {
    var next = content
    next.domains = domains
    _ = try next.fields
    return next
  }

  /// The DC's own user account, hosted by this identity until the profile expires.
  public var home: Home? {
    Home(dc: id, epoch: Self.accountEpoch, expiresAt: validity.expiresAt, account: Self.accountID)
  }
  /// MTProto endpoints for clients.
  public var endpoints: [Endpoint] { content.endpoints }
  /// BIDCOM endpoints for peer DCs.
  public var bidcomEndpoints: [Endpoint] { content.bidcomEndpoints }
  /// Extra MTProto endpoints for file traffic only; see ``Content/mediaEndpoints``.
  public var mediaEndpoints: [Endpoint] { content.mediaEndpoints }
  /// The MTProto RSA public key, PEM-encoded.
  public var transportPublicKey: String { content.transportPublicKey }
  /// The DC's database generation. A new generation starts a new client namespace.
  public var namespaceGeneration: UInt64? { content.namespaceGeneration }

  /// The verified succession that made this identity the DC's successor, or nil when the
  /// profile carries none (key 6). Throws Diem's error when the record does not verify.
  public func verifiedSuccession(using backend: some CryptoBackend) async throws -> DCSuccession? {
    guard let succession = content.succession else { return nil }
    return try await DCSuccession(verifying: succession, using: backend)
  }

  /// The DC identity key this one succeeded, after verifying the record; nil without one.
  public func verifiedPredecessor(using backend: some CryptoBackend) async throws
    -> IdentityPublicKey?
  {
    guard let succession = content.succession else { return nil }
    try await succession.verify(using: backend)
    return succession.predecessor
  }

  /// The DC address a client pins after fetching this profile from `pinned`'s discovery
  /// domain: `pinned` itself when this is the pinned identity, or this identity when its
  /// verified succession (key 6) names the pinned ID as its predecessor.
  ///
  /// It verifies the profile, valid at `time` (the backend's time by default), and that it
  /// serves the pinned domain. A recorded succession is followed whenever it is fetched,
  /// also after ``LegacyCutoff``: fetching from the pinned discovery domain over HTTPS is
  /// the trust of first discovery. Any other profile is ``BlahError/wrongHome``. From the
  /// cutoff, a profile whose identity key or content signer is legacy is
  /// ``BlahError/legacyAlgorithm`` (``BlahProfile/requireCurrentAlgorithms(at:signer:)``).
  public func following(pinned: DCAddress, at time: UInt64? = nil,
    using backend: some CryptoBackend) async throws -> DCAddress
  {
    let time = time ?? backend.now
    try await verify(using: backend, at: time)
    try requireCurrentAlgorithms(at: time)
    guard serves(pinned.domain) else { throw BlahError.wrongHome }
    if id == pinned.id { return pinned }
    guard let succession = try await verifiedSuccession(using: backend),
      succession.predecessor == pinned.id
    else { throw BlahError.wrongHome }
    return DCAddress(domain: pinned.domain, id: id)
  }
}

extension DCProfile.Endpoint {
  /// Shared validation for profile publishers and configuration editors.
  public var isValid: Bool {
    guard !host.isEmpty, host.utf8.count <= DomainName.maximumLength, port > 0,
      host.utf8.allSatisfy({
        (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
          || [45, 46, 58].contains($0)
      })
    else { return false }
    switch transport {
    case .tcp: return path == nil
    case .webSocket:
      guard let path, path.hasPrefix("/"), !path.hasPrefix("//"), path.utf8.count <= 2048,
        path.utf8.allSatisfy({ $0 > 32 && $0 < 127 && $0 != 35 && $0 != 92 })
      else { return false }
      return true
    }
  }
}
