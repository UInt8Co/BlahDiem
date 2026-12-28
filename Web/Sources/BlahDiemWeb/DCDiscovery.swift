import BlahDiem
import DiemWeb
import JavaScriptKit

@JS public struct DCEndpointInfo {
  public let host: String
  public let port: Double
  public let tls: Bool
  public let transport: String
  public let path: String?

  public init(host: String, port: Double, tls: Bool, transport: String, path: String?) {
    self.host = host
    self.port = port
    self.tls = tls
    self.transport = transport
    self.path = path
  }

  init(_ endpoint: DCProfile.Endpoint) {
    self.init(host: endpoint.host, port: Double(endpoint.port), tls: endpoint.tls,
      transport: endpoint.transport == .webSocket ? "webSocket" : "tcp", path: endpoint.path)
  }

  /// The endpoint a caller supplied; the profile's own rules validate its host and path.
  func endpoint() throws(BlahError) -> DCProfile.Endpoint {
    guard let port = UInt16(exactly: port), transport == "tcp" || transport == "webSocket"
    else { throw .invalidProfile }
    return DCProfile.Endpoint(host: host, port: port, tls: tls,
      transport: transport == "webSocket" ? .webSocket : .tcp, path: path)
  }
}

@JS public struct DCDiscoveryResult {
  public let id: String
  public let generation: String
  public let revision: String
  public let digest: String
  public let namespaceGeneration: String
  public let expiresAt: String
  public let endpoints: [DCEndpointInfo]
  public let transportPublicKey: String
  /// The DC identity ID to pin from now on: the pinned ID, or this profile's after a
  /// followed succession, or this profile's on first discovery.
  public let pin: String
  /// The identity this DC succeeded (its verified key 6), or nil.
  public let predecessor: String?
  /// Extra endpoints for file traffic only (key 7); empty when the DC lists none.
  public let mediaEndpoints: [DCEndpointInfo]

  public init(id: String, generation: String, revision: String, digest: String,
    namespaceGeneration: String, expiresAt: String, endpoints: [DCEndpointInfo],
    transportPublicKey: String, pin: String, predecessor: String?,
    mediaEndpoints: [DCEndpointInfo]) {
    self.id = id
    self.generation = generation
    self.revision = revision
    self.digest = digest
    self.namespaceGeneration = namespaceGeneration
    self.expiresAt = expiresAt
    self.endpoints = endpoints
    self.transportPublicKey = transportPublicKey
    self.pin = pin
    self.predecessor = predecessor
    self.mediaEndpoints = mediaEndpoints
  }
}

/// Verifies public discovery bytes without requesting any private key material, and
/// adopts the DC as an authority: from the legacy cutoff a legacy identity or content
/// signer is refused. With `pinned`, the profile must be that identity or its successor.
@JS public func verifyDCProfile(domain: String, encoding: [UInt8], now: Double,
  crypto: JSObject, pinned: [UInt8]?) async throws(JSException) -> DCDiscoveryResult {
  do {
    guard let time = seconds(now) else {
      throw BlahError.invalidProfile
    }
    let backend = BrowserBackend(now: time, crypto: crypto)
    let dc = try DCProfile(encoding: encoding)
    var pin = dc.id
    if let pinned {
      pin = try await dc.following(pinned: DCAddress(domain: DomainName(domain), id: Digest(bytes: pinned)),
        using: backend).id
    } else {
      try await dc.verify(using: backend)
      try dc.requireCurrentAlgorithms(at: time)
    }
    guard dc.serves(domain), let namespace = dc.namespaceGeneration else {
      throw BlahError.invalidProfile
    }
    let predecessor = try await dc.verifiedPredecessor(using: backend)
    return DCDiscoveryResult(id: dc.id.description,
      generation: String(dc.generation), revision: String(dc.revision),
      digest: dc.digest.description, namespaceGeneration: String(namespace),
      expiresAt: String(dc.validity.expiresAt),
      endpoints: dc.endpoints.map { DCEndpointInfo($0) },
      transportPublicKey: dc.transportPublicKey, pin: pin.description,
      predecessor: predecessor?.id.description,
      mediaEndpoints: dc.mediaEndpoints.map { DCEndpointInfo($0) })
  } catch {
    throw JSException(message: blahBridgeError(error))
  }
}
