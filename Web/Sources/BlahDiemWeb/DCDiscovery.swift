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

  public init(id: String, generation: String, revision: String, digest: String,
    namespaceGeneration: String, expiresAt: String, endpoints: [DCEndpointInfo],
    transportPublicKey: String, pin: String, predecessor: String?) {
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
      endpoints: dc.endpoints.map { DCEndpointInfo(host: $0.host, port: Double($0.port),
        tls: $0.tls, transport: $0.transport == .webSocket ? "webSocket" : "tcp", path: $0.path) },
      transportPublicKey: dc.transportPublicKey, pin: pin.description,
      predecessor: predecessor?.id.description)
  } catch {
    throw JSException(message: blahBridgeError(error))
  }
}
