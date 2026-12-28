import BlahDiem
import DiemWeb
import JavaScriptKit

@JS public struct DCSetupRequest {
  public let data: [UInt8]
  public let profile: [UInt8]?
  public let now: Double
  public let profileLifetime: Double
  public let deviceLifetime: Double
  public let removeDevices: [[UInt8]]
  /// The encoded identity succession from `profile`'s identity to the crypto object's: the
  /// result is the successor DC's first profile, carrying the record at key 6.
  public let succession: [UInt8]?
  /// Extra endpoints for file traffic only (key 7), replacing any in `data`; empty removes
  /// them. When nil, the result lists `data`'s, or else those `profile` already lists.
  public let mediaEndpoints: [DCEndpointInfo]?

  public init(data: [UInt8], profile: [UInt8]?, now: Double,
    profileLifetime: Double, deviceLifetime: Double, removeDevices: [[UInt8]],
    succession: [UInt8]? = nil, mediaEndpoints: [DCEndpointInfo]? = nil) {
    self.data = data
    self.profile = profile
    self.now = now
    self.profileLifetime = profileLifetime
    self.deviceLifetime = deviceLifetime
    self.removeDevices = removeDevices
    self.succession = succession
    self.mediaEndpoints = mediaEndpoints
  }
}

@JS public struct DCSetupResult {
  public let id: String
  public let profile: [UInt8]
  public let expiresAt: Double
  public let devices: [DeviceInfo]

  public init(id: String, profile: [UInt8], expiresAt: Double, devices: [DeviceInfo]) {
    self.id = id
    self.profile = profile
    self.expiresAt = expiresAt
    self.devices = devices
  }
}

/// Creates or renews a DC profile entirely in the operator's browser.
@JS public func dcSetup(input: DCSetupRequest, crypto: JSObject) async throws(JSException) -> DCSetupResult {
  do {
    guard let now = seconds(input.now),
      let profileLifetime = UInt64(exactly: input.profileLifetime), profileLifetime > 0,
      let deviceLifetime = UInt64(exactly: input.deviceLifetime), deviceLifetime >= profileLifetime,
      deviceLifetime <= 9007199254740991 - now else {
      throw BlahError.invalidProfile
    }
    let backend = BrowserBackend(now: now, crypto: crypto)
    guard case .dc(var content) = try AnyBlahProfile.Content(fields: ProfileFields(encoding: input.data))
    else { throw BlahError.invalidProfile }
    if let endpoints = input.mediaEndpoints {
      content.mediaEndpoints = try endpoints.map { try $0.endpoint() }
    }
    // Setup data from a server that does not know key 7 must not drop it silently.
    let keepsMediaEndpoints = input.mediaEndpoints == nil && content.mediaEndpoints.isEmpty
    // The keys' lengths name their algorithms: a new DC is ML-DSA-87, and an existing one
    // renews with the identity its seed restores until it succeeds.
    let identityKey = try await IdentityPrivateKey(
      backend.makePrivateKey(backend.signingAlgorithm(role: "identity"), for: .identity, restoring: nil))
    let deviceKey = try await DevicePrivateKey(
      backend.makePrivateKey(backend.signingAlgorithm(role: "device"), for: .device, restoring: nil))
    let removals = try Set(input.removeDevices.map { try Digest(bytes: $0) })
    guard !removals.contains(deviceKey.publicKey.id) else { throw DiemError.identityMismatch }
    let identity: BasicIdentity<DCProfile>
    if let encoding = input.succession {
      // The successor's first profile: a new identity whose record names the old one. Only
      // an Ed25519 DC is succeeded, by an ML-DSA-87 one.
      guard let profile = input.profile, removals.isEmpty, content.succession == nil,
        identityKey.publicKey.key.algorithm == .mlDSA87, !deviceKey.publicKey.key.algorithm.isLegacy
      else { throw BlahError.invalidProfile }
      let old = try DCProfile(encoding: profile)
      guard old.identityKey.key.algorithm == .ed25519 else { throw BlahError.invalidProfile }
      let succession = try await IdentitySuccession(verifying: encoding, using: backend)
      guard succession.predecessor == old.identityKey, succession.successor == identityKey.publicKey
      else { throw DiemError.identityMismatch }
      content.succession = succession
      if keepsMediaEndpoints { content.mediaEndpoints = old.mediaEndpoints }
      identity = try await BasicIdentity(content, identityKey: identityKey, deviceKey: deviceKey,
        profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
    } else if let profile = input.profile {
      let old = try DCProfile(encoding: profile)
      // A successor keeps its record (key 6) unchanged on every revision.
      guard content.succession == nil || content.succession == old.content.succession
      else { throw BlahError.invalidProfile }
      content.succession = old.content.succession
      if keepsMediaEndpoints { content.mediaEndpoints = old.mediaEndpoints }
      identity = try await BasicIdentity.enrolling(deviceKey, in: old, identityKey: identityKey,
        removing: removals, publishing: content,
        profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
    } else {
      identity = try await BasicIdentity(content, identityKey: identityKey, deviceKey: deviceKey,
        profileLifetime: profileLifetime, deviceLifetime: deviceLifetime, using: backend)
    }
    return DCSetupResult(id: identity.id.description, profile: identity.profile.encoding,
      expiresAt: Double(identity.profile.validity.expiresAt), devices: deviceInfo(identity))
  } catch {
    throw JSException(message: blahBridgeError(error))
  }
}
