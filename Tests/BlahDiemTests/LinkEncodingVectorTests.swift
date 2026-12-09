import BlahDiem
import DiemTesting
import Testing

/// Blah's QR device link uses Diem's records unchanged; these bytes were assembled
/// independently of Diem's encoder.
@Suite struct LinkEncodingVectorTests {
  private func hex(_ text: String) -> [UInt8] {
    let characters = Array(text)
    return stride(from: 0, to: characters.count, by: 2).map {
      UInt8(String(characters[$0...($0 + 1)]), radix: 16)!
    }
  }

  @Test func fixedRequestCodeAndContext() throws {
    let deviceKey = [4] + [UInt8](0..<96)
    let recipientKey = (0..<1216).map { UInt8($0 & 0xff) }
    let request = try DeviceLinkRequest(
      device: DevicePublicKey(PublicKey(purpose: .device, algorithm: .p384,
        rawRepresentation: deviceKey)),
      recipient: EncryptionPublicKey(algorithm: .xWing, rawRepresentation: recipientKey),
      label: "Desktop", verifies: [.mlDSA65, .p384])
    let encoded = hex("a60078184469656d2f6465766963652d6c696e6b2d726571756573740102025875a500684469656d2f6b6579010302020307045861")
      + deviceKey + hex("035904d5a500684469656d2f6b6579010302030306045904c0") + recipientKey
      + hex("04674465736b746f7005820507")
    #expect(request.encoding == encoded)
    #expect(try DeviceLinkRequest(encoding: encoded).encoding == encoded)
    #expect(request.digest.bytes == hex("1e6b9b12159439bd68338f739555f822d85ead36a9cf74f172f632d643aa351d"))
    let code = try DeviceLinkCode(requestDigest: request.digest, secret: Array(0..<32))
    #expect(code.encoding == hex("a400754469656d2f6465766963652d6c696e6b2d636f646501020258201e6b9b12159439bd68338f739555f822d85ead36a9cf74f172f632d643aa351d035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    #expect(code.parameter == "pAB1RGllbS9kZXZpY2UtbGluay1jb2RlAQICWCAea5sSFZQ5vWgzj3OVVfgi2F6tNqnPdPFy9jLWQ6o1HQNYIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f")
    #expect(try DeviceLinkCode(parameter: code.parameter).matches(encoded))
    #expect(DeviceLinkContext(code: code).encoding == hex("a40078184469656d2f6465766963652d6c696e6b2d636f6e7465787401020258201e6b9b12159439bd68338f739555f822d85ead36a9cf74f172f632d643aa351d035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
  }

  /// The version 2 request Blah linked with before X-Wing became the only recipient: an
  /// Ed25519 device and a P-256 recipient. It is refused both ways.
  @Test func legacyRecipientIsRefused() throws {
    let recipient = try EncryptionPublicKey(algorithm: .p256, rawRepresentation: hex(
      "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"))
    #expect(throws: DiemError.unsupportedAlgorithm) {
      try DeviceLinkRequest(
        device: DevicePublicKey(PublicKey(purpose: .device, algorithm: .ed25519,
          rawRepresentation: Array(0..<32))),
        recipient: recipient, label: "Desktop", verifies: [.ed25519, .p256])
    }
    #expect(throws: DiemError.unsupportedAlgorithm) {
      try DeviceLinkRequest(encoding: self.hex("a60078184469656d2f6465766963652d6c696e6b2d726571756573740102025834a500684469656d2f6b6579010302020301045820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f035855a500684469656d2f6b6579010302030304045841046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f504674465736b746f7005820102"))
    }
  }
}
