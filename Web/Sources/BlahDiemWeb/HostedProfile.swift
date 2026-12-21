import BlahDiem

// Retain each native profile's validation and name rules when changing its home.
struct HostedProfile {
  let kind: String
  var home: Home?
  var domains: [DomainName]
  /// The identity a successor replaced (key 2), kept on every revision.
  private var predecessor: Digest?
  /// Recommended bot trait slugs (key 3), kept on every revision.
  private var recommendedTraits: [String] = []
  private var dc: DCProfile.Content?
  private var dcHome: Home?

  init(kind: String, home: Home?, domains: [DomainName], recommendedTraits: [String] = []) {
    self.kind = kind
    self.home = home
    self.domains = domains
    self.recommendedTraits = recommendedTraits
  }

  init(_ profile: AnyBlahProfile, kind: String) throws {
    self.kind = kind
    home = profile.home
    domains = profile.domains
    predecessor = profile.content.predecessor
    switch profile {
    case .user where kind == "user", .channel where kind == "channel",
      .community where kind == "community",
      .stickerSet where kind == "stickerSet":
      break
    case .bot(let p) where kind == "bot":
      recommendedTraits = p.recommendedTraits
    case .dc(let p) where kind == "user" || kind == "dc":
      dcHome = home
      dc = p.content
    default: throw BlahError.invalidProfile
    }
  }

  /// Hosted (non-DC) content of `kind`, as `create` receives it in a caller-supplied `fields` encoding.
  init(_ content: AnyBlahProfile.Content, kind: String) throws {
    self.kind = kind
    predecessor = content.predecessor
    switch content {
    case .user(let c) where kind == "user", .channel(let c) where kind == "channel",
      .community(let c) where kind == "community":
      home = c.home
      domains = c.domains
    case .bot(let c) where kind == "bot":
      home = c.home
      domains = c.domains
      recommendedTraits = c.recommendedTraits
    case .stickerSet(let c) where kind == "stickerSet":
      home = c.home
      domains = [c.shortName]
    default: throw BlahError.invalidProfile
    }
  }

  var content: AnyBlahProfile.Content {
    get throws {
      if var dc {
        guard home?.dc == dcHome?.dc, home?.epoch == dcHome?.epoch,
          home?.account == DCProfile.accountID else { throw BlahError.wrongHome }
        dc.domains = domains
        return .dc(dc)
      }
      switch kind {
      case "user": return .user(HostedContent(home: home, domains: domains, predecessor: predecessor))
      case "channel": return .channel(HostedContent(home: home, domains: domains, predecessor: predecessor))
      case "community": return .community(HostedContent(home: home, domains: domains, predecessor: predecessor))
      case "bot":
        return .bot(BotProfile.Content(
          home: home, domains: domains, predecessor: predecessor,
          recommendedTraits: recommendedTraits))
      case "stickerSet":
        guard domains.count == 1 else { throw BlahError.invalidName }
        return .stickerSet(.init(home: home, shortName: domains[0], predecessor: predecessor))
      default: throw BlahError.invalidProfile
      }
    }
  }
}
