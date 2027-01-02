# Identities, profiles and proofs

How Blah uses Diem identities.

## Identities

An identity is an identity key. It certifies device keys; the certificates of one
generation are the identity's current devices, and removing a device starts a new
generation. The publisher chooses profile and certificate lifetimes; a profile cannot
outlive its signing certificate. DC browser setup defaults both to 90 days and lets the
operator choose each period. Ordinary identity creation retains Diem's one-day profile
and 30-day certificate defaults.

An identity derives from an `IdentitySeed`: 32 entropy bytes shown as 24 recovery words.
Seed holders derive the identity key to manage devices. The seed moves between holders
as a `SealedIdentitySeed`, encrypted to the receiving device's encryption key. Applications
store it encrypted at rest. Recovery words are the only backup.

## Keys

Each key serves one purpose. The identity key only certifies devices; a device key signs
profile content and every Blah proof; an encryption key receives HPKE-sealed secrets.
A DC's ``DCProfile/transportPublicKey`` is a separate RSA key for MTProto key exchange,
never a Diem key, and is not post-quantum.

New identities, including successors, derive an ML-DSA-87 identity key from the seed. A
stored ML-DSA-65 identity key still verifies, though none was issued. Device keys are created
by the platform: an ML-DSA-65 Secure Enclave key on Apple platforms from OS 26, an
ML-DSA-65 Android Keystore key, or a P-384 one where the Keystore has no ML-DSA, and a
non-extractable WebCrypto ML-DSA-65 key where the browser has one, P-384 otherwise.
P-384 is only that hardware fallback; it is not post-quantum and cannot be derived from a
seed. Encryption keys are X-Wing. WebCrypto keys use `KeyProtection.nonExportable`, which
makes no hardware guarantee. Device private keys are never exported or transferred.
Applications persist platform key references or CryptoKey objects. Each device key serves
one session.

Ed25519 and P-256 signing keys and X25519 and P-256 encryption keys are legacy: Diem
never generates them, but restores them from a seed, a stored reference or a stored
CryptoKey, so existing identities and devices keep signing until they migrate. Records
signed with legacy keys keep verifying, and a seed sealed to a legacy key still opens so
it can be sealed again to an X-Wing key.

## Wire

Diem owns every integer key of its records. Blah's application ID is `com.blahim`
(``ApplicationID/blah``), and Blah writes exactly two Diem fields under it:

- **Profile content**: Diem's keys 0–9 (9 holds the domains) and `"com.blahim"`, a map
  of Blah's integer keys. Key 0 is the profile kind (1 user, 2 channel, 3 bot,
  4 sticker set, 5 DC, 6 application, 7 community). User, bot, channel, community and
  sticker-set maps hold the ``Home`` or null at key 1 and, in a successor identity, the
  predecessor's identity ID at key 2 (see <doc:DeviceAuthority#Replacing-an-identity-key>).
  A bot map may also list recommended trait slugs at key 3 (1 to 16 distinct slugs matching
  `[a-z][a-z0-9_]{0,63}`, omitted when empty). A DC map holds client endpoints at 2, BIDCOM endpoints at 3,
  the transport key at 4, the namespace generation at 5 and, in a successor DC, its
  succession record at 6; an application map holds the
  name at 2, download URL 3, bot 4, OAuth 5, push 6, versions 7 and, when user
  sessions have any, their attribute access at 8. Each type's
  `cborKey…` constants name these keys inside the map.
- **Proofs**: the proof's `"com.blahim"` value is the signed statement's record, so a
  ``BlahProof``'s `statement.encoding` is exactly the bytes the DC issued.

Decoders ignore unknown keys inside Blah's map, and publishing Blah content replaces the
whole map: `Identity.updating` signs only what the content holds. Other applications'
fields and newer Diem keys are kept, as Diem's publishing rules require, and renewing or
changing devices re-signs everything verbatim.

Blah's own records — the challenges and statements, ``InvocationChallenge`` and
``ClientNamespace`` — are canonical CBOR maps with a fixed numeric tag at key 0 and
record version at key 1 (version 1; version 2 for ``OAuthConsentChallenge`` and for a
bound ``InvocationStatement``), and
expose their field numbers as `cborKey…` constants. Decoders
validate required fields and keep unknown integer keys and application fields, so a
statement re-encodes to the bytes it was decoded from. Tags 14–20 are retired and never
reused; device-link records are Diem's.

`CDDL/blahdiem.cddl` describes this data model in RFC 8610 CDDL: Blah's profile maps,
statements, client namespace and device-link grant. It extends the pinned Diem
revision's `CDDL/diem.cddl`, which is concatenated before it for validation. CI checks
it against the code with Diem's `Scripts/check-cddl.rb`, using the encodings and
rejected alterations that `CDDLSampleTests` writes.

## Linking another device

Blah links devices with Diem's QR device linking; see
[Linking a device](https://github.com/UInt8Co/diem/blob/main/Sources/Diem/Diem.docc/Diem.md#linking-a-device)
for the records, the code's binding and the checks Diem makes. Blah adds its own rules:

- The code travels in the QR URL's `blah` parameter (Diem device-link v2: 32-byte secret,
  with an ephemeral X-Wing post-quantum hybrid recipient key). X-Wing is the only
  recipient: a request naming a P-256 or X25519 recipient is refused, so a platform
  without X-Wing cannot link. The new device's key is a platform key as described in
  <doc:DeviceAuthority#Keys>; an approving identity or device may still be legacy.
- The approving device saves and publishes the revision certifying the new device
  through its existing profile publisher before sending a response. The DC learns the
  revision through its normal profile fetch. Linking cannot allocate an account.
- A grant is accepted only for a user profile whose ``Home`` is active, has an allocated
  account and, when opening, is the DC the new device expects. Opening without an
  expected DC is ``BlahError/wrongHome``: a response cannot establish which DC the client
  meant to connect to.
- Blah's opaque `metadata`, at most 16,384 bytes, travels as bytes in the grant's
  `com.blahim` field, only with seed transfer, and carries no authority.

``DeviceLinkResponse/seal(_:for:code:using:)`` and
``DeviceLinkResponse/open(_:recipientKey:request:code:expectedDC:following:at:using:)`` apply
these rules to Diem's `seal` and `open` with ``AnyBlahProfile``, as their acceptance
check ``DeviceLinkGrant/acceptLink(of:at:expectedDC:following:)``. It runs before a sealed seed is
opened, so a refused grant never reveals its seed. ``DeviceLinkGrant`` carries the
metadata. Any opening failure ends the
link session. After success the caller stores custody before completing sign-in with a
proof from the new device; account password checks still apply. The web package's README
describes its opaque session and custody API.

## Profiles

Each Blah profile type conforms to ``BlahProfile``, a Diem `DomainNamedProfile` that
owns the `com.blahim` field. Its fields are signed directly in the Diem profile content:
the domains that serve it in Diem's standard domains field, and its kind and that kind's
fields in Blah's map (see <doc:DeviceAuthority#Wire>). Each type decodes only its own
kind; ``AnyBlahProfile`` decodes any. A type's `Content` is what the publisher edits, and
`BasicIdentity` signs it as the next revision.

Use Diem's `init(verifying:using:)` for public profiles returned by a DC, such as
`AnyBlahProfile(verifying:using:)`. It decodes Blah's fields and verifies at the
profile's `notBefore`, so a stored profile can still verify after expiry. Check `profile.validity.contains(now)`
to determine whether its window is current. This performs no domain binding; callers
pin the expected identity and retain monotonic generation/revision floors.
A profile is a stored record (Diem's `SignaturePolicy.stored`): a P-256 device certificate
or content signature may be high-S, as records signed before Diem enforced low-S are, and
still verifies as stored. P-384 signatures are always low-S, under either policy: no P-384
record predates the rule. Blah's challenge proofs are fresh signatures and must be low-S.

A hosted identity names its ``Home``: the DC's identity ID, the epoch of the hosting
and, once allocated, the account number. A later epoch is a new account. Every domain
of a user, bot, channel or community profile is a public username candidate; a sticker
set has exactly one, its short name. Verification and activation belong to the home DC.
A bot profile may also carry `recommendedTraits` (key 3) to signal capabilities it asks
its home DC's operators to grant; the recommendation grants nothing on its own.

A ``DCProfile`` advertises client and BIDCOM endpoints, the RSA transport key and
database namespace generation, and at least one discovery domain. It also represents a
special user account, permanently hosted by its own identity as account 777000 in epoch
1. The signed profile supplies that identity and the hosting's expiry; no independent
home can move it elsewhere. ``BlahProfile/home`` is the common hosting view used by
proofs and client namespaces. Endpoints use integer-keyed maps: transport 0 is TCP
with a null path; transport 1 is WebSocket with an absolute HTTP path, optionally
including a query. TLS is explicit for either transport. The endpoint lists are bounded
and contain no duplicates; BIDCOM accepts TCP only and can be empty. A DC may also list
``DCProfile/mediaEndpoints`` (key 7): extra MTProto endpoints, over either transport, for
file traffic only (Telegram's `media_only`). They never replace the client endpoints, which
serve every request, so a client that ignores the key loses nothing. Clients verify the
profile and that it serves its discovery domain before using these values. The field
keys and validation belong to each profile type.

A DC that replaced its identity key carries the `IdentitySuccession` that made it the
successor in its own profile, at key 6 of Blah's map (``DCProfile/Content/succession``),
from the successor's first revision on and unchanged after. A hosted identity's home DC
keeps that identity's record, but a DC has no home to keep its own, and its authority is
its discovery domain: a client that fetched the profile there can check the record itself.
Decoding requires a well-formed record whose successor is the profile's identity key;
``DCProfile/verifiedSuccession(using:)`` and ``DCProfile/verifiedPredecessor(using:)``
verify its signatures.

An ``ApplicationProfile`` describes client software that connects to any DC. It has
no home. Its first domain names it to DCs and OAuth. It carries a display name and
optionally a download URL, a bot (the bot's identity and its home DC's identity), OAuth
client data (public-client flag, exact redirect URIs validated by
``ApplicationProfile/isValidRedirectURI(_:)`` — `https://` with a host, loopback-only
`http://127.0.0.1` / `http://[::1]`, or a reverse-DNS custom scheme containing `.` with a
non-empty path, rejecting userinfo, fragments, backslashes, control characters and reserved
OAuth query parameters — and `private_key_jwt` keys), push proxy
endpoints (an HTTPS credentials URL, APNs topic and production and sandbox proxies, a Web
Push proxy and VAPID public key) and enabled versions. The versions are strictly increasing
boundaries. Each one starts a range that runs up to the next. The ranges alternate between
enabled and disabled, starting enabled, so versions below the first boundary are disabled.
An absent list enables every version and an empty list enables none; see
``ApplicationProfile/Content/isEnabled(version:)``.

An application can store attributes on peers. ``ApplicationProfile/Content/attributeAccess``
(key 8) says whether its ordinary user sessions may reach them:
``ApplicationProfile/AttributeAccess/read`` (1) or
``ApplicationProfile/AttributeAccess/readWrite`` (2). Without the key they have no access.
Null and an unsigned code the decoder does not know also mean no access, and any other
value is an invalid profile. Decoders from before the key ignore it. Publishing new content
or changing the domains writes what was decoded, so it drops an unknown code; renewing and
changing devices keep it.

``ApplicationWirePair`` derives
the MTProto `api_id` and `api_hash` from the identity ID. Neither value is secret.
Derived IDs start at `0x40000000`, above DC-local legacy IDs. Because `api_id` carries only
30 bits of hash output (~2^15 birthday / ~2^30 preimage collision bound), verifiers must
never treat `api_id` alone as an authenticating application identifier without pinning the
full 256-bit identity ID. ``OAuthConsentChallenge`` (version 2) enforces the same strict
redirect URI rules and binds every derived application (`api_id >= 0x40000000`) to its
256-bit `appIdentityID` and primary `appDomain`.

A `private_key_jwt` client key is a JWS `ES384` key, a 97-byte SEC1 uncompressed P-384
key, with the wire code of Diem's P-384 algorithm (7). `EdDSA` (Ed25519, 1) and `ES256`
(P-256, 2) keys are legacy: a published profile that lists them still decodes and
verifies, but building content refuses them
(``BlahError/invalidProfile`` from ``ApplicationProfile/fields(for:)``, so also from an
update or a domain change). Renewal re-signs the stored fields and is unaffected; an
application replaces legacy keys before its next content or domain change.

The VAPID public key stays a 65-byte P-256 key. RFC 8292 fixes VAPID to `ES256` over P-256
and push services accept nothing else. The key authenticates the application's push proxy
to a push service and is never a Diem key or a Blah identity, so the move away from
classical Diem keys does not reach it.

## Profile hosting

BlahDiem re-exports `DiemProfileHostingClient`. Supply its HTTP transport and solver.
Each profile type's `content(_:replacingDomains:)`, such as
``AnyBlahProfile/content(_:replacingDomains:)``, preserves the profile kind and all
other fields when Diem's hosting client prepares a claim or release:

```swift
let claim = try await identity.claiming(labels: ["alice"], at: host, solver: solver)
// Store the signed revision before publication; retry unanswered PUTs with these bytes.
try await host.publish(claim, solver: solver)
```

`identity.releasing(labels:at:)` works the same way. Users, bots, channels and
communities may have no domains; a DC must retain at least one discovery domain.
A sticker set requires exactly one: replace its short name with `identity.updating`
instead of appending another name or removing its last name. A full release through
a formerly held name may not be repeatable after success; callers reconcile that
case separately. Planning is only a discovery hint; the host decides ownership.

## Replacing an identity key

An identity ID is the digest of its key, so moving a seed-derived Ed25519 identity to the
seed's ML-DSA-87 key makes a new identity. Diem's `IdentitySuccession` records that both
keys signed; it carries no authority of its own, so for a hosted identity (user, bot,
channel, community or sticker set) the predecessor's home DC decides, and only it.

The holder of the seed:

1. Gets the succession and the successor key from `IdentitySeed.succession(of:using:)`
   and signs the successor's first profile with a new non-legacy device. Its content is
   `AnyBlahProfile.Content(succeeding:homeDC:)`: the predecessor's kind and domains, a
   home at the DC's current ID with the predecessor's epoch, account and expiry, and the
   predecessor's ID at key 2 of Blah's map (``HostedContent/predecessor``). Every later
   revision keeps key 2.
2. Moves the names first, so the domains serve the successor when the DC fetches them:
   one hosting transfer at each host whose policy offers succession, otherwise a release
   of the names by the predecessor and a publication by the successor (which leaves a
   window). The transfer is idempotent.
3. Asks the home DC, on a session already authorized for the account, with the record
   wrapped in an invocation proof by the successor's new device. Until the DC accepts,
   the predecessor's proofs fail there because its domains serve the successor; the
   holder retries this step.

`IdentitySuccession.accept(from:to:at:dc:dcSuccession:using:)` is the DC's check of the
record against the profile it stores and the successor profile it fetched. It requires an
Ed25519 predecessor that is the stored profile's key, before ``LegacyCutoff`` (from it,
``BlahError/legacyAlgorithm``); an ML-DSA-87 successor that is the successor profile's
key; a successor profile of the same kind that verifies now, names the predecessor at key
2 and certifies only ML-DSA-65 or P-384 devices (else ``BlahError/invalidProfile``); and a
successor home active at this DC's current ID with the predecessor's epoch and allocated
account (else ``BlahError/wrongHome``). DC and application profiles are refused.

The rest belongs to the home DC: it accepts only as the predecessor's current home, for a
live account, on a session already authorized for it, with the account password when one
is set. Acceptance rebinds the account (same number and epoch) to the successor, stores the
record, ends the account's other sessions so other devices link again, and is final:
every later profile, login, signup or succession naming the predecessor is refused, and a
revision of the successor that drops or changes key 2 is an invalid transition.

A DC has no home to accept its succession. The operator derives both keys from the
recovery words and signs the successor's first `DCProfile`: the fields a renewal would sign,
by a new non-legacy device, plus the record at key 6. Only an Ed25519 DC succeeds, to its
seed's ML-DSA-87 key. The DC accepts it once, before the cutoff, when the record's
predecessor is its installed identity, and from then on serves the new profile and issues
every challenge with the new ID. Its own account, 777000 in epoch 1,
follows the profile's ID without a rule of its own: number, epoch and alias stay. The
client namespace hashes the DC ID, so it changes; the namespace generation does not, since
the database is the same.

- **Clients** follow with ``DCProfile/following(pinned:at:using:)``: it verifies the profile
  fetched from the pinned discovery domain and returns the address to pin, the pinned one
  or, when the verified record's predecessor is the pinned ID, the successor. Anything
  else is ``BlahError/wrongHome``. A recorded succession is followed also after the cutoff,
  so a client offline over it still catches up.
- **Homes** that still name the DC's former ID keep working until the cutoff. A
  ``DCSuccession`` (the verified predecessor and successor IDs) lets
  `Identity.prove(_:following:)`,
  ``DeviceLinkResponse/open(_:recipientKey:request:code:expectedDC:following:at:using:)``
  and `IdentitySuccession.accept(from:to:at:dc:dcSuccession:using:)` count a home at the
  predecessor as a home at the successor. A user's successor profile names the new ID; a
  holder that migrated before the DC, or a device without the seed, signs an ordinary
  revision re-pointing its home at the same epoch and account, which the DC takes as the
  same hosting.

Applications have no succession: none had a legacy identity, new ones are ML-DSA-87 from
the start, and an ``ApplicationProfile`` has no field for a record. From ``LegacyCutoff``
a legacy application profile is refused outright (see
<doc:DeviceAuthority#Legacy-cutoff>).

## Proofs

A DC issues a ``BlahStatement`` — a login, invocation or approval challenge, a Diem
`Statement` of `com.blahim` — and a device signs it with `Identity.prove(_:)`, which
returns a ``BlahProof``, Diem's `StatementProof`. Before signing, Blah's `prove` checks
that the statement is live (it expires within 120 seconds, else
``BlahError/challengeExpired``), from the identity's home (else ``BlahError/wrongHome``)
and for this identity and device. `Identity.prove(_:following:)` takes the home DC's
verified ``DCSuccession`` so a home still naming the DC's former ID signs its successor's
challenges, before ``LegacyCutoff``. For cross-DC administration of a hosted channel or
community through an administrator's home DC, callers explicitly opt in with
`Identity.prove(_:viaRelayDC:)`, which verifies that the profile is a hosted channel or
community and that the challenge was issued by either its home DC or the named relay DC.
An approval is signed only when it equals what the user reviewed. Every `prove` also
applies the legacy cutoff below with the backend's time, so a legacy identity or device
fails before asking. The DC verifies the ``BlahProof`` against the identity's current
profile with `verify(against:at:using:)`, which applies the cutoff to the profile and the
signing device before Diem's verification; Diem's own `verify(against:using:at:)` knows no
cutoff and is not a DC's check.

An ``InvocationStatement`` signs the SHA-512 digest of the exact MTProto query, numbered by
the DC that issued the challenge. Version 1 binds nothing else. Version 2 adds an
``InvocationStatement/UserBinding``: the acting user and, for user numbers the query
lists, the users they name, each as an ``InvocationStatement/Hosting`` — an identity ID and
home epoch, which name one account wherever its number is local. A relayed call is run by
the channel's home DC in the relay DC's numbering, so that DC checks the binding against
the relay DC's mapping of those numbers instead of trusting it; it decides which calls
need a binding. A version-1 decoder rejects version 2, so a binding is never ignored, and
a version-1 record that happens to carry keys 5 or 6 stays unbound. BlahDiem knows no
MTProto schema: it encodes and signs the binding, and the verifier checks it against the
query.

## Legacy cutoff

``LegacyCutoff`` (2027-01-01T00:00:00Z, re-exported from Diem) is protocol, not
configuration. It covers every Blah profile kind, DCs and applications included, through one
rule, ``BlahProfile/requireCurrentAlgorithms(at:signer:)``: at or after the cutoff a legacy
(Ed25519 or P-256) identity key, content signer or signing device throws
``BlahError/legacyAlgorithm``.

From the cutoff, these are refused:

- signing a Blah proof (`Identity.prove`) and verifying one (`verify(against:at:using:)`):
  login, signup, invocation, OAuth consent, account-link, DC-admin and application-claim
  proofs;
- using a profile as an authority: ``DCProfile/following(pinned:at:using:)`` for a client
  adopting a DC; a DC admitting or refreshing an application profile, or a push proxy
  accepting a DC, calls the rule itself;
- accepting a succession whose predecessor is legacy (`IdentitySuccession.accept`), and a
  home that names a DC's predecessor ID (``DCSuccession/homes(_:at:time:)``,
  ``BlahError/wrongHome``);
- at the DC and the profile host, outside BlahDiem: issuing a challenge to, or keeping a
  session of, a legacy identity or device, and publishing a legacy profile.

Still accepted:

- stored records: `init(verifying:)` and `verify(using:at:)` of any profile, its
  certificates and a recorded succession behave as before, so a legacy account's profile
  and history still display and a recorded succession can be checked later;
- a DC succession recorded before the cutoff, followed after it by a client that was
  offline over it;
- P-384, ML-DSA-65 and ML-DSA-87 keys, and linking a device into any identity.

A legacy application profile has no successor and no grace: from the cutoff it is refused.
