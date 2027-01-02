# BlahDiem for web clients

The WASM library runs BlahDiem's canonical profile and proof rules in windows,
dedicated workers and shared workers. It is Diem's web runtime with Blah's operations
added: one WASM links Diem's `DiemWeb` library and Blah's BridgeJS executable, and one
JavaScript bundle spreads Diem's client (`seeds`, `deviceKeys`, `hosting`, `deviceLink`)
and adds Blah's (Diem's `legacyCutoff`, `verify` and `verifyIdentitySuccession` come with it). [Diem's web README](https://github.com/UInt8Co/diem/blob/main/Web/README.md) is the contract for that generic API:
profile hosting, recovery words and seed custody, device keys, the device-link machinery
and its Content Security Policy. This page covers only what Blah adds or changes.
Applications own encrypted seed storage, platform key persistence, publication and user
consent.

```js
import {createDiem} from './diem.js';
const diem = await createDiem(new URL('./diem.wasm', import.meta.url));
const result = await diem.identityOperation(request, cryptoBackend);
```

## API

`diem.d.ts` and `bridge-js.d.ts` define the requests, results and crypto callbacks;
`diem.d.ts` imports Diem's generic declarations from `diem-web.d.ts`. Ship all three.
`CryptoBackend` and its callbacks are Diem's.
Bytes are arrays of integers from 0 to 255; the adapter also accepts `Uint8Array`.
64-bit identifiers use decimal strings. Operation times use safe integer Unix seconds.
Each asynchronous operation retains its own crypto backend.
The crypto object's keys name their algorithms by length, as in Diem: new identities are
ML-DSA-87 (`seeds.identity`) and new devices ML-DSA-65 or P-384 (`deviceKeys.generate`). A
legacy Ed25519 identity restored from its seed, or a stored P-256 device, still signs until
the [legacy cutoff](#legacy-cutoff). An ML-DSA-65 identity is current and verifies, but none
is issued.
Operations reject with an `Error` whose message is a `BlahError` case name (`invalidProfile`,
`invalidName`, `wrongHome`, `invalidChallenge`, `challengeExpired`, `wrongNamespace`,
`invalidDeviceLink`, `legacyAlgorithm`) or else Diem's code.

- `identityOperation` manages hosted `user`, `channel`, `community`, `bot` and
  `stickerSet` identities as well as unhosted `application` identities (and existing `dc`
  profiles). Specify `kind` and an operation: `create`, `enroll`, `inspect`, `renew`,
  `update`, `account`, `home`, `domains`, `addDevice`, `removeDevice`, `prove`, `succeed`
  or `repoint`. Native profile rules validate names, account numbers, homes, application
  content and devices. `profileLifetime` and `deviceLifetime` are positive integer seconds,
  defaulting to 180 days. Profile lifetime must not exceed device lifetime. Results include
  ordered profile domains, profile/device validity intervals and, for `application` profiles,
  decoded `application` content (`null` for other kinds); callers own renewal scheduling
  and publication. Renewal also extends the home delegation to the device expiry for hosted
  kinds.
`create` normally publishes a new epoch-1 home at `dc` listing `domain` (`profile` may be
omitted on `create`). With the optional `fields` bytes (canonical `ProfileFields`, the shape
`dcSetup`'s `data` takes) it publishes exactly that content instead: its kind must equal
`kind`, `domain` must be listed, and for hosted kinds the home may carry any epoch and
account while only the home's expiry is set to now plus `deviceLifetime`, as renewal does.
The caller's crypto object chooses the device key, so reusing an existing device is the
caller's choice.
`dc` names the DC the caller is acting at. Inspection, renewal, domain and device changes
work whichever DC hosts the identity; `namespace` is empty unless `dc` is its home. `prove`
and `account` require `dc` to be the home and otherwise reject with `wrongHome`. Read the
current home from `verifyProfile`.
For a user, `home` moves the identity to `dc`: a later home epoch with no account, which
the destination allocates at signup. Whichever DC receives that profile ends the old
hosting's account. Moving to the current home, or a DC profile, is refused.
`repoint` follows the home DC's own succession instead: pass the successor DC's profile,
fetched from its discovery domain, as `dcProfile`, that domain as `dcDomain` and its ID as
`dc`. The library verifies it as `verifyDCProfile` does with the home's DC ID pinned (it
must name that ID as its predecessor, else `wrongHome`) and signs an ordinary revision whose
home names `dc` at the same epoch and account: the same hosting, not a move. It needs only
the device signer, so a device without the seed, or an identity that succeeded before its
DC did, re-points this way; publish the revision as any other.
`domains` replaces the ordered domain list under each kind’s native rules (a sticker
set keeps exactly one; an application keeps `1` to `16`). Every domain of a hosted kind is a username
candidate, and at least one domain remains. The caller republishes the signed revision
at every listed domain before requesting a DC profile check. Activation and ordering
of verified names are account settings.

An `application` identity (`kind: 'application'`) has no home, no account, no client
namespace, no challenge proofs and no identity succession: `dc`, `dcDomain` and
`generation` may be omitted (and `namespace` and `account` return `""`). `create` and
`update` take either `application` (the `ApplicationInput` structure, optionally with
`domains` — defaulting to `[domain]` on `create` and the profile's existing domains on
`update`) or raw canonical `ProfileFields` bytes in `fields` (never both, and `fields`
cannot be combined with `domains`). `application` replaces the whole content: start from the
returned `application` to keep what you do not change. Its `attributeAccess` (`'read'`,
`'readWrite'` or `null`) says what the application's user sessions may do with the attributes
it stores on peers; omitted or `null` is no access. New application content accepts only
`ES384` OAuth client keys (`invalidProfile` for `EdDSA` or `ES256`), and `update` works with a device
signer alone while keeping other Diem applications' fields intact. `inspect`, `renew`,
`enroll`, `addDevice` and `removeDevice` re-sign stored fields verbatim, so a profile
published with legacy `EdDSA` or `ES256` client keys can still be renewed, enrolled or
manage devices, while `domains` refuses until those keys are replaced via `update`.
`account`, `home`, `repoint` and `prove` reject with `wrongHome`, and `succeed` rejects
with `invalidProfile` (`update` is accepted only for `application` and for `bot` with
`recommendedTraits`, and rejected for other kinds with `invalidProfile`).
For `kind: 'bot'`, `create` and `update` accept `recommendedTraits` (up to 16 distinct slugs
matching `[a-z][a-z0-9_]{0,63}`); `renew`, `enroll`, `domains`, `account`, `repoint`,
`addDevice`, `removeDevice` and `succeed` preserve them verbatim, and `IdentityResult` and
`ProfileInfo` return them as `recommendedTraits` (`null` for other kinds).

An existing DC profile is also accepted as a `user` (or `dc`) identity for inspection,
device management, renewal and proofs. It remains a DC profile, permanently hosted by
itself as account 777000. DC creation uses `dcSetup`; changing its account or home is refused.

`succeed` signs the first profile of the identity that succeeds a legacy one (see
[Replacing a legacy identity](#replacing-a-legacy-identity)): `profile` is the predecessor's
verified profile and the crypto object holds the successor, the seed's ML-DSA-87 identity
(from `seeds.succession`) with a new ML-DSA-65 or P-384 device. The result keeps the kind,
domains, home epoch and account, is homed at `dc` (the home DC's current ID) and names the
predecessor at key 2 of Blah's map, which later revisions keep. Any other predecessor or
successor algorithm, or a DC or application profile, is `invalidProfile`.

- `dcSetup` creates a DC identity or renews an existing one. `data` holds the DC
  profile fields as a canonical CBOR map, as signed in the Diem profile content: the
  discovery domains at key 9 and Blah's map at `"com.blahim"`:
  `{9: [domains], "com.blahim": {0: 5, 2: endpoints, 3: BIDCOM endpoints, 4: transport
  key, 5: namespace generation, 7: media endpoints}}`, with key 7 only when there are any
  (`DCProfile` owns the keys inside Blah's map). Any other integer key beside key 9 is
  refused. Before the Diem v5 wire, the DC fields sat at keys 16–21 of `data` itself; that
  layout is now rejected.
  It returns the signed public profile and its expiry (`expiresAt`, Unix seconds).
  The operator certificate's `notBefore` and `expiresAt` are in
  `devices.find(device => device.current)`. No server device is created or certified.
  Pass `seed` (32 entropy bytes) and `device` from `deviceKeys.generate()`.
  Omit `profile` to create, or pass the existing profile to renew. A new DC is the seed's
  ML-DSA-87 identity; an existing one renews with the identity its seed restores (a legacy
  DC stays Ed25519 until it succeeds). With `succeed: true` and the existing profile,
  `dcSetup` instead returns the successor DC's first profile: the seed's ML-DSA-87 identity,
  carrying the `seeds.succession` record at key 6 of Blah's map and certifying only `device`.
  Only a legacy Ed25519 DC succeeds; any other predecessor is `invalidProfile`.
  Renewals of the successor keep that record unchanged; a second succession is refused. Renewal enrolls the
  provided fresh device and optionally prunes the device IDs in `removeDevices`.
  `mediaEndpoints` optionally lists up to 8 extra MTProto endpoints for file traffic only
  (`{host, port, tls, transport, path}`, as `verifyDCProfile` returns them), replacing key 7
  of `data`; `[]` removes them. Without it, `data`'s are signed, or else a renewal or
  succession keeps those of `profile`. So a server that drops its last media endpoint must
  have its setup page pass `[]`: leaving key 7 out of `data` alone keeps them.
  Only the public signed profile is uploaded. The ephemeral setup device is forgotten
  after publication; subsequent renewal derives the identity from recovery words.
  `profileLifetime` and `deviceLifetime` are positive integer seconds, both defaulting
  to 90 days. The requested profile lifetime must not exceed the certificate lifetime.
- `verifyDCProfile(domain, encoding, now, crypto, pinned?)` verifies a public DC profile’s
  certificates, signature, validity, advertised discovery domain and required database
  generation without a signer, and adopts it as an authority: from the legacy cutoff a DC
  whose identity key or content signer is legacy is refused (`legacyAlgorithm`). Pass the
  pinned DC identity ID (lowercase hex) once one is pinned: the profile must be that
  identity, or its successor whose verified record (key 6) names the pinned ID as its
  predecessor (else `wrongHome`). A recorded succession is followed also after the cutoff.
  It returns the identity, profile version/digest, exact client endpoints,
  `mediaEndpoints` (for file traffic only; empty when the DC lists none), transport public
  key, `pin` (the ID to pin from now on) and `predecessor` (the ID the DC succeeded, or
  null). The caller owns HTTPS fetching, transport selection, persisting the pin and
  version floors; this operation only requires the `verify` crypto callback.
- `verifyProfile(encoding, now, crypto)` verifies a stored public `user`, `channel`,
  `community`, `bot`, `stickerSet`, `dc` or `application` profile without domain binding or private keys; only
  `crypto.verify` is required. Diem validates the record, every device certificate
  and the content signature at the profile's `notBefore`; BlahDiem validates its kind
  and its `com.blahim` fields. As in Diem's, a stored profile's high-S P-256 signatures
  verify as stored while `crypto.verify` receives only low-S ones; proofs must be low-S.
  It replaces Diem's generic `verifyProfile`. Invalid signatures or structure reject with the native error
  code (for example `invalidSignature` or `invalidProfile`).
  The returned `ProfileInfo` contains `id` (lowercase hex), `kind`, `generation`,
  `revision`, `notBefore`, `expiresAt`, `lapsed`, ordered `domains`, and nullable
  `home: {dc, account, epoch}`, and `identityKey`, the identity key's Diem encoding (pass it
  to `seeds.identity` or `seeds.succession`). Home `dc` is the DC identity/federation key ID in hex;
  `account` is null until allocated. All returned integers are decimal strings.
  `lapsed` is true when `now < notBefore` or `now >= expiresAt`; such profiles still
  verify because the server returns its latest stored profile even after expiry.
  A DC's home is itself, account `777000`, epoch `1`. Hosted profiles may have no home.
  `application` is non-null only for application profiles and holds their decoded
  content (name, download URL, bot, OAuth client data, push proxies, version
  boundaries and attribute access); see `ApplicationInfo` in `diem.d.ts`. OAuth client keys are `ES384`; stored
  profiles may still list `EdDSA` and `ES256` keys, which display but new content refuses.
  Profile verification applies no cutoff: legacy profiles keep verifying for display.
  `recommendedTraits` is non-null only for bot profiles and lists the signed trait slugs.
  This is a stateless check: callers bind the result to the expected identity and
  retain monotonic generation/revision floors. Listed domains are signed claims,
  not proof of current domain control; `lapsed` describes the profile window only.
- `applicationWirePair(source)` returns `{apiID, apiHash}`, the application's public
  MTProto `api_id` (a number above every DC-local legacy ID) and `api_hash`, derived by
  BlahDiem from the identity ID. `source` is a verified `application` `ProfileInfo` or an
  identity ID in lowercase hex; any other profile kind or malformed ID throws `TypeError`.
  A bare ID is not checked to belong to an application, so verify its profile first.
- `inspectChallenge` decodes `invocation`, `login`, `oauthConsent`, `accountLink`
  and `dcAdmin` challenges into fields for session checks or consent UI. It does
  not authenticate the issuing server or grant approval.

For `prove`, set `challengeKind`, the received `challenge`, its expected
`expiresAt`, and `approvedChallenge` containing the exact bytes the application
checked or the user approved. Invocation and login proofs also require the
current `keyID` and `sessionID`; invocation proofs bind the exact `query` bytes.
The library checks the home, expiry, identity/device binding and native statement
rules before signing. A channel or community proves an invocation from its home DC or,
relayed, from the connected `dc` (an administrator's home). For a relayed invocation, pass
the caller's own user profile as `actorProfile` (bytes): the library verifies it, requires
it to be valid now with a live home at `dc` (else `invalidProfile` or `wrongHome`) and
signs a version-2 statement binding its identity ID and home epoch as the acting user.
Without it a relayed proof is version 1, which Blah DCs refuse for relayed calls. At
the identity's home `actorProfile` is ignored and version 1 is signed; with any other
operation or challenge kind it is refused (`invalidChallenge`). Proofs need only the device signer; identity keys certify
and manage devices. Invalid requests reject without replacing another call's signer.
A home may still name the DC's former ID after the DC has succeeded: pass the connected
DC's current profile as `dcProfile`, with `dc` its new ID, and a home naming its
predecessor answers its challenges until the legacy cutoff (`wrongHome` from then on). The
same holds for a relayed invocation's `actorProfile` whose home names the connected DC's
former ID.
From the cutoff, `prove` refuses a legacy identity key, content signer or device
(`legacyAlgorithm`) before signing.

## Legacy cutoff

`diem.legacyCutoff` is 1798761600 (2027-01-01T00:00:00Z), Diem's `LegacyCutoff.time`: protocol,
not configuration. From then on Blah refuses Ed25519 and P-256 keys (`legacyAlgorithm`) for
every profile kind wherever they would act: signing a proof, adopting a DC
(`verifyDCProfile`), and accepting a succession whose predecessor is legacy. Stored records
still verify: `verifyProfile`, Diem's `verifyIdentitySuccession` and opening device links
behave as before, so legacy accounts and their history still display, and a DC succession
recorded before the cutoff is followed after it. A legacy application profile gets no
successor.

## Recovery

Recovery words, `seeds` and `deviceKeys` are Diem's. Recovery-word sign-in fetches the
current trusted profile, checks it with `verifyProfile`, derives
`seeds.identity(entropy, expectedIdentityPublicKey)`, generates a fresh device, and uses
`identityOperation` with `operation:'enroll'`. Enrollment verifies the existing profile
and identity, preserves its devices and signed revision chain, and certifies the fresh
device. Persist custody and publish the returned revision before proving login.

Recovery of a legacy identity restores Ed25519 from the same words: pass the
`identityKey` that `verifyProfile` returns.

### Replacing a legacy identity

Before the cutoff, a hosted identity moves from its seed's Ed25519 identity to its ML-DSA-87
one, in this order:

1. `const {record, successor} = await diem.seeds.succession(entropy, info.identityKey)`.
2. `identityOperation` with `operation:'succeed'`, the predecessor's `profile`, `dc` the
   home DC's current ID, and a crypto object for `successor` and a new device. Persist the
   result.
3. `diem.hosting.transfer(domain, successorProfile, record)`: the host moves the
   predecessor's names to the successor (it refuses a legacy predecessor from the cutoff).
4. Sign the home DC's invocation proof with the successor, which the DC accepts on the
   predecessor's session (the DC's own checks are `IdentitySuccession.accept` in
   `DeviceAuthority.md`).

A DC succeeds with `dcSetup`'s `succeed: true`, then publishes the successor profile on its
discovery domain; clients follow it through `verifyDCProfile`'s `pinned`. Identities homed
there then re-point with `identityOperation`'s `repoint` (a home naming the DC's former ID
stops proving at the cutoff), except a successor signed by step 2 after the DC's re-key,
which already names its new ID.

To claim names, sign them with `identityOperation`'s `create` or `domains`, persist that
revision, then publish it with Diem's `hosting.publish`.

## QR device linking

`deviceLink.begin`, `inspect` and `session.destroy` are Diem's. Put `parameter` in the QR
URL's `blah` parameter. Blah's `respond` and `open` apply Blah's rules
(see `DeviceAuthority.md`):

```js
const response = await diem.deviceLink.respond({
  code: parameter, request, profile: publishedProfile, domain,
  seed: allowThisDeviceToApproveSignIns ? entropy : undefined,
  metadata: allowThisDeviceToApproveSignIns ? portableSettings : undefined
});
const opened = await diem.deviceLink.open(session, response, expectedDC);
// opened = {profile, domain, device: {privateKey: CryptoKey, publicKey: Uint8Array},
//           seed?: Uint8Array, metadata?: Uint8Array}
```

The joining device is ML-DSA-65 or P-384 and its recipient X-Wing, as in Diem; it verifies
Ed25519, P-256, ML-DSA-65, P-384 and ML-DSA-87. Responses take Diem's limits (262,144 bytes; the grant's
profile 260,992).
Seed transfer is opt-in; the approval toggle defaults off. Metadata is opaque application
bytes, at most 16 KiB, allowed only with seed transfer; it travels as bytes in the grant's
`com.blahim` field. The grant's profile must be a user with an allocated account whose
home is active. `open` also requires that home to be the expected DC's 32-byte identity,
and checks these rules before a transferred seed is opened. Success or failure ends the
session. Vendor `device-link-worker.js` beside `diem.js`: it is Blah's link worker, built
from Diem's session machinery with Blah's protocol.

## Vendoring a release

Each successful `main` push publishes a GitHub release named `YYYYMMDD-<sha4>`.
Download a specific release and verify `SHA256SUMS`. Vendor its matching
`diem.js`, `device-link-worker.js`, `diem.wasm`, declarations (`diem.d.ts`,
`diem-web.d.ts`, `bridge-js.d.ts`) and license files together; retain the release tag and
`manifest.json` with the checksums and source revision.

Serve WASM as `application/wasm`. Supply an explicit WASM URL when relocating the
assets. The `.br` and `.gz` files require the corresponding `Content-Encoding`.
Consumers need no Swift toolchain or external runtime downloads.

Cross-origin hosting and its Content Security Policy follow Diem's web README.

### Publish to S3

To mirror web releases to one or more buckets, set the repository's GitHub Actions
secret `WEB_RELEASE_S3_TARGETS` to a JSON array with one entry per destination:

```json
[
  {
    "bucket": "blahdiem-releases",
    "prefix": "libraries/blahdiem",
    "region": "us-east-1",
    "accessKeyId": "<access key>",
    "secretAccessKey": "<secret key>"
  },
  {
    "bucket": "web-library-mirror",
    "prefix": "blahdiem",
    "endpointUrl": "https://s3.example.com",
    "region": "us-east-1",
    "accessKeyId": "<mirror access key>",
    "secretAccessKey": "<mirror secret key>"
  }
]
```

Each entry requires `bucket`, `accessKeyId` and `secretAccessKey`. `prefix` defaults
to the bucket root (leading/trailing slashes are ignored), and `region` defaults to
`us-east-1`. Set `endpointUrl` for S3-compatible storage and `sessionToken` when using
temporary credentials. Give each credential permission to upload objects below its
prefix; bucket access and CORS policies remain operator-managed.

The release job uploads the uncompressed files in `Web/dist/` to
`s3://<bucket>/<prefix>/<YYYYMMDD-sha4>/`, using the same tag as the GitHub release.
JS/WASM files carry their media types for direct browser use; configure delivery-time
compression on the CDN. The archive and `.gz`/`.br` variants are only published on GitHub.
The original manifest and checksums still describe the complete GitHub release.
An unset secret or `[]` skips S3 uploads. Invalid configuration or any failed upload
fails the job; rerunning it replaces the same tag's objects without deleting other
releases. GitHub release publishing still runs when S3 is unconfigured.

The [uploader](../Scripts/upload-web-release.mjs) uses the AWS CLI available on the
release runner. Run its checks locally with
`node --test Scripts/upload-web-release.test.mjs`; no bucket credentials are needed.

## Build and test

Install Swift 6.4, the `swift-6.4.0-RELEASE_wasm-embedded` SDK, Binaryen 133,
Node 24 and pnpm. From `Web/`:

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm exec playwright install --with-deps chromium
pnpm test chromium
```

`build.mjs` first resolves the package into `Web/.build-embedded`. That creates the
checkout of the pinned diem revision, whose `Web/Sources/DiemWeb` the `DiemWeb` target
compiles and whose JavaScript modules `runtime.js`, `device-link-protocol.js` and
`device-link-worker.js` import (esbuild resolves their packages from this
`node_modules`). Build through `build.mjs`: a plain `swift build` without that scratch
path has no `DiemWeb` sources. `Package.swift` and `Package.resolved` pin diem; the root
package's pin must match.

For Safari coverage, install Playwright WebKit on macOS with
`pnpm exec playwright install webkit`, then run `pnpm test webkit` against the same
`Web/dist/` package. `pnpm test` without browser arguments runs both engines.
CI builds once on Linux, checks Chromium there and checks the same artifacts with
WebKit on macOS. Both checks must pass before publication.

`BLAH_SWIFT`, `WASM_OPT` and `BLAH_BROWSER_EXECUTABLE` select installed tools (the browser
override applies to each requested browser; select one engine when overriding).
Build output is in `Web/dist/`. The build pins dependencies, generates BridgeJS
bindings, minimizes the Embedded Swift binary and enforces artifact size limits.
Tests run Blah's operations in Window, DedicatedWorker and SharedWorker under Chromium
and WebKit: identity operations, profile and challenge rules, DC setup, discovery and succession, the legacy cutoff,
recovery, and Blah device links, including native/browser HPKE interoperability
(`tests/device-link-native.json`, and `tests/device-link-browser.json`, which the root
package's `swift test` opens natively). After a wire change, regenerate the native fixture
from the repository root with `BLAH_DEVICE_LINK_GENERATE=1 swift test --filter nativeBrowserFixtures`;
its request is deterministic, matching what the browser makes under the fixed random
draws of `tests/device-link-fixture-crypto.js`. Then rebuild and regenerate the browser
fixture with `BLAH_DEVICE_LINK_GENERATE=1 node test.mjs chromium webkit`. The fixtures use an
ML-DSA-87 identity and fixed P-384 devices. `tests/device-link-native-legacy.json` and
`tests/device-link-browser-legacy.json` are the frozen pair from before X-Wing-only linking
(an Ed25519 identity with P-256 devices), which the root package still opens.
Diem's web tests cover the generic runtime.
The [release workflow](../.github/workflows/web-release.yml) owns CI tool installation,
testing and packaging.
