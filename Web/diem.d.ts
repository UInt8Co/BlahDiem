// Blah's runtime: Diem's web client (diem-web.d.ts, from the pinned diem checkout) plus
// Blah's operations. Generic declarations are Diem's; see its Web/README.md.
import type {IdentityRequest, IdentityResult as BridgeIdentityResult, DCSetupRequest, DCSetupResult, DCDiscoveryResult, DCEndpointInfo, ChallengeInfo} from './bridge-js';
import type {CryptoBackend, DeviceKey, DeviceLink, DeviceLinkOpened as BaseDeviceLinkOpened,
  Hosting, Seeds, IdentitySuccessionInfo} from './diem-web';
export type {IdentityRequest, DeviceInfo, DCSetupRequest, DCSetupResult, DCDiscoveryResult, DCEndpointInfo, ChallengeInfo} from './bridge-js';
export type {CryptoBackend, DeviceKey, SeedIdentity, DeviceLinkSession, DeviceLinkInspection,
  HostingHTTPRequest, HostingHTTPResponse, HostingTransport, HostingPuzzle, HostingSolver,
  HostingTarget, HostingPolicy, HostingNamesPolicy, HostingPlanName, HostingPublished,
  HostingProblemError, HostingClientError, IdentitySuccessionInfo, SoftwareSigner} from './diem-web';

/** The message of the `Error` a Blah operation rejects with: a BlahError case name, else
 * Diem's code (such as `invalidSignature` or `identityMismatch`). `legacyAlgorithm`: from
 * `legacyCutoff`, a fresh proof or an authority (a DC being adopted) uses an Ed25519 or
 * P-256 key. */
export type BlahErrorCode = 'invalidProfile' | 'invalidName' | 'wrongHome' | 'invalidChallenge'
  | 'challengeExpired' | 'wrongNamespace' | 'invalidDeviceLink' | 'legacyAlgorithm';

/** The runtime normalizes omitted optional values and typed byte arrays before BridgeJS. */
type OptionalIdentityField = 'dc' | 'dcDomain' | 'generation' | 'profile'
  | 'account' | 'device' | 'challenge' | 'query' | 'keyID' | 'sessionID' | 'expiresAt'
  | 'challengeKind' | 'approvedChallenge' | 'domains' | 'fields' | 'actorProfile' | 'dcProfile'
  | 'application' | 'recommendedTraits' | 'profileLifetime' | 'deviceLifetime';
type InputValue<T> = T extends number[] ? number[] | Uint8Array : T;
type IdentityInputFields = {[K in keyof IdentityRequest]: K extends 'application'
  ? ApplicationInput | null : InputValue<IdentityRequest[K]>};
export type IdentityInput = Omit<IdentityInputFields, OptionalIdentityField>
  & Partial<{[K in OptionalIdentityField]: IdentityInputFields[K] | undefined}>;
export type IdentityResult = Omit<BridgeIdentityResult, 'application' | 'recommendedTraits'> & {
  /** Decoded content; non-null exactly when the operated profile is an `application`. */
  application: ApplicationInfo | null;
  /** Recommended bot trait slugs; non-null exactly when the operated profile is a `bot`. */
  recommendedTraits: string[] | null;
};

/** Verified public facts. All integers are exact decimal strings; IDs are lowercase hex. */
export interface ProfileInfo {
  id: string;
  kind: 'user' | 'channel' | 'community' | 'bot' | 'stickerSet' | 'dc' | 'application';
  generation: string;
  revision: string;
  notBefore: string;
  expiresAt: string;
  /** True when now < notBefore or now >= expiresAt. Signatures still verify. */
  lapsed: boolean;
  domains: string[];
  home: {dc: string; account: string | null; epoch: string} | null;
  /** Decoded content; non-null exactly when `kind` is 'application'. */
  application: ApplicationInfo | null;
  /** Recommended bot trait slugs; non-null exactly when `kind` is 'bot'. */
  recommendedTraits: string[] | null;
  /** The identity key's Diem encoding: pass it to `seeds.identity` or `seeds.succession`. */
  identityKey: number[];
}
/** An application's decoded profile content. IDs are lowercase hex; versions are exact
 * decimal strings, strictly increasing boundaries. `null` versions enable every version;
 * an empty list enables none. Ranges alternate enabled/disabled, starting enabled. */
export interface ApplicationInfo {
  name: string;
  downloadURL: string | null;
  /** The application's bot identity and its home DC's identity. */
  bot: {id: string; dc: string} | null;
  oauth: {
    publicClient: boolean;
    redirectURIs: string[];
    /** `publicKey` is raw: SEC1 P-384 (97 bytes) for ES384; Ed25519 (32 bytes) and SEC1
     * P-256 (65 bytes) only in profiles published before ES384 (new content refuses them). */
    clientKeys: {keyID: string; algorithm: 'ES384' | 'EdDSA' | 'ES256'; publicKey: number[]}[];
  } | null;
  push: {
    credentialsURL: string;
    apns: {topic: string; productionURL: string; sandboxURL: string} | null;
    /** `vapidPublicKey` is a 65-byte SEC1 P-256 key. */
    webPush: {proxyURL: string; vapidPublicKey: number[]} | null;
  } | null;
  versions: string[] | null;
  /** What user sessions of the application may do with its attributes on peers; `null` (also
   * for a code this build does not know) is no access. */
  attributeAccess: 'read' | 'readWrite' | null;
}
/** Application content passed to `identityOperation` for `kind: 'application'` on `create`
 * or `update`. `ApplicationInfo` values returned by `verifyProfile` or `identityOperation`
 * are directly assignable. */
export interface ApplicationInput {
  name: string;
  downloadURL?: string | null;
  bot?: {id: string; dc: string} | null;
  oauth?: {
    publicClient: boolean;
    redirectURIs: string[];
    /** New content accepts only `ES384` (97-byte SEC1 P-384). */
    clientKeys?: {keyID: string; algorithm: 'ES384' | 'EdDSA' | 'ES256'; publicKey: number[] | Uint8Array}[];
  } | null;
  push?: {
    credentialsURL: string;
    apns?: {topic: string; productionURL: string; sandboxURL: string} | null;
    webPush?: {proxyURL: string; vapidPublicKey: number[] | Uint8Array} | null;
  } | null;
  versions?: string[] | null;
  /** Omitted or `null`: user sessions have no access to the application's attributes. */
  attributeAccess?: 'read' | 'readWrite' | null;
}
/** The public MTProto `api_id` (a safe integer at least 0x40000000) and 32-hex `api_hash`. */
export interface ApplicationWirePair {apiID: number; apiHash: string}

export type DCSetupInput = Omit<DCSetupRequest, 'data' | 'profile' | 'profileLifetime' | 'deviceLifetime' | 'removeDevices' | 'succession' | 'mediaEndpoints'> & {
  /** Canonical CBOR of the DC's profile fields: `{9: [domains], "com.blahim": {0: 5,
   * 2: endpoints, 3: BIDCOM endpoints, 4: transport key, 5: namespace generation,
   * 7: media endpoints}}`, key 7 only when there are any. */
  data: Uint8Array | number[];
  profile?: Uint8Array | number[] | null;
  seed: Uint8Array;
  device: DeviceKey;
  profileLifetime?: number;
  deviceLifetime?: number;
  /** IDs to prune after enrolling the fresh setup device. */
  removeDevices?: (Uint8Array | number[])[];
  /** With `profile`: return the successor DC's first profile, the seed's ML-DSA-87 identity
   * with the `seeds.succession` record at key 6, instead of renewing. */
  succeed?: boolean;
  /** Extra MTProto endpoints for file traffic only (key 7): at most 8, distinct, never a
   * replacement for `data`'s endpoints. A list replaces `data`'s key 7, and `[]` removes the
   * media endpoints. When omitted or null, the result lists `data`'s, or else the ones
   * `profile` already lists, also with `succeed`. */
  mediaEndpoints?: DCMediaEndpointInput[] | null;
};
/** A `DCEndpointInfo` as input, where a TCP endpoint may omit its null `path`. */
export type DCMediaEndpointInput = Omit<DCEndpointInfo, 'path'> & {path?: string | null};

/** A Blah device link's joining side: a user profile homed at the expected DC. */
export interface DeviceLinkOpened extends BaseDeviceLinkOpened {
  /** Blah's opaque metadata, present only with a transferred seed. */
  metadata?: Uint8Array;
}
export interface DeviceLinkApproval {
  code: string;
  request: Uint8Array | number[];
  profile: Uint8Array | number[];
  domain: string;
  seed?: Uint8Array;
  /** At most 16 KiB, only with seed transfer; opaque application bytes. */
  metadata?: Uint8Array | number[];
}

export interface DiemClient {
  /** Diem's LegacyCutoff.time: 2027-01-01T00:00:00Z in Unix seconds. From then on Blah
   * refuses fresh proofs, DC authorities and successions from Ed25519 and P-256 keys
   * (`legacyAlgorithm`); stored profiles still verify. */
  legacyCutoff: 1798761600;
  seeds: Seeds;
  verify: CryptoBackend['verify'];
  /** Diem's: verifies a succession record's two signatures, nothing about whom it binds. */
  verifyIdentitySuccession(encoding: number[] | Uint8Array, crypto: Pick<CryptoBackend, 'verify'>): Promise<IdentitySuccessionInfo>;
  deviceKeys: {generate(): Promise<DeviceKey>};
  hosting: Hosting;
  /** `open(session, response, expectedDC)`: expectedDC is the connected DC's 32-byte identity. */
  deviceLink: DeviceLink<[response: Uint8Array | number[], expectedDC: Uint8Array | number[]],
    DeviceLinkOpened, DeviceLinkApproval>;
  /** create/enroll/inspect/renew/update/account/home/domains/addDevice/removeDevice/prove/succeed/repoint.
   * For `kind: 'application'`, `dc`, `dcDomain` and `generation` may be omitted (and
   * `profile` on `create`). `create` and `update` take `application` (optionally with
   * `domains`) or raw canonical `ProfileFields` bytes in `fields` (never both, and
   * `fields` cannot be combined with `domains`); `update` works with a device signer alone.
   * `renew`, `enroll`, `addDevice` and `removeDevice` preserve stored fields verbatim;
   * `account`, `home`, `repoint` and `prove` reject with `wrongHome`; `succeed` rejects
   * with `invalidProfile`.
   * succeed signs the successor's first profile (crypto holds the ML-DSA-87 successor) from
   * the predecessor's `profile`, homed at `dc`. prove takes the connected DC's `dcProfile`
   * to answer it from a home naming its predecessor, before `legacyCutoff`.
   * repoint follows the home DC's re-key: from the successor `dcProfile` fetched at
   * `dcDomain`, verified to succeed the home's DC ID (as `verifyDCProfile` with that ID
   * pinned), it signs an ordinary revision whose home names `dc`, the successor ID, at the
   * same epoch and account (not a move, unlike `home`). Needs no identity seed.
   * enroll derives authority from the identity signer and certifies a fresh device.
   * create publishes the canonical `ProfileFields` encoding in `fields` when given (same
   * shape as `dcSetup`'s `data`), instead of a new epoch-1 home at `dc` for hosted kinds. */
  identityOperation(input: IdentityInput, crypto: CryptoBackend): Promise<IdentityResult>;
  dcSetup(input: DCSetupInput): Promise<DCSetupResult>;
  /** `pinned` is the DC identity ID (lowercase hex) the caller pinned; the result's `pin`
   * is the ID to pin next, the successor's after a followed succession. `mediaEndpoints` are for
   * file traffic only, empty when the DC lists none; `endpoints` serve every request. */
  verifyDCProfile(domain: string, encoding: number[] | Uint8Array, now: number, crypto: Pick<CryptoBackend, 'verify'>,
    pinned?: string | null): Promise<DCDiscoveryResult>;
  /** Verifies stored public profiles, including lapsed ones, without domain binding.
   * Callers own identity pinning and persistent generation/revision floors. */
  verifyProfile(encoding: number[] | Uint8Array, now: number, crypto: Pick<CryptoBackend, 'verify'>): Promise<ProfileInfo>;
  /** Derives the wire pair from a verified `application` ProfileInfo, or from an application
   * identity ID (lowercase hex, e.g. one already pinned). Other kinds and malformed IDs throw
   * TypeError. A bare ID is not checked to be an application; verify its profile first. */
  applicationWirePair(source: ProfileInfo | string): ApplicationWirePair;
  inspectChallenge(kind: string, encoding: number[] | Uint8Array): ChallengeInfo;
}
export function createDiem(wasmURL?: string | URL): Promise<DiemClient>;
