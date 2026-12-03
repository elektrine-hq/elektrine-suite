export type Base64String = string;
export type Hex32String = string;
export type Hex64String = string;
export type UuidString = string;
export type KeyEpochNumber = number;
export type CustodyMode = "Mode0" | "Mode1";
export type SearchScope = "all" | "mail" | "chat" | "engram" | "soma" | "ap";
export type VoucherPurpose = "maid_vpn_exit" | "outbound_smtp_quota";

export type EnclaveErrorCode =
  | "EnclaveLocked"
  | "AlreadyUnlocked"
  | "AutoLockTimeout"
  | "InvalidPayload"
  | "InvalidJson"
  | "UnknownCommand"
  | "EntropyUnavailable"
  | "InvalidKeyEpoch"
  | "InvalidCustodyMode"
  | "InvalidRecoverySeedWordCount"
  | "KmsCustodyForbiddenInSovereignMode"
  | "MissingRecoveryWrapForSovereignMode"
  | "MissingKmsWrapInStandardMode"
  | "KeyWrapFailed"
  | "KeyUnwrapFailed"
  | "Argon2DerivationFailed"
  | "InvalidPublicKeyBundle"
  | "PubkeyMerkleSignatureInvalid"
  | "LowOrderSharedSecret"
  | "PayloadTooLarge"
  | "MalformedEnvelope"
  | "EpochMismatch"
  | "UnsupportedSuite"
  | "AeadSealFailed"
  | "AeadOpenFailed"
  | "InvalidCanonicalEmail"
  | "InvalidPublicHandle"
  | "ReservedRouteCollision"
  | "BurnerAliasEncodingFailed"
  | "BurnerAliasInvalidToken"
  | "BurnerAliasRevoked"
  | "BlindSignatureMathError"
  | "PrivacyPassVerificationFailed"
  | "VoucherEpochMismatch"
  | "VoucherPurposeMismatch"
  | "BlindingStateNotFound"
  | "InternalError";

export interface PrivacyPassChallenge {
  epoch_id: number;
  purpose: number;
  token_nonce: Hex32String;
}

export interface UnblindedPrivacyPassVoucher {
  challenge: PrivacyPassChallenge;
  msg_randomizer: Hex32String;
  signature: Base64String;
  replay_nullifier_sha256: Hex32String;
}

export interface FrankingStamp {
  payload_blake3: Hex32String;
  server_hmac_sha256: Hex32String;
}

export interface PreparedOmnibarQuery {
  sql: string;
  fts_match_expr: string;
  scope_param: string | null;
  limit: number;
}

export interface EnclaveRpcRequest<T = unknown> {
  id: string;
  cmd: string;
  payload: T;
}

export interface EnclaveRpcResponse<T = unknown> {
  id: string;
  ok: boolean;
  data?: T;
  error?: string;
  code?: EnclaveErrorCode;
}

export interface StatusPayload {}
export interface StatusData {
  locked: boolean;
  account_uuid?: UuidString;
  custody?: CustodyMode;
  active_epoch?: KeyEpochNumber;
  uptime_ms?: number;
  auto_lock_timeout_ms?: number;
  current_time_ms: number;
}

export interface LockPayload {}
export interface LockData {
  status: "locked";
}

export interface UnlockRawPayload {
  mvk_b64?: Base64String | Hex32String;
  mvk?: Base64String | Hex32String;
  account_uuid?: UuidString;
  epoch?: KeyEpochNumber;
}
export interface UnlockData {
  status: "unlocked";
  custody: CustodyMode;
  active_epoch: KeyEpochNumber;
}

export interface GetPublicBundlePayload {
  epoch?: KeyEpochNumber;
}
export interface GetPublicBundleData {
  epoch: KeyEpochNumber;
  public_bundle: Base64String;
  fingerprint_blake3: Hex32String;
}

export interface SealHeaderHybridPayload {
  recipient_bundle: Base64String;
  plaintext: Base64String | string;
  aad?: Base64String | string;
}
export interface SealHeaderHybridData {
  blob: Base64String;
  len: 2048;
}

export interface UnsealHeaderHybridPayload {
  blob: Base64String;
  aad?: Base64String | string;
}
export interface UnsealData {
  plaintext: Base64String | string;
  plaintext_encoding?: "utf8" | "base64";
}

export interface SealBodyHybridPayload {
  recipient_bundle: Base64String;
  plaintext: Base64String | string;
  aad?: Base64String | string;
}
export interface SealBodyHybridData {
  blob: Base64String;
  len: 65536;
}

export interface UnsealBodyHybridPayload {
  blob: Base64String;
  aad?: Base64String | string;
}

export interface SealChatHybridPayload {
  recipient_bundle: Base64String;
  plaintext: Base64String | string;
  aad?: Base64String | string;
}
export interface SealChatHybridData {
  frame: Base64String;
  len: 4096;
}

export interface UnsealChatHybridPayload {
  frame: Base64String;
  aad?: Base64String | string;
}

export interface ImportMailboxHybridKeyPayload {
  epoch: KeyEpochNumber;
  account_id?: string;
  account_uuid?: UuidString;
  mailbox_id?: string;
  x25519_priv?: Base64String | Hex32String;
  x25519_sk?: Base64String | Hex32String;
  mlkem_dk?: Base64String;
  mlkem768_sk?: Base64String;
}
export interface ImportMailboxHybridKeyData {
  imported: true;
  epoch: KeyEpochNumber;
}

export interface UnsealMailboxHybridPayload {
  blob: Base64String;
  kind?: "preview" | "message" | "attachment" | string;
  x25519_priv?: Base64String | Hex32String;
  x25519_sk?: Base64String | Hex32String;
  mlkem_dk?: Base64String;
  mlkem768_sk?: Base64String;
}

export interface SealCasChunkPayload {
  epoch: KeyEpochNumber;
  cas_master_seed: Hex32String | Base64String;
  account_uuid: UuidString;
  chunk_id: UuidString;
  chunk_index: number;
  plaintext: Base64String;
}
export interface SealCasChunkData {
  chunk: Base64String;
  len: 1048576;
  ciphertext_blake3: Hex32String;
}

export interface UnsealCasChunkPayload {
  cas_master_seed: Hex32String | Base64String;
  account_uuid: UuidString;
  chunk_id: UuidString;
  chunk_index: number;
  chunk: Base64String;
}

export interface BuildFts5QueryPayload {
  query: string;
  scope: SearchScope;
  limit?: number;
}
export type BuildFts5QueryData = PreparedOmnibarQuery;

export interface BlindVoucherPayload {
  issuer_pk_der: Base64String;
  epoch_id: number;
  purpose: VoucherPurpose;
}
export interface BlindVoucherData {
  blinded_msg: Base64String;
  challenge: PrivacyPassChallenge;
  blinding_state_id: string;
}

export interface UnblindVoucherPayload {
  issuer_pk_der: Base64String;
  blind_sig: Base64String;
  blinding_state_id: string;
}
export type UnblindVoucherData = UnblindedPrivacyPassVoucher;

export interface VerifyFrankingPayload {
  server_hmac_key?: Hex32String;
  sender_origin_hash?: Hex32String;
  reported_payload: Base64String | { base64: Base64String } | { utf8: string } | string;
  stamp: FrankingStamp;
}
export interface VerifyFrankingData {
  valid: boolean;
  commitment_valid: boolean;
  hmac_verified: boolean;
  payload_blake3: Hex32String;
}

export interface OpenMlsMemberInfo {
  device_id: string;
  signature_pk_b64: Base64String;
}

export interface OpenMlsIdentityOutput {
  protocol: string;
  ciphersuite: string;
  device_id: string;
  signature_pk_b64: Base64String;
  key_package_b64: Base64String;
  state_b64: Base64String;
}

export interface OpenMlsCommitOutput {
  protocol: string;
  ciphersuite: string;
  group_id: string;
  epoch: number;
  commit_b64?: Base64String;
  welcome_b64?: Base64String;
  export_app_key_b64: Base64String;
  export_epoch_secret_b64: Base64String;
  member_device_ids: string[];
  members: OpenMlsMemberInfo[];
  state_b64: Base64String;
}

export interface OpenMlsStagedCommitOutput {
  protocol: string;
  ciphersuite: string;
  group_id: string;
  epoch: number;
  pending: boolean;
  commit_b64: Base64String;
  welcome_b64?: Base64String;
  member_device_ids: string[];
  members: OpenMlsMemberInfo[];
  state_b64: Base64String;
}

export interface OpenMlsClearPendingOutput {
  protocol: string;
  group_id: string;
  epoch: number;
  cleared: boolean;
  state_b64: Base64String;
}

export interface OpenMlsProcessedOutput {
  protocol: string;
  kind: string;
  group_id: string;
  epoch: number;
  export_app_key_b64?: Base64String;
  export_epoch_secret_b64?: Base64String;
  plaintext_b64?: Base64String;
  sender_device_id?: string;
  sender_signature_pk_b64?: Base64String;
  member_device_ids: string[];
  members: OpenMlsMemberInfo[];
  state_b64: Base64String;
}

export type EnclaveCommandRequest =
  | { id: string; cmd: "status"; payload: StatusPayload }
  | { id: string; cmd: "lock"; payload: LockPayload }
  | { id: string; cmd: "unlock_raw"; payload: UnlockRawPayload }
  | { id: string; cmd: "get_public_bundle"; payload: GetPublicBundlePayload }
  | { id: string; cmd: "seal_header_hybrid"; payload: SealHeaderHybridPayload }
  | { id: string; cmd: "unseal_header_hybrid"; payload: UnsealHeaderHybridPayload }
  | { id: string; cmd: "seal_body_hybrid"; payload: SealBodyHybridPayload }
  | { id: string; cmd: "unseal_body_hybrid"; payload: UnsealBodyHybridPayload }
  | { id: string; cmd: "seal_chat_hybrid"; payload: SealChatHybridPayload }
  | { id: string; cmd: "unseal_chat_hybrid"; payload: UnsealChatHybridPayload }
  | { id: string; cmd: "import_mailbox_hybrid_key"; payload: ImportMailboxHybridKeyPayload }
  | { id: string; cmd: "unseal_mailbox_hybrid"; payload: UnsealMailboxHybridPayload }
  | { id: string; cmd: "seal_cas_chunk"; payload: SealCasChunkPayload }
  | { id: string; cmd: "unseal_cas_chunk"; payload: UnsealCasChunkPayload }
  | { id: string; cmd: "build_fts5_query"; payload: BuildFts5QueryPayload }
  | { id: string; cmd: "blind_voucher"; payload: BlindVoucherPayload }
  | { id: string; cmd: "unblind_voucher"; payload: UnblindVoucherPayload }
  | { id: string; cmd: "verify_franking"; payload: VerifyFrankingPayload };

export type EnclaveCommandResponse =
  | EnclaveRpcResponse<StatusData>
  | EnclaveRpcResponse<LockData>
  | EnclaveRpcResponse<UnlockData>
  | EnclaveRpcResponse<GetPublicBundleData>
  | EnclaveRpcResponse<SealHeaderHybridData>
  | EnclaveRpcResponse<UnsealData>
  | EnclaveRpcResponse<SealBodyHybridData>
  | EnclaveRpcResponse<SealChatHybridData>
  | EnclaveRpcResponse<ImportMailboxHybridKeyData>
  | EnclaveRpcResponse<SealCasChunkData>
  | EnclaveRpcResponse<BuildFts5QueryData>
  | EnclaveRpcResponse<BlindVoucherData>
  | EnclaveRpcResponse<UnblindVoucherData>
  | EnclaveRpcResponse<VerifyFrankingData>;

export type EnclaveEventType =
  | "lock"
  | "unlock"
  | "auto_lock_tickle"
  | "custody_upgraded";

export interface EnclaveEvent<T = unknown> {
  type: EnclaveEventType;
  timestamp_ms: number;
  payload?: T;
}

export function init_enclave(): void;
export function dispatch_enclave_rpc_wasm(request_json: string): string;
export function seal_cas_chunk_binary_wasm(
  epoch: number,
  cas_master_seed: Uint8Array,
  account_uuid: Uint8Array,
  chunk_id: Uint8Array,
  chunk_index: number,
  plaintext: Uint8Array,
): Uint8Array;
export function unseal_cas_chunk_binary_wasm(
  cas_master_seed: Uint8Array,
  account_uuid: Uint8Array,
  chunk_id: Uint8Array,
  chunk_index: number,
  chunk_bytes: Uint8Array,
): Uint8Array;
export function seal_mailbox_hybrid_v4_binary_wasm(
  epoch: number,
  x25519_pk: Uint8Array,
  mlkem768_ek: Uint8Array,
  kind: string,
  floor: number,
  plaintext: Uint8Array,
): Uint8Array;
export function unseal_mailbox_hybrid_v4_binary_wasm(
  x25519_sk: Uint8Array,
  mlkem768_sk: Uint8Array,
  blob: Uint8Array,
  kind: string,
): Uint8Array;

export interface IEnclaveClient {
  status(): Promise<StatusData>;
  lock(): Promise<LockData>;
  unlockRaw(payload: UnlockRawPayload): Promise<UnlockData>;
  getPublicBundle(epoch?: KeyEpochNumber): Promise<GetPublicBundleData>;
  sealHeaderHybrid(payload: SealHeaderHybridPayload): Promise<SealHeaderHybridData>;
  unsealHeaderHybrid(payload: UnsealHeaderHybridPayload): Promise<UnsealData>;
  sealBodyHybrid(payload: SealBodyHybridPayload): Promise<SealBodyHybridData>;
  unsealBodyHybrid(payload: UnsealBodyHybridPayload): Promise<UnsealData>;
  sealChatHybrid(payload: SealChatHybridPayload): Promise<SealChatHybridData>;
  unsealChatHybrid(payload: UnsealChatHybridPayload): Promise<UnsealData>;
  importMailboxHybridKey(payload: ImportMailboxHybridKeyPayload): Promise<ImportMailboxHybridKeyData>;
  unsealMailboxHybrid(payload: UnsealMailboxHybridPayload): Promise<UnsealData>;
  sealCasChunk(payload: SealCasChunkPayload): Promise<SealCasChunkData>;
  unsealCasChunk(payload: UnsealCasChunkPayload): Promise<UnsealData>;
  buildFts5Query(query: string, scope?: SearchScope, limit?: number): Promise<BuildFts5QueryData>;
  blindVoucher(payload: BlindVoucherPayload): Promise<BlindVoucherData>;
  unblindVoucher(payload: UnblindVoucherPayload): Promise<UnblindVoucherData>;
  verifyFranking(payload: VerifyFrankingPayload): Promise<VerifyFrankingData>;
}
