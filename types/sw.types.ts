import { DsSignState, DsVerifyState, PullState, PushState } from '@/lib/crypto-secretstream';

export type Binary = ArrayBuffer | Uint8Array;
export type FileKind = 'symmetric' | 'asymmetric';

type MessageCmd =
  | 'PING'
  | 'INIT_ASYMMETRIC_ENCRYPTION'
  | 'INIT_SYMMETRIC_ENCRYPTION'
  | 'PROCEED_ENCRYPTION'
  | 'PREPARE_FILE_NAME_ENCRYPTION'
  | 'PREPARE_FILE_NAME_DECRYPTION'
  | 'CHECK_FILE'
  | 'INIT_SIGNATURE_VERIFICATION'
  | 'PROCEED_SIGNATURE_VERIFICATION'
  | 'TEST_SYMMETRIC_DECRYPTION'
  | 'TEST_ASYMMETRIC_DECRYPTION'
  | 'INIT_SYMMETRIC_DECRYPTION'
  | 'INIT_ASYMMETRIC_DECRYPTION'
  | 'PROCEED_DECRYPTION';

interface BaseMessage {
  cmd: MessageCmd;
}

interface PingCommand extends BaseMessage {
  cmd: 'PING';
}

interface PrepareFileNameEncryptionCmd extends BaseMessage {
  cmd: 'PREPARE_FILE_NAME_ENCRYPTION';
  filename: string;
}

interface ProceedEncryptionCmd extends BaseMessage {
  cmd: 'PROCEED_ENCRYPTION';
  chunk: Binary;
  last: boolean;
}

interface InitAsymmetricEncryptionCmd extends BaseMessage {
  cmd: 'INIT_ASYMMETRIC_ENCRYPTION';
  remotePublicKey: string;
  signingSecretKey?: string;
  chunk: Binary;
  last: boolean;
}

interface InitSymmetricEncryptionCmd extends BaseMessage {
  cmd: 'INIT_SYMMETRIC_ENCRYPTION';
  password: string;
  signingSecretKey?: string;
  chunk: Binary;
  last: boolean;
}

interface PrepareFileNameDecryptionCmd extends BaseMessage {
  cmd: 'PREPARE_FILE_NAME_DECRYPTION';
  filename: string;
  prefix: Binary;
}

interface CheckFileCmd extends BaseMessage {
  cmd: 'CHECK_FILE';
  prefix: Binary;
}

interface InitSignatureVerificationCmd extends BaseMessage {
  cmd: 'INIT_SIGNATURE_VERIFICATION';
  signingPublicKey: string;
  signature: Binary;
  chunk: Binary;
  last: boolean;
}

interface ProceedSignatureVerificationCmd extends BaseMessage {
  cmd: 'PROCEED_SIGNATURE_VERIFICATION';
  chunk: Binary;
  last: boolean;
}

interface SymmetricDecryptionPayload {
  password: string;
  fileHeader: Binary;
  chunk: Binary;
  last: boolean;
}

interface AsymmetricDecryptionPayload {
  secretKey: string;
  fileHeader: Binary;
  chunk: Binary;
  last: boolean;
}

interface TestSymmetricDecryptionCmd extends BaseMessage, SymmetricDecryptionPayload {
  cmd: 'TEST_SYMMETRIC_DECRYPTION';
}

interface TestAsymmetricDecryptionCmd extends BaseMessage, AsymmetricDecryptionPayload {
  cmd: 'TEST_ASYMMETRIC_DECRYPTION';
}

interface InitSymmetricDecryptionCmd extends BaseMessage, SymmetricDecryptionPayload {
  cmd: 'INIT_SYMMETRIC_DECRYPTION';
}

interface InitAsymmetricDecryptionCmd extends BaseMessage, AsymmetricDecryptionPayload {
  cmd: 'INIT_ASYMMETRIC_DECRYPTION';
}

interface ProceedDecryptionCmd extends BaseMessage {
  cmd: 'PROCEED_DECRYPTION';
  chunk: Binary;
  last: boolean;
}

export type SwCommand =
  | PingCommand
  | InitAsymmetricEncryptionCmd
  | InitSymmetricEncryptionCmd
  | ProceedEncryptionCmd
  | PrepareFileNameEncryptionCmd
  | PrepareFileNameDecryptionCmd
  | CheckFileCmd
  | InitSignatureVerificationCmd
  | ProceedSignatureVerificationCmd
  | TestSymmetricDecryptionCmd
  | TestAsymmetricDecryptionCmd
  | InitSymmetricDecryptionCmd
  | InitAsymmetricDecryptionCmd
  | ProceedDecryptionCmd;

export type SwReply =
  | 'FILE_PREPARED_ENCRYPTION'
  | 'INVALID_REMOTE_PUBLIC_KEY'
  | 'INVALID_SIGNING_SECRET_KEY'
  | 'INVALID_SIGNING_PUBLIC_KEY'
  | 'ENCRYPTION_FINISHED'
  | 'ENCRYPTION_CONTINUE'
  | 'FILE_PREPARED_DECRYPTION'
  | 'SYMMETRIC_FILE'
  | 'ASYMMETRIC_FILE'
  | 'SIGNED_SYMMETRIC_FILE'
  | 'SIGNED_ASYMMETRIC_FILE'
  | 'VERIFICATION_CONTINUE'
  | 'SIGNATURE_VERIFIED'
  | 'SIGNATURE_INVALID'
  | 'INVALID_FILE'
  | 'UNSUPPORTED_FILE_VERSION'
  | 'INVALID_PASSWORD'
  | 'WRONG_PASSWORD'
  | 'INVALID_SECRET_KEY'
  | 'WRONG_SECRET_KEY'
  | 'DECRYPTION_TEST_PASSED'
  | 'DECRYPTION_CONTINUE'
  | 'DECRYPTION_FINISHED'
  | 'DECRYPTION_FAILED'
  | 'DOWNLOAD_STREAM_ERROR';

export type Session = {
  controller?: ReadableStreamDefaultController<Uint8Array>;
  filename?: string;
  extension?: string;
  aad?: Uint8Array;
  state?: PushState | PullState;
  dsSignState?: DsSignState;
  dsVerifyState?: DsVerifyState;
  dsSignature?: Uint8Array;
};
