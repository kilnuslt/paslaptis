import { SIGNATURES } from '@/lib/constants';
import { type StateAddress } from 'libsodium-wrappers-sumo';

export type Binary = ArrayBuffer | Uint8Array;
export type FileKind = keyof typeof SIGNATURES;

type MessageCmd =
  | 'PING'
  | 'INIT_ASYMMETRIC_ENCRYPTION'
  | 'INIT_SYMMETRIC_ENCRYPTION'
  | 'PROCEED_ENCRYPTION'
  | 'PREPARE_FILE_NAME_ENCRYPTION'
  | 'PREPARE_FILE_NAME_DECRYPTION'
  | 'CHECK_FILE'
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
  chunk: Binary;
  last: boolean;
}

interface InitSymmetricEncryptionCmd extends BaseMessage {
  cmd: 'INIT_SYMMETRIC_ENCRYPTION';
  password: string;
  chunk: Binary;
  last: boolean;
}

interface PrepareFileNameDecryptionCmd extends BaseMessage {
  cmd: 'PREPARE_FILE_NAME_DECRYPTION';
  filename: string;
}

interface CheckFileCmd extends BaseMessage {
  cmd: 'CHECK_FILE';
  prefix: Binary;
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
  password: string;
  fileHeader: Binary;
  chunk: Binary;
  last: boolean;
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
  | TestSymmetricDecryptionCmd
  | TestAsymmetricDecryptionCmd
  | InitSymmetricDecryptionCmd
  | InitAsymmetricDecryptionCmd
  | ProceedDecryptionCmd;

export type SwReply =
  | 'ENCRYPTION_FILE_PREPARED'
  | 'INVALID_REMOTE_PUBLIC_KEY'
  | 'ENCRYPTION_FINISHED'
  | 'ENCRYPTION_CONTINUE'
  | 'DECRYPTION_FILE_PREPARED'
  | 'SYMMETRIC_FILE'
  | 'ASYMMETRIC_FILE'
  | 'INVALID_FILE'
  | 'UNSUPPORTED_FILE_VERSION'
  | 'INVALID_PASSWORD'
  | 'WRONG_PASSWORD'
  | 'INVALID_SECRET_KEY'
  | 'WRONG_SECRET_KEY'
  | 'DECRYPTION_TEST_PASSED'
  | 'DECRYPTION_CONTINUE'
  | 'DECRYPTION_FINISHED'
  | 'DECRYPTION_FAILED';

export type Session = {
  controller?: ReadableStreamDefaultController<Uint8Array>;
  filename?: string;
  state?: StateAddress;
};
