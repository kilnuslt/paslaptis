import { type StateAddress } from 'libsodium-wrappers-sumo';

export type Binary = ArrayBuffer | Uint8Array;

type MessageCmd =
  | 'prepareFileNameEnc'
  | 'prepareFileNameDec'
  | 'checkFile'
  | 'requestTestDecryption'
  | 'requestDecKeyPair'
  | 'requestDecryption'
  | 'decryptFirstChunk'
  | 'decryptRestOfChunks'
  | 'PING'
  | 'INIT_ASYMMETRIC_ENCRYPTION'
  | 'INIT_SYMMETRIC_ENCRYPTION'
  | 'PROCEED_ENCRYPTION';

interface BaseMessage {
  cmd: MessageCmd;
}

interface PrepareFileNameEncCommand extends BaseMessage {
  cmd: 'prepareFileNameEnc';
  fileName: string;
}

interface PrepareFileNameDecCommand extends BaseMessage {
  cmd: 'prepareFileNameDec';
  fileName: string;
}

interface ProceedEncryptionCommand extends BaseMessage {
  cmd: 'PROCEED_ENCRYPTION';
  chunk: Binary;
  last: boolean;
}

interface CheckFileCommand extends BaseMessage {
  cmd: 'checkFile';
  signature: Binary;
  legacy: Binary;
}

interface RequestTestDecryptionCommand extends BaseMessage {
  cmd: 'requestTestDecryption';
  password: string;
  signature: Binary;
  salt: Binary;
  header: Binary;
  decFileBuff: Binary;
}

interface RequestDecKeyPairCommand extends BaseMessage {
  cmd: 'requestDecKeyPair';
  privateKey: string;
  publicKey: string;
  header: Binary;
  decFileBuff: Binary;
  mode: string;
}

interface RequestDecryptionCommand extends BaseMessage {
  cmd: 'requestDecryption';
  password: string;
  signature: Binary;
  salt: Binary;
  header: Binary;
}

interface DecryptFirstChunkCommand extends BaseMessage {
  cmd: 'decryptFirstChunk';
  chunk: Binary;
  last: boolean;
}

interface DecryptRestOfChunksCommand extends BaseMessage {
  cmd: 'decryptRestOfChunks';
  chunk: Binary;
  last: boolean;
}

interface PingCommand extends BaseMessage {
  cmd: 'PING';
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

export type SwCommand =
  | PingCommand
  | InitAsymmetricEncryptionCmd
  | InitSymmetricEncryptionCmd
  | ProceedEncryptionCommand
  | PrepareFileNameEncCommand
  | PrepareFileNameDecCommand
  | CheckFileCommand
  | RequestTestDecryptionCommand
  | RequestDecKeyPairCommand
  | RequestDecryptionCommand
  | DecryptFirstChunkCommand
  | DecryptRestOfChunksCommand;

export type SwReply =
  | 'INVALID_REMOTE_PUBLIC_KEY'
  | 'filePreparedEnc'
  | 'filePreparedDec'
  | 'wrongKeyPair'
  | 'wrongSecretKey'
  | 'wrongPublicKey'
  | 'goodKeyPair'
  | 'keyPairReady'
  | 'wrongKeyInput'
  | 'ENCRYPTION_FINISHED'
  | 'ENCRYPTION_CONTINUE'
  | 'streamReady'
  | 'keysGenerated'
  | 'secretKeyEncryption'
  | 'publicKeyEncryption'
  | 'oldVersion'
  | 'badFile'
  | 'wrongDecKeyPair'
  | 'wrongDecPrivateKey'
  | 'wrongDecPublicKey'
  | 'readyToDecrypt'
  | 'wrongDecKeys'
  | 'decKeyPairGenerated'
  | 'wrongDecKeyInput'
  | 'wrongPassword'
  | 'decKeysGenerated'
  | 'decryptionFinished'
  | 'continueDecryption';

export type Session = {
  controller?: ReadableStreamDefaultController<Uint8Array>;
  fileName?: string;
  state?: StateAddress;
};
