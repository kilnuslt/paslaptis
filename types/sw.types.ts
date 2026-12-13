import { type StateAddress } from 'libsodium-wrappers';

export type Binary = ArrayBuffer | Uint8Array;

type MessageCmd =
  | 'prepareFileNameEnc'
  | 'prepareFileNameDec'
  | 'requestEncryption'
  | 'requestEncKeyPair'
  | 'asymmetricEncryptFirstChunk'
  | 'encryptFirstChunk'
  | 'encryptRestOfChunks'
  | 'checkFile'
  | 'requestTestDecryption'
  | 'requestDecKeyPair'
  | 'requestDecryption'
  | 'decryptFirstChunk'
  | 'decryptRestOfChunks'
  | 'pingSW';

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

interface RequestEncryptionCommand extends BaseMessage {
  cmd: 'requestEncryption';
  password: string;
}

interface RequestEncKeyPairCommand extends BaseMessage {
  cmd: 'requestEncKeyPair';
  privateKey: string;
  publicKey: string;
  mode: string;
}

interface AsymmetricEncryptFirstChunkCommand extends BaseMessage {
  cmd: 'asymmetricEncryptFirstChunk';
  chunk: Binary;
  last: boolean;
}

interface EncryptFirstChunkCommand extends BaseMessage {
  cmd: 'encryptFirstChunk';
  chunk: Binary;
  last: boolean;
}

interface EncryptRestOfChunksCommand extends BaseMessage {
  cmd: 'encryptRestOfChunks';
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

interface PingSwCommand extends BaseMessage {
  cmd: 'pingSW';
}

export type WorkerCommand =
  | PrepareFileNameEncCommand
  | PrepareFileNameDecCommand
  | RequestEncryptionCommand
  | RequestEncKeyPairCommand
  | AsymmetricEncryptFirstChunkCommand
  | EncryptFirstChunkCommand
  | EncryptRestOfChunksCommand
  | CheckFileCommand
  | RequestTestDecryptionCommand
  | RequestDecKeyPairCommand
  | RequestDecryptionCommand
  | DecryptFirstChunkCommand
  | DecryptRestOfChunksCommand
  | PingSwCommand;

export type Reply =
  | 'filePreparedEnc'
  | 'filePreparedDec'
  | 'wrongKeyPair'
  | 'wrongPrivateKey'
  | 'wrongPublicKey'
  | 'goodKeyPair'
  | 'keyPairReady'
  | 'wrongKeyInput'
  | 'encryptionFinished'
  | 'continueEncryption'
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

export type KeyReplies = {
  pair: Reply;
  privateKey: Reply;
  publicKey: Reply;
};

export type Session = {
  controller?: ReadableStreamDefaultController<Uint8Array>;
  fileName?: string;
  key?: Uint8Array;
  state?: StateAddress;
  header?: Uint8Array;
  salt?: Uint8Array;
  encRx?: Uint8Array;
  encTx?: Uint8Array;
  decRx?: Uint8Array;
  decTx?: Uint8Array;
};
