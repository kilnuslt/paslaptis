'use client';

import { Dispatch, SetStateAction, useState } from 'react';
import { InfoIcon, RefreshCwIcon, XIcon } from 'lucide-react';
import { MotionConfig } from 'motion/react';
import { generateAsymmetricKeys, generateSigningKeys } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { formatKeyToPem, PEM_MIME_TYPE, startFileDownload } from '@/lib/utils';
import { CopyableKeyField, FieldGroup } from './ui/field';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';

type KeyPairMode = 'encryption' | 'signing';

export default function SharedKeyPairGeneration({
  open,
  setOpen,
  mode = 'encryption',
}: {
  open: boolean;
  setOpen: Dispatch<SetStateAction<boolean>>;
  mode?: KeyPairMode;
}) {
  const setPublicKey = useEncryptionStore((s) => s.setPublicKey);
  const setSigningSecretKey = useEncryptionStore((s) => s.setSigningSecretKey);
  const [generatedPublicKey, setGeneratedPublicKey] = useState('');
  const [generatedPrivateKey, setGeneratedPrivateKey] = useState('');

  const isSigning = mode === 'signing';
  const publicInputId = isSigning ? 'generatedSigningPublicKey' : 'generatedPublicKey';
  const privateInputId = isSigning ? 'generatedSigningPrivateKey' : 'generatedPrivateKey';

  async function generateKeys() {
    try {
      const generated = isSigning ? generateSigningKeys() : generateAsymmetricKeys();

      if (isSigning) {
        setSigningSecretKey(generated.secretKey);
      } else {
        setPublicKey(generated.publicKey);
      }
      setGeneratedPublicKey(generated.publicKey);
      setGeneratedPrivateKey(generated.secretKey);
    } catch {}
  }

  return (
    <Card className="gap-md" aria-hidden={!open} hidden={!open}>
      <CardHeader>
        <div className="flex items-center gap-xs">
          <InfoIcon className="size-4" aria-hidden="true" />
          <CardTitle>
            {isSigning ? 'Signing key pair generation' : 'Public/private key pair generation'}
          </CardTitle>
        </div>
        <CardDescription>
          {isSigning
            ? 'Keep the private signing key secret. Share the public signing key with recipients to verify your signature.'
            : 'If you generate for a third-party recipient, share the keys through a secure channel.'}
        </CardDescription>
        <CardAction>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={isSigning ? 'Close signing key generation' : 'Close'}
            onClick={() => setOpen(false)}
          >
            <XIcon aria-hidden="true" />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="gap-4 p-0">
        <MotionConfig reducedMotion="user">
          <FieldGroup className="gap-4">
            <CopyableKeyField
              id={publicInputId}
              label={isSigning ? 'Signing public key' : 'Public key'}
              value={generatedPublicKey}
              downloadLabel={isSigning ? 'Download signing public key' : 'Download public key'}
              onDownload={() =>
                startFileDownload(
                  formatKeyToPem(generatedPublicKey, isSigning ? 'signingPublic' : 'public'),
                  isSigning ? 'signing-key.public.pem' : 'key.public.pem',
                  PEM_MIME_TYPE,
                )
              }
            />

            <CopyableKeyField
              id={privateInputId}
              label={isSigning ? 'Signing private key' : 'Private key'}
              value={generatedPrivateKey}
              downloadLabel={isSigning ? 'Download signing private key' : 'Download private key'}
              onDownload={() =>
                startFileDownload(
                  formatKeyToPem(generatedPrivateKey, isSigning ? 'signingPrivate' : 'private'),
                  isSigning ? 'signing-key.private.pem' : 'key.private.pem',
                  PEM_MIME_TYPE,
                )
              }
            />
          </FieldGroup>
        </MotionConfig>
        <div className="flex justify-center">
          <Button
            type="button"
            variant="outline"
            className="keyPairGenerateBtn w-full"
            pendingAnnouncement="Generating key pair"
            onClick={() => generateKeys()}
          >
            {generatedPrivateKey ? <RefreshCwIcon aria-hidden="true" /> : null}
            {isSigning
              ? generatedPrivateKey
                ? 'Generate another signing pair'
                : 'Generate signing key pair'
              : generatedPrivateKey
                ? 'Generate another pair'
                : 'Generate key pair'}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
