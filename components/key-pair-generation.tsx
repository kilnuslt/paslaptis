'use client';

import { Dispatch, SetStateAction, useState } from 'react';
import { DownloadIcon, InfoIcon, RefreshCwIcon, XIcon } from 'lucide-react';
import { generateAsymmetricKeys } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { formatKeyToPem, PEM_MIME_TYPE } from '@/lib/utils';
import { startFileDownload } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
  InputGroupTooltipButton,
} from '@/components/ui/input-group';

export function KeyPairGeneration({
  open,
  setOpen,
}: {
  open: boolean;
  setOpen: Dispatch<SetStateAction<boolean>>;
}) {
  const setPublicKey = useEncryptionStore((s) => s.setPublicKey);
  const [generatedPublicKey, setGeneratedPublicKey] = useState('');
  const [generatedPrivateKey, setGeneratedPrivateKey] = useState('');

  async function generateKeys() {
    try {
      const generated = generateAsymmetricKeys();

      setPublicKey(generated.publicKey);
      setGeneratedPublicKey(generated.publicKey);
      setGeneratedPrivateKey(generated.secretKey);
    } catch {}
  }

  return (
    <Card className="gap-md" aria-hidden={!open} hidden={!open}>
      <CardHeader>
        <div className="flex items-center gap-xs">
          <InfoIcon className="size-4" />
          <CardTitle>Public/private key pair generation</CardTitle>
        </div>
        <CardDescription>
          If you generate for a third-party recipient, share the keys through a secure channel.
        </CardDescription>
        <CardAction>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label="Close"
            onClick={() => setOpen(false)}
          >
            <XIcon />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="gap-4 p-0">
        <FieldGroup className="gap-4">
          <Field>
            <FieldLabel htmlFor="generatedPublicKey">Public key</FieldLabel>
            <InputGroup>
              <InputGroupInput
                id="generatedPublicKey"
                readOnly
                value={generatedPublicKey}
                placeholder="Public key"
                autoComplete="off"
                spellCheck={false}
                className="cursor-pointer font-mono"
                onClick={() => {
                  void navigator.clipboard.writeText(generatedPublicKey);
                }}
              />
              {generatedPublicKey ? (
                <InputGroupAddon align="inline-end">
                  <InputGroupTooltipButton
                    label="Download public key"
                    icon={<DownloadIcon />}
                    onClick={() =>
                      startFileDownload(
                        formatKeyToPem(generatedPublicKey, 'public'),
                        'key.public.pem',
                        PEM_MIME_TYPE,
                      )
                    }
                  />
                </InputGroupAddon>
              ) : null}
            </InputGroup>
          </Field>

          <Field>
            <FieldLabel htmlFor="generatedPrivateKey">Private key</FieldLabel>
            <InputGroup>
              <InputGroupInput
                id="generatedPrivateKey"
                type="text"
                readOnly
                value={generatedPrivateKey}
                placeholder="Private key"
                autoComplete="off"
                spellCheck={false}
                className="cursor-pointer font-mono"
                onClick={() => {
                  void navigator.clipboard.writeText(generatedPrivateKey);
                }}
              />
              {generatedPrivateKey ? (
                <InputGroupAddon align="inline-end">
                  <InputGroupTooltipButton
                    label="Download private key"
                    icon={<DownloadIcon />}
                    onClick={() =>
                      startFileDownload(
                        formatKeyToPem(generatedPrivateKey, 'private'),
                        'key.private.pem',
                        PEM_MIME_TYPE,
                      )
                    }
                  />
                </InputGroupAddon>
              ) : null}
            </InputGroup>
          </Field>
        </FieldGroup>
        <div className="flex justify-center">
          <Button
            type="button"
            variant="outline"
            className="keyPairGenerateBtn w-full"
            pendingAnnouncement="Generating key pair"
            onClick={() => generateKeys()}
          >
            {generatedPrivateKey ? <RefreshCwIcon aria-hidden="true" /> : null}
            {generatedPrivateKey ? 'Generate another pair' : 'Generate key pair'}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export default KeyPairGeneration;
