'use client';

import { Dispatch, SetStateAction, useState } from 'react';
import { DownloadIcon, InfoIcon, RefreshCwIcon, XIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardAction, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Collapsible, CollapsibleContent } from '@/components/ui/collapsible';
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
  InputGroupTooltipButton,
} from '@/components/ui/input-group';
import { startFileDownload } from '@/lib/utils';
import { generateAsymmetricKeys } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';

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
    <div aria-hidden={!open} hidden={!open}>
      <Card className="py-sm px-md">
        <CardContent className="gap-4 p-0">
          <CardHeader className="p-0 items-start flex justify-between">
            <div className="flex gap-xs items-center">
              <InfoIcon className="size-4" />
              <CardTitle>Public/private key pair generation:</CardTitle>
            </div>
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
                  className="font-mono cursor-pointer"
                  onClick={() => {
                    void navigator.clipboard.writeText(generatedPublicKey);
                  }}
                />
                {generatedPublicKey ? (
                  <InputGroupAddon align="inline-end">
                    <InputGroupTooltipButton
                      label="Download public key"
                      icon={<DownloadIcon />}
                      onClick={() => startFileDownload(generatedPublicKey, 'key.public')}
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
                  aria-describedby="generatedPrivateKey-notice"
                  className="font-mono cursor-pointer"
                  onClick={() => {
                    void navigator.clipboard.writeText(generatedPrivateKey);
                  }}
                />
                {generatedPrivateKey ? (
                  <InputGroupAddon align="inline-end">
                    <InputGroupTooltipButton
                      label="Download private key"
                      icon={<DownloadIcon />}
                      onClick={() => startFileDownload(generatedPrivateKey, 'key.private')}
                    />
                  </InputGroupAddon>
                ) : null}
              </InputGroup>
              <FieldDescription id="generatedPrivateKey-notice">
                Never share your private key to anyone! Only public keys should be exchanged.
              </FieldDescription>
            </Field>
          </FieldGroup>
          <div className="flex justify-center">
            <Button
              type="button"
              variant="outline"
              className="keyPairGenerateBtn w-full sm:w-1/2"
              pendingAnnouncement="Generating key pair"
              onClick={() => generateKeys()}
            >
              {generatedPrivateKey ? <RefreshCwIcon aria-hidden="true" /> : null}
              {generatedPrivateKey ? 'Generate another pair' : 'Generate key pair'}
            </Button>
          </div>

          {/*<p className="sr-only" role="status">
                {isGenerating ? 'Generating key pair.' : publicKey ? 'Key pair ready.' : ''}
              </p>*/}
        </CardContent>
      </Card>
    </div>
  );
}

export default KeyPairGeneration;
