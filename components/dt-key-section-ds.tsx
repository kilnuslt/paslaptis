'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { PaperclipIcon, ShieldCheckIcon, XIcon } from 'lucide-react';
import { validateSigningPublicKey } from '@/lib/crypto';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import { parsePemKey, readSigningPublicKeyFile } from '@/lib/utils';
import DtKeySectionDsFeedback from './dt-key-section-ds-feedback';
import DtKeySectionDsIgnoredNotice from './dt-key-section-ds-ignored-notice';
import { Button } from './ui/button';
import { Field, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

export default function DtKeySectionDs({
  status,
  onClearError,
}: {
  status: TestDecryptionStatus;
  onClearError: () => void;
}) {
  const fileCount = useDecryptionFileStore((s) => s.files.length);
  const isSigned = useDecryptionStore((s) => s.isSigned);
  const signingPublicKey = useDecryptionStore((s) => s.signingPublicKey);
  const setSigningPublicKey = useDecryptionStore((s) => s.setSigningPublicKey);
  const signatureIgnored = useDecryptionStore((s) => s.signatureIgnored);
  const setSignatureIgnored = useDecryptionStore((s) => s.setSignatureIgnored);
  const setSignatureVerified = useDecryptionStore((s) => s.setSignatureVerified);

  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);

  const isBusy = status.phase === 'verifying' || status.phase === 'testing';
  const hasSigningKey = signingPublicKey.trim().length > 0;
  const isSigningKeyValid = useMemo(
    () => hasSigningKey && Boolean(validateSigningPublicKey(signingPublicKey)),
    [hasSigningKey, signingPublicKey],
  );
  const hasSignatureError = status.phase === 'error' && status.kind === 'signature';
  const hasError =
    (hasSigningKey && !isSigningKeyValid) || Boolean(keyFileError) || hasSignatureError;

  if (!isSigned) return null;

  async function handlePublicKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    const result = await readSigningPublicKeyFile(file);
    if ('error' in result) {
      setKeyFileError(result.error);
      return;
    }

    setKeyFileError(null);
    setSignatureVerified(false);
    onClearError();
    setSigningPublicKey(result.key);
  }

  if (signatureIgnored) {
    return (
      <DtKeySectionDsIgnoredNotice
        isBusy={isBusy}
        onVerify={() => {
          setSignatureIgnored(false);
          setSignatureVerified(false);
          onClearError();
        }}
      />
    );
  }

  return (
    <div className="rounded-lg border border-input p-3.5">
      <Field data-invalid={hasError || undefined}>
        <div className="flex items-center justify-between gap-2">
          <FieldLabel htmlFor="dec-signing-public-key-input" className="flex items-center gap-1.5">
            <ShieldCheckIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
            Author&apos;s signing public key
          </FieldLabel>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={isBusy}
            onClick={() => {
              setSignatureIgnored(true);
              setSignatureVerified(false);
              setKeyFileError(null);
              onClearError();
            }}
          >
            Ignore
          </Button>
        </div>
        <input
          ref={keyFileInputRef}
          id="dec-signing-public-key-input-file"
          type="file"
          accept=".pem,.public,.txt,application/x-pem-file,text/plain"
          className="sr-only"
          tabIndex={-1}
          aria-hidden="true"
          disabled={isBusy}
          onChange={(event) => void handlePublicKeyFileChange(event)}
        />
        <InputGroup>
          <InputGroupInput
            id="dec-signing-public-key-input"
            required
            placeholder="Paste signing public key or load a .pem file"
            value={signingPublicKey}
            disabled={isBusy}
            aria-invalid={hasError}
            autoComplete="off"
            spellCheck={false}
            onValueChange={(value) => {
              const parsed = parsePemKey(value, 'signingPublic');
              setKeyFileError(null);
              setSignatureVerified(false);
              onClearError();
              setSigningPublicKey(parsed ? parsed.key : value);
            }}
          />
          <InputGroupAddon align="inline-end" className="gap-0">
            {signingPublicKey ? (
              <Tooltip>
                <TooltipTrigger
                  aria-label="Clear signing public key"
                  render={<InputGroupButton size="icon-xs" disabled={isBusy} />}
                  onClick={() => {
                    setSigningPublicKey('');
                    setSignatureVerified(false);
                    setKeyFileError(null);
                    onClearError();
                  }}
                >
                  <XIcon aria-hidden="true" />
                </TooltipTrigger>
                <TooltipContent side="top">Clear signing public key</TooltipContent>
              </Tooltip>
            ) : null}
            <Tooltip>
              <TooltipTrigger
                aria-label="Load signing public key from file"
                render={<InputGroupButton size="icon-xs" disabled={isBusy} />}
                onClick={() => keyFileInputRef.current?.click()}
              >
                <PaperclipIcon aria-hidden="true" />
              </TooltipTrigger>
              <TooltipContent side="top">Load .pem file</TooltipContent>
            </Tooltip>
          </InputGroupAddon>
        </InputGroup>
        <div className="min-h-7">
          <DtKeySectionDsFeedback
            keyFileError={keyFileError}
            status={status}
            hasSigningKey={hasSigningKey}
            isSigningKeyValid={isSigningKeyValid}
            fileCount={fileCount}
          />
        </div>
      </Field>
    </div>
  );
}
