'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { CheckIcon, PaperclipIcon, ShieldCheckIcon, ShieldOffIcon, XIcon } from 'lucide-react';
import { validateSigningPublicKey } from '@/lib/crypto';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import { parsePemKey } from '@/lib/utils';
import { Button } from './ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

const MAX_SIGNING_PUBLIC_KEY_FILE_BYTES = 10_000;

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
  const isSigningKeyInvalid = hasSigningKey && !isSigningKeyValid;
  const hasSignatureError = status.phase === 'error' && status.kind === 'signature';
  const hasError = isSigningKeyInvalid || Boolean(keyFileError) || hasSignatureError;

  if (!isSigned) return null;

  async function handlePublicKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    if (file.size > MAX_SIGNING_PUBLIC_KEY_FILE_BYTES) {
      setKeyFileError('Key file is too large (max 10KB).');
      return;
    }

    try {
      const content = (await file.text()).trim();
      const parsed = parsePemKey(content, 'signingPublic');
      setKeyFileError(null);
      setSignatureVerified(false);
      onClearError();
      setSigningPublicKey(parsed ? parsed.key : content);
    } catch {
      setKeyFileError('Could not read the selected key file.');
    }
  }

  if (signatureIgnored) {
    return (
      <div className="flex items-center justify-between gap-3 rounded-lg border border-dashed border-input bg-muted/30 p-3">
        <div className="flex items-start gap-2.5">
          <ShieldOffIcon
            className="mt-0.5 size-4 shrink-0 text-muted-foreground"
            aria-hidden="true"
          />
          <div className="flex flex-col gap-0.5">
            <p className="text-sm font-medium">Digital signature ignored</p>
            <p className="text-xs text-muted-foreground">
              Decrypting without verifying the author.
            </p>
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={isBusy}
          onClick={() => {
            setSignatureIgnored(false);
            setSignatureVerified(false);
            onClearError();
          }}
        >
          Verify
        </Button>
      </div>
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
          {keyFileError ? (
            <FieldError>{keyFileError}</FieldError>
          ) : hasSignatureError ? (
            <FieldError>
              {status.message}
              {status.fileName ? ` (${status.fileName})` : ''}
            </FieldError>
          ) : !hasSigningKey ? (
            <FieldDescription className="text-sm">
              {fileCount === 1 ? 'This file is' : 'These files are'} digitally signed. Enter the
              author&apos;s ML-DSA-87 public key to verify authenticity, or click Ignore to skip.
            </FieldDescription>
          ) : isSigningKeyValid ? (
            <FieldDescription className="flex items-center gap-1.5 text-success">
              <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
              Valid ML-DSA-87 public key
            </FieldDescription>
          ) : (
            <FieldError className="flex items-center gap-1.5">
              <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
              Invalid signing public key. Paste a valid ML-DSA-87 public key or load a .pem file.
            </FieldError>
          )}
        </div>
      </Field>
    </div>
  );
}
