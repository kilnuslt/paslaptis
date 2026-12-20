'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { CheckIcon, EyeIcon, EyeOffIcon, PaperclipIcon, XIcon } from 'lucide-react';
import { validateSecretKey } from '@/lib/crypto';
import { useDecryptionStore } from '@/lib/store';
import { parsePemKey } from '@/lib/utils';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

const MAX_KEY_FILE_BYTES = 5000;

export function isValidSecretKeyFormat(secretKey: string): boolean {
  const parsed = validateSecretKey(secretKey);
  if (!parsed) return false;
  parsed.fill(0);
  return true;
}

export default function DtKeySectionPrivate({
  status,
  onClearError,
}: {
  status: TestDecryptionStatus;
  onClearError: () => void;
}) {
  const secretKey = useDecryptionStore((s) => s.secretKey);
  const setSecretKey = useDecryptionStore((s) => s.setSecretKey);

  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [secretKeyVisible, setSecretKeyVisible] = useState(false);

  const isBusy = status.phase === 'testing' || status.phase === 'verifying';
  const hasSecretKey = secretKey.trim().length > 0;
  const isSecretKeyValid = useMemo(
    () => hasSecretKey && isValidSecretKeyFormat(secretKey),
    [hasSecretKey, secretKey],
  );
  const isSecretKeyInvalid = hasSecretKey && !isSecretKeyValid;
  const hasCredentialError = status.phase === 'error' && status.kind === 'credential';
  const hasError = isSecretKeyInvalid || Boolean(keyFileError) || hasCredentialError;

  async function handlePrivateKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    if (file.size > MAX_KEY_FILE_BYTES) {
      setKeyFileError('Key file is too large (max 5KB).');
      return;
    }

    try {
      const content = (await file.text()).trim();
      const parsed = parsePemKey(content, 'private');
      setKeyFileError(null);
      onClearError();
      setSecretKey(parsed ? parsed.key : content);
    } catch {
      setKeyFileError('Could not read the selected key file.');
    }
  }

  return (
    <Field data-invalid={hasError || undefined}>
      <FieldLabel htmlFor="dec-private-key-input">Your private key</FieldLabel>
      <input
        ref={keyFileInputRef}
        id="dec-private-key-input-file"
        type="file"
        accept=".key,.pem,.private,.txt,application/x-pem-file,text/plain"
        className="sr-only"
        tabIndex={-1}
        aria-hidden="true"
        disabled={isBusy}
        onChange={(event) => void handlePrivateKeyFileChange(event)}
      />
      <InputGroup>
        <InputGroupInput
          id="dec-private-key-input"
          required
          type={secretKeyVisible ? 'text' : 'password'}
          placeholder="Paste private key or load a .pem file"
          value={secretKey}
          disabled={isBusy}
          aria-invalid={hasError}
          autoComplete="off"
          spellCheck={false}
          onValueChange={(value) => {
            const parsed = parsePemKey(value, 'private');
            setKeyFileError(null);
            onClearError();
            setSecretKey(parsed ? parsed.key : value);
          }}
        />
        <InputGroupAddon align="inline-end" className="gap-0">
          {secretKey ? (
            <>
              <Tooltip>
                <TooltipTrigger
                  aria-label={secretKeyVisible ? 'Hide private key' : 'Show private key'}
                  aria-pressed={secretKeyVisible}
                  render={<InputGroupButton size="icon-xs" disabled={isBusy} />}
                  onClick={() => setSecretKeyVisible((visible) => !visible)}
                >
                  {secretKeyVisible ? (
                    <EyeOffIcon aria-hidden="true" />
                  ) : (
                    <EyeIcon aria-hidden="true" />
                  )}
                </TooltipTrigger>
                <TooltipContent side="top">
                  {secretKeyVisible ? 'Hide private key' : 'Show private key'}
                </TooltipContent>
              </Tooltip>
              <Tooltip>
                <TooltipTrigger
                  aria-label="Clear private key"
                  render={<InputGroupButton size="icon-xs" disabled={isBusy} />}
                  onClick={() => {
                    setSecretKey('');
                    setKeyFileError(null);
                    onClearError();
                  }}
                >
                  <XIcon aria-hidden="true" />
                </TooltipTrigger>
                <TooltipContent side="top">Clear private key</TooltipContent>
              </Tooltip>
            </>
          ) : null}
          <Tooltip>
            <TooltipTrigger
              aria-label="Load private key from file"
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
        ) : hasCredentialError ? (
          <FieldError>
            {status.message}
            {status.fileName ? ` (${status.fileName})` : ''}
          </FieldError>
        ) : !hasSecretKey ? (
          <FieldDescription className="flex">
            Enter the private key matching the public key used to encrypt these files.
          </FieldDescription>
        ) : isSecretKeyValid ? (
          <FieldDescription className="flex items-center gap-1.5 text-success">
            <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
            Valid private key
          </FieldDescription>
        ) : (
          <FieldError className="flex items-center gap-1.5">
            <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
            Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.
          </FieldError>
        )}
      </div>
    </Field>
  );
}
