'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import {
  AlertCircleIcon,
  CheckIcon,
  EyeIcon,
  EyeOffIcon,
  LoaderCircleIcon,
  PaperclipIcon,
  XIcon,
} from 'lucide-react';
import { validateSecretKey } from '@/lib/crypto';
import { useDecryptionStore } from '@/lib/store';
import { parsePemKey } from '@/lib/utils';
import SharedNavigationButtons from './shared-navigation-buttons';
import { Alert, AlertDescription, AlertTitle } from './ui/alert';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

const MAX_KEY_FILE_BYTES = 5000;

function isValidSecretKeyFormat(secretKey: string): boolean {
  const parsed = validateSecretKey(secretKey);
  if (!parsed) return false;
  parsed.fill(0);
  return true;
}

export default function DtKeySectionPrivate({
  status,
  handleBack,
  onClearError,
}: {
  status: TestDecryptionStatus;
  handleBack: () => void;
  onClearError: () => void;
}) {
  const secretKey = useDecryptionStore((s) => s.secretKey);
  const setSecretKey = useDecryptionStore((s) => s.setSecretKey);

  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [secretKeyVisible, setSecretKeyVisible] = useState(false);

  const isTesting = status.phase === 'testing';
  const hasSecretKey = secretKey.trim().length > 0;
  const isSecretKeyValid = useMemo(
    () => hasSecretKey && isValidSecretKeyFormat(secretKey),
    [hasSecretKey, secretKey],
  );
  const isSecretKeyInvalid = hasSecretKey && !isSecretKeyValid;
  const hasCredentialError = status.phase === 'error' && status.kind === 'credential';
  const hasFileError = status.phase === 'error' && status.kind === 'file';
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
    <div className="flex flex-col gap-md">
      <Field data-invalid={hasError || undefined}>
        <FieldLabel htmlFor="dec-private-key-input">Your private key</FieldLabel>
        <input
          ref={keyFileInputRef}
          id="dec-private-key-input-file"
          type="file"
          accept=".key,.pem,.private,.txt,application/x-pem-file,text/plain"
          className="sr-only"
          disabled={isTesting}
          onChange={(event) => void handlePrivateKeyFileChange(event)}
        />
        <InputGroup>
          <InputGroupInput
            id="dec-private-key-input"
            required
            type={secretKeyVisible ? 'text' : 'password'}
            placeholder="Paste private key or load a .pem file"
            value={secretKey}
            disabled={isTesting}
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
                    render={<InputGroupButton size="icon-xs" disabled={isTesting} />}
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
                    render={<InputGroupButton size="icon-xs" disabled={isTesting} />}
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
                render={<InputGroupButton size="icon-xs" disabled={isTesting} />}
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
              Valid MLKEM1024-P384 private key
            </FieldDescription>
          ) : (
            <FieldError className="flex items-center gap-1.5">
              <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
              Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.
            </FieldError>
          )}
        </div>
      </Field>

      {hasFileError ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertTitle>Cannot decrypt file</AlertTitle>
          <AlertDescription>
            {status.message}
            {status.fileName ? (
              <>
                <br />
                <strong>{status.fileName}</strong>
              </>
            ) : null}
          </AlertDescription>
        </Alert>
      ) : null}

      <SharedNavigationButtons
        back={handleBack}
        disabled={!isSecretKeyValid || isTesting}
        backDisabled={isTesting}
        busy={isTesting}
        nextLabel={
          <>
            {isTesting ? <LoaderCircleIcon className="animate-spin" aria-hidden="true" /> : null}
            {isTesting
              ? status.totalFiles > 1
                ? `Testing key ${status.fileIndex + 1}/${status.totalFiles}…`
                : 'Testing key…'
              : 'Next'}
          </>
        }
      />
    </div>
  );
}
