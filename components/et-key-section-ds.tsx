'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import {
  CheckIcon,
  EyeIcon,
  EyeOffIcon,
  PaperclipIcon,
  ShieldCheckIcon,
  XIcon,
} from 'lucide-react';
import { validateSigningSecretKey } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { cn, parsePemKey } from '@/lib/utils';
import SharedKeyPairGeneration from './shared-key-pair-generation';
import { Button } from './ui/button';
import { Checkbox } from './ui/checkbox';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

const MAX_SIGNING_KEY_FILE_BYTES = 10_000;

export function isValidSigningSecretKeyFormat(secretKey: string): boolean {
  const parsed = validateSigningSecretKey(secretKey);
  if (!parsed) return false;
  parsed.fill(0);
  return true;
}

export default function EtKeySectionDs() {
  const signingEnabled = useEncryptionStore((s) => s.signingEnabled);
  const setSigningEnabled = useEncryptionStore((s) => s.setSigningEnabled);
  const signingSecretKey = useEncryptionStore((s) => s.signingSecretKey);
  const setSigningSecretKey = useEncryptionStore((s) => s.setSigningSecretKey);

  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [secretKeyVisible, setSecretKeyVisible] = useState(false);
  const [open, setOpen] = useState(false);

  const hasSigningKey = signingSecretKey.trim().length > 0;
  const isSigningKeyValid = useMemo(
    () => hasSigningKey && isValidSigningSecretKeyFormat(signingSecretKey),
    [hasSigningKey, signingSecretKey],
  );
  const isSigningKeyInvalid = hasSigningKey && !isSigningKeyValid;
  const hasError = isSigningKeyInvalid || Boolean(keyFileError);

  async function handleSigningKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    if (file.size > MAX_SIGNING_KEY_FILE_BYTES) {
      setKeyFileError('Key file is too large (max 10KB).');
      return;
    }

    try {
      const content = (await file.text()).trim();
      const parsed = parsePemKey(content, 'signingPrivate');
      setKeyFileError(null);
      setSigningSecretKey(parsed ? parsed.key : content);
    } catch {
      setKeyFileError('Could not read the selected key file.');
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <label
        className={cn(
          'flex cursor-pointer items-start gap-3 rounded-lg border border-input p-3 text-left transition-colors',
          'hover:bg-muted/50',
          'has-data-checked:border-primary has-data-checked:bg-primary/5',
          'has-[:focus-visible]:border-ring has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/50',
        )}
      >
        <Checkbox
          id="enable-digital-signature"
          checked={signingEnabled}
          onCheckedChange={(checked) => {
            setSigningEnabled(checked === true);
            if (checked !== true) {
              setOpen(false);
              setKeyFileError(null);
            }
          }}
          className="mt-0.5"
        />
        <span className="flex flex-col gap-0.5">
          <span className="flex items-center gap-1.5 text-sm font-medium">
            <ShieldCheckIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
            Sign with digital signature
            <span className="text-xs font-normal text-muted-foreground">(optional)</span>
          </span>
          <span className="text-xs text-muted-foreground">
            Attach an ML-DSA-87 signature so recipients can verify authorship.
          </span>
        </span>
      </label>

      {signingEnabled ? (
        <div className="flex flex-col gap-md">
          <Field data-invalid={hasError || undefined}>
            <div className="flex items-end justify-between gap-3">
              <FieldLabel htmlFor="signing-secret-key-input">Your signing private key</FieldLabel>
              <p className="ml-auto text-right text-xs text-muted-foreground">
                Don&apos;t have signing keys?
                <Button
                  type="button"
                  variant="link"
                  aria-label="Generate signing keys"
                  className="h-auto px-0.5 py-0 text-xs text-muted-foreground underline"
                  onClick={() => setOpen(true)}
                >
                  Generate
                </Button>
              </p>
            </div>
            <input
              ref={keyFileInputRef}
              id="signing-secret-key-input-file"
              type="file"
              accept=".key,.pem,.private,.txt,application/x-pem-file,text/plain"
              className="sr-only"
              tabIndex={-1}
              aria-hidden="true"
              onChange={(event) => void handleSigningKeyFileChange(event)}
            />
            <InputGroup>
              <InputGroupInput
                id="signing-secret-key-input"
                required
                type={secretKeyVisible ? 'text' : 'password'}
                placeholder="Paste signing private key or load a .pem file"
                value={signingSecretKey}
                aria-invalid={hasError}
                autoComplete="off"
                spellCheck={false}
                onValueChange={(value) => {
                  const parsed = parsePemKey(value, 'signingPrivate');
                  setKeyFileError(null);
                  setSigningSecretKey(parsed ? parsed.key : value);
                }}
              />
              <InputGroupAddon align="inline-end" className="gap-0">
                {signingSecretKey ? (
                  <>
                    <Tooltip>
                      <TooltipTrigger
                        aria-label={
                          secretKeyVisible ? 'Hide signing private key' : 'Show signing private key'
                        }
                        aria-pressed={secretKeyVisible}
                        render={<InputGroupButton size="icon-xs" />}
                        onClick={() => setSecretKeyVisible((visible) => !visible)}
                      >
                        {secretKeyVisible ? (
                          <EyeOffIcon aria-hidden="true" />
                        ) : (
                          <EyeIcon aria-hidden="true" />
                        )}
                      </TooltipTrigger>
                      <TooltipContent side="top">
                        {secretKeyVisible ? 'Hide signing private key' : 'Show signing private key'}
                      </TooltipContent>
                    </Tooltip>
                    <Tooltip>
                      <TooltipTrigger
                        aria-label="Clear signing private key"
                        render={<InputGroupButton size="icon-xs" />}
                        onClick={() => {
                          setSigningSecretKey('');
                          setKeyFileError(null);
                        }}
                      >
                        <XIcon aria-hidden="true" />
                      </TooltipTrigger>
                      <TooltipContent side="top">Clear signing private key</TooltipContent>
                    </Tooltip>
                  </>
                ) : null}
                <Tooltip>
                  <TooltipTrigger
                    aria-label="Load signing private key from file"
                    render={<InputGroupButton size="icon-xs" />}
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
              ) : !hasSigningKey ? (
                <FieldDescription className="flex">
                  Sign encrypted files with your ML-DSA-87 private key so recipients can verify you
                  created them.
                </FieldDescription>
              ) : isSigningKeyValid ? (
                <FieldDescription className="flex items-center gap-1.5 text-success">
                  <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
                  Valid signing private key
                </FieldDescription>
              ) : (
                <FieldError className="flex items-center gap-1.5">
                  <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
                  Invalid signing private key. Paste a valid ML-DSA-87 private key or load a .pem
                  file.
                </FieldError>
              )}
            </div>
          </Field>
          <SharedKeyPairGeneration mode="signing" open={open} setOpen={setOpen} />
        </div>
      ) : null}
    </div>
  );
}
