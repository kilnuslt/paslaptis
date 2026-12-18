import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { CheckIcon, PaperclipIcon, XIcon } from 'lucide-react';
import { validateRemotePublicKey } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { parsePemKey } from '@/lib/utils';
import { KeyPairGeneration } from './key-pair-generation';
import SharedNavigationButtons from './shared-navigation-buttons';
import { Button } from './ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

export default function EtKeySectionPublic({ handleBack }: { handleBack: () => void }) {
  const publicKey = useEncryptionStore((e) => e.publicKey);
  const setPublicKey = useEncryptionStore((e) => e.setPublicKey);

  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);

  const hasPublicKey = publicKey.length > 0;
  const isPublicKeyValid = useMemo(
    () => hasPublicKey && Boolean(validateRemotePublicKey(publicKey)),
    [hasPublicKey, publicKey],
  );
  const isPublicKeyInvalid = hasPublicKey && !isPublicKeyValid;
  const hasError = isPublicKeyInvalid || Boolean(keyFileError);

  async function handlePublicKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    if (file.size > 5000) {
      setKeyFileError('Key file is too large (max 5KB).');
      return;
    }

    try {
      const content = (await file.text()).trim();
      const parsed = parsePemKey(content, 'public');
      setKeyFileError(null);
      setPublicKey(parsed ? parsed.key : content);
    } catch {
      setKeyFileError('Could not read the selected key file.');
    }
  }

  return (
    <div className="flex flex-col gap-md">
      <Field data-invalid={hasError || undefined}>
        <div className="flex items-end justify-between gap-3">
          <FieldLabel htmlFor="public-key-input">Recipient&apos;s public key</FieldLabel>
          <p className="ml-auto text-right text-xs text-muted-foreground">
            Don&apos;t have keys?
            <Button
              type="button"
              variant="link"
              className="h-auto px-0.5 py-0 text-xs text-muted-foreground underline"
              onClick={() => setOpen(true)}
            >
              Generate
            </Button>
          </p>
        </div>
        <input
          ref={keyFileInputRef}
          id="public-key-input-file"
          type="file"
          accept=".pem,.public,.txt,application/x-pem-file,text/plain"
          className="sr-only"
          onChange={(event) => void handlePublicKeyFileChange(event)}
        />
        <InputGroup>
          <InputGroupInput
            id="public-key-input"
            required
            placeholder="Paste public key or load a .pem file"
            value={publicKey}
            aria-invalid={hasError}
            autoComplete="off"
            spellCheck={false}
            onValueChange={(value) => {
              const parsed = parsePemKey(value, 'public');
              setKeyFileError(null);
              setPublicKey(parsed ? parsed.key : value);
            }}
          />
          <InputGroupAddon align="inline-end" className="gap-0">
            {publicKey ? (
              <Tooltip>
                <TooltipTrigger
                  aria-label="Clear public key"
                  render={<InputGroupButton size="icon-xs" />}
                  onClick={() => {
                    setPublicKey('');
                    setKeyFileError(null);
                  }}
                >
                  <XIcon aria-hidden="true" />
                </TooltipTrigger>
                <TooltipContent side="top">Clear public key</TooltipContent>
              </Tooltip>
            ) : null}
            <Tooltip>
              <TooltipTrigger
                aria-label="Load public key from file"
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
          ) : !hasPublicKey ? (
            <FieldDescription className="flex">
              Only the holder of the matching private key will be able to decrypt these files.
            </FieldDescription>
          ) : isPublicKeyValid ? (
            <FieldDescription className="flex items-center gap-1.5 text-success">
              <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
              Valid MLKEM1024-P384 public key
            </FieldDescription>
          ) : (
            <FieldError className="flex h-5 items-center gap-1.5">
              <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
              Invalid public key. Paste a valid MLKEM1024-P384 public key or load a .pem file.
            </FieldError>
          )}
        </div>
      </Field>
      <KeyPairGeneration open={open} setOpen={setOpen} />
      <SharedNavigationButtons back={handleBack} disabled={!isPublicKeyValid} />
    </div>
  );
}
