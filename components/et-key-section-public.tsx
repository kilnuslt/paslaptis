import { ChangeEvent, Dispatch, SetStateAction, useMemo, useRef, useState } from 'react';
import { CheckIcon, PaperclipIcon, XIcon } from 'lucide-react';
import { validateRemotePublicKey } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { KeyPairGeneration } from './key-pair-generation';
import { Button } from './ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

export default function EtKeySectionPublic({
  setStep,
  handleBack,
}: {
  setStep: Dispatch<SetStateAction<number>>;
  handleBack: () => void;
}) {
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
      setKeyFileError(null);
      setPublicKey(content);
    } catch {
      setKeyFileError('Could not read the selected key file.');
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Field data-invalid={hasError || undefined}>
        <FieldLabel htmlFor="public-key-input" className="flex items-end justify-between">
          <span>Recipient&apos;s public key</span>
          <div className="flex items-end justify-between gap-3 text-xs text-muted-foreground">
            <p className="ml-auto text-right">
              Don't have keys?
              <Button
                type="button"
                variant="link"
                className="h-auto px-0.5 py-0 text-xs text-muted-foreground underline"
                onClick={(cur) => setOpen(true)}
              >
                Generate
              </Button>
            </p>
          </div>
        </FieldLabel>
        <input
          ref={keyFileInputRef}
          id="public-key-input-file"
          type="file"
          accept=".public,.txt,text/plain"
          className="sr-only"
          onChange={(event) => void handlePublicKeyFileChange(event)}
        />
        <InputGroup>
          <InputGroupInput
            id="public-key-input"
            required
            placeholder="Paste Base64 public key or load a .public file"
            value={publicKey}
            aria-invalid={hasError}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            onValueChange={(value) => {
              setKeyFileError(null);
              setPublicKey(value);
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
              <TooltipContent side="top">Load .public file</TooltipContent>
            </Tooltip>
          </InputGroupAddon>
        </InputGroup>
        {keyFileError ? (
          <FieldError>{keyFileError}</FieldError>
        ) : !hasPublicKey ? (
          <FieldDescription className="h-5">
            Only the holder of the matching private key will be able to decrypt these files.
          </FieldDescription>
        ) : isPublicKeyValid ? (
          <FieldDescription className="flex h-5 items-center gap-1.5 text-success">
            <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
            Valid MLKEM1024-P384 public key
          </FieldDescription>
        ) : (
          <FieldError className="flex items-center gap-1.5">
            Invalid public key. Paste a valid MLKEM1024-P384 public key or load a .public file.
          </FieldError>
        )}
      </Field>
      <KeyPairGeneration open={open} setOpen={setOpen} />
      <div className="flex gap-xs">
        <Button type="button" onClick={handleBack} variant="ghost">
          Back
        </Button>
        <Button
          type="submit"
          className="grow"
          disabled={!isPublicKeyValid}
          variant="secondary"
          onClick={() => setStep(2)}
        >
          Next
        </Button>
      </div>
    </div>
  );
}
