import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { isValidSigningSecretKeyFormat } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { parsePemKey, readSigningSecretKeyFile } from '@/lib/utils';
import EtKeySectionDsFeedback from './et-key-section-ds-feedback';
import EtKeySectionDsKeyActions from './et-key-section-ds-key-actions';
import SharedKeyPairGeneration from './shared-key-pair-generation';
import { Button } from './ui/button';
import { Field, FieldLabel } from './ui/field';
import { InputGroup, InputGroupInput } from './ui/input-group';

export default function EtKeySectionDsKeyPanel() {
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
  const hasError = (hasSigningKey && !isSigningKeyValid) || Boolean(keyFileError);

  async function handleSigningKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    const result = await readSigningSecretKeyFile(file);
    if ('error' in result) {
      setKeyFileError(result.error);
      return;
    }

    setKeyFileError(null);
    setSigningSecretKey(result.key);
  }

  return (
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
          <EtKeySectionDsKeyActions
            hasValue={Boolean(signingSecretKey)}
            visible={secretKeyVisible}
            onToggleVisible={() => setSecretKeyVisible((visible) => !visible)}
            onClear={() => {
              setSigningSecretKey('');
              setKeyFileError(null);
            }}
            onLoadFile={() => keyFileInputRef.current?.click()}
          />
        </InputGroup>
        <div className="min-h-7">
          <EtKeySectionDsFeedback
            keyFileError={keyFileError}
            hasSigningKey={hasSigningKey}
            isSigningKeyValid={isSigningKeyValid}
          />
        </div>
      </Field>
      <SharedKeyPairGeneration mode="signing" open={open} setOpen={setOpen} />
    </div>
  );
}
