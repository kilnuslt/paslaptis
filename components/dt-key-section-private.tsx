'use client';

import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { isValidSecretKeyFormat } from '@/lib/crypto';
import { useDecryptionStore } from '@/lib/store';
import { parsePemKey, readPrivateKeyFile } from '@/lib/utils';
import DtKeySectionPrivateFeedback from './dt-key-section-private-feedback';
import DtKeySectionPrivateKeyActions from './dt-key-section-private-key-actions';
import { Field, FieldLabel } from './ui/field';
import { InputGroup, InputGroupInput } from './ui/input-group';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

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
  const hasCredentialError = status.phase === 'error' && status.kind === 'credential';
  const hasError =
    (hasSecretKey && !isSecretKeyValid) || Boolean(keyFileError) || hasCredentialError;

  async function handlePrivateKeyFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;

    const result = await readPrivateKeyFile(file);
    if ('error' in result) {
      setKeyFileError(result.error);
      return;
    }

    setKeyFileError(null);
    onClearError();
    setSecretKey(result.key);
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
        <DtKeySectionPrivateKeyActions
          hasValue={Boolean(secretKey)}
          visible={secretKeyVisible}
          disabled={isBusy}
          onToggleVisible={() => setSecretKeyVisible((visible) => !visible)}
          onClear={() => {
            setSecretKey('');
            setKeyFileError(null);
            onClearError();
          }}
          onLoadFile={() => keyFileInputRef.current?.click()}
        />
      </InputGroup>
      <div className="min-h-7">
        <DtKeySectionPrivateFeedback
          keyFileError={keyFileError}
          status={status}
          hasSecretKey={hasSecretKey}
          isSecretKeyValid={isSecretKeyValid}
        />
      </div>
    </Field>
  );
}
