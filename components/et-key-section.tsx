'use client';

import { Radio, RadioGroup, RadioIndicator } from '@ui-sdk/react/radio';
import { KeyRoundIcon, LockIcon } from 'lucide-react';
import { MIN_PASSWORD_LENGTH } from '@/lib/constants';
import { validateRemotePublicKey } from '@/lib/crypto';
import { useEncryptionStore, type EncryptionMethod } from '@/lib/store';
import { cn } from '@/lib/utils';
import EtKeySectionPassword from './et-key-section-password';
import EtKeySectionPublic from './et-key-section-public';
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field';

const ENCRYPTION_METHODS: ReadonlyArray<{
  value: EncryptionMethod;
  label: string;
  description: string;
}> = [
  {
    value: 'passwordKey',
    label: 'Password',
    description: 'Recommended for personal use',
  },
  {
    value: 'publicKey',
    label: 'Public key',
    description: 'Best for sharing',
  },
];

export default function EtKeySection({
  handleBack,
  handleNext,
}: {
  handleBack: () => void;
  handleNext: () => void;
}) {
  const encryptionMethod = useEncryptionStore((s) => s.encryptionMethod);
  const setEncryptionMethod = useEncryptionStore((s) => s.setEncryptionMethod);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const { encryptionMethod: method, password, publicKey } = useEncryptionStore.getState();
        if (method === 'passwordKey') {
          if (password.length < MIN_PASSWORD_LENGTH) return;
        } else if (!publicKey.length || !validateRemotePublicKey(publicKey)) {
          return;
        }
        handleNext();
      }}
      noValidate
    >
      <FieldGroup className="gap-5">
        <Field>
          <FieldLabel id="encryption-method-group-label">Encryption method</FieldLabel>
          <RadioGroup
            aria-labelledby="encryption-method-group-label"
            value={encryptionMethod}
            onValueChange={(value) => {
              setEncryptionMethod(value as EncryptionMethod);
            }}
            className="grid gap-3 sm:grid-cols-2"
          >
            {ENCRYPTION_METHODS.map((option) => (
              <label
                key={option.value}
                className={cn(
                  'flex cursor-pointer items-start gap-3 rounded-lg border border-input p-3 text-left transition-colors',
                  'hover:bg-muted/50',
                  'has-data-checked:border-primary has-data-checked:bg-primary/5',
                  'has-[:focus-visible]:border-ring has-[:focus-visible]:ring-2  has-[:focus-visible]:ring-ring/50',
                )}
              >
                <Radio
                  value={option.value}
                  className={cn(
                    'mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border border-input transition-colors outline-none',
                    'data-checked:border-primary data-checked:bg-primary data-checked:text-primary-foreground',
                  )}
                >
                  <RadioIndicator className="size-1.5 rounded-full bg-current" />
                </Radio>
                <span className="flex flex-col gap-0.5">
                  <span className="flex items-center gap-1.5 text-sm font-medium">
                    {option.value === 'passwordKey' ? (
                      <LockIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    ) : (
                      <KeyRoundIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    )}
                    {option.label}
                  </span>
                  <span className="text-xs text-muted-foreground">{option.description}</span>
                </span>
              </label>
            ))}
          </RadioGroup>
        </Field>
        {encryptionMethod === 'passwordKey' && <EtKeySectionPassword handleBack={handleBack} />}
        {encryptionMethod === 'publicKey' && <EtKeySectionPublic handleBack={handleBack} />}
      </FieldGroup>
    </form>
  );
}
