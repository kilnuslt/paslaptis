import { useState, useMemo, Dispatch, SetStateAction } from 'react';
import { Input } from './ui/input';
import { Checkbox } from './ui/checkbox';
import { Field, FieldGroup, FieldLabel } from './ui/field';
import { ZxcvbnFactory, ZxcvbnResult } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';
import { Button } from './ui/button';

const options = {
  translations: zxcvbnEnPackage.translations,
  graphs: zxcvbnCommonPackage.adjacencyGraphs,
  dictionary: {
    ...zxcvbnCommonPackage.dictionary,
    ...zxcvbnEnPackage.dictionary,
  },
};

const zxcvbn = new ZxcvbnFactory(options);

function getEntropyBits(result: ZxcvbnResult): number {
  return Math.round(result.guessesLog10 * Math.log2(10));
}

export default function EtKeySection({
  step,
  setStep,
}: {
  step: number;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const [encryptionMethod, setEncryptionMethod] = useState<'passwordKey' | 'publicKey'>(
    'passwordKey',
  );
  const [password, setPassword] = useState('');
  const [publicKey, setPublicKey] = useState('');

  const result = useMemo(() => {
    if (!password) return null;
    return zxcvbn.check(password);
  }, [password]);

  const entropy = result ? getEntropyBits(result) : 0;
  const score = result?.score ?? 0;

  return (
    <div>
      <FieldGroup>
        <div className="flex gap-md">
          <Field orientation="horizontal">
            <Checkbox
              id="passwordKey"
              checked={encryptionMethod === 'passwordKey'}
              onCheckedChange={(checked) => checked && setEncryptionMethod('passwordKey')}
            />
            <FieldLabel htmlFor="passwordKey">Password-based encryption</FieldLabel>
          </Field>

          <Field orientation="horizontal">
            <Checkbox
              id="publicKey"
              checked={encryptionMethod === 'publicKey'}
              onCheckedChange={(checked) => checked && setEncryptionMethod('publicKey')}
            />
            <FieldLabel htmlFor="publicKey">Public key encryption</FieldLabel>
          </Field>
        </div>

        {encryptionMethod === 'passwordKey' && (
          <>
            <Input
              placeholder="Choose a password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              minLength={12}
            />
            <div>
              Entropy: <strong>{entropy} bits</strong>
            </div>
          </>
        )}

        {encryptionMethod === 'publicKey' && (
          <Input
            placeholder="Paste public key"
            value={publicKey}
            onChange={(e) => setPublicKey(e.target.value)}
          />
        )}
      </FieldGroup>
      <div className="flex gap-xs mt-md">
        <Button onClick={() => setStep(step - 1)} variant="ghost" hidden={step <= 0}>
          Back
        </Button>
        <Button
          className="grow"
          disabled={password.length < 12}
          onClick={() => setStep(step + 1)}
          variant="secondary"
        >
          Next
        </Button>
      </div>
    </div>
  );
}
