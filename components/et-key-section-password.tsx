import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import { cn } from 'cn';
import { EyeIcon, EyeOffIcon, WandSparklesIcon } from 'lucide-react';
import { Field, FieldDescription, FieldLabel } from './ui/field';
import { InputGroupButton, InputGroupTooltipButton } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';
import { useEncryptionStore } from '@/lib/store';
import { Dispatch, SetStateAction, useEffect, useState } from 'react';
import { ZxcvbnFactory } from '@zxcvbn-ts/core';
import {
  generatePassword,
  getEntropyBits,
  loadPasswordEvaluator,
  STRENGTH_LABELS,
} from '@/lib/zxcvbn';
import { Meter, MeterIndicator, MeterLabel, MeterTrack, MeterValue } from '@ui-sdk/react/meter';
import { Button } from './ui/button';
import { WandIcon } from 'lucide-react/dist/lucide-react.suffixed.js';

const MIN_PASSWORD_LENGTH = 12;

export default function EtKeySectionPassword({
  setStep,
  handleBack,
}: {
  setStep: Dispatch<SetStateAction<number>>;
  handleBack: () => void;
}) {
  const encryptionMethod = useEncryptionStore((s) => s.encryptionMethod);

  const password = useEncryptionStore((s) => s.password);
  const setPassword = useEncryptionStore((s) => s.setPassword);

  const [passwordVisible, setPasswordVisible] = useState(false);
  const [evaluator, setEvaluator] = useState<ZxcvbnFactory | null>(null);
  const zxcvbnResult = password && evaluator ? evaluator.check(password) : null;
  const entropy = zxcvbnResult ? getEntropyBits(zxcvbnResult) : 0;
  const score = zxcvbnResult?.score ?? 0;

  useEffect(() => {
    if (encryptionMethod !== 'passwordKey' || evaluator) return;
    let cancelled = false;
    void loadPasswordEvaluator()
      .then((instance) => {
        if (!cancelled) setEvaluator(instance);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [encryptionMethod, evaluator]);

  return (
    <>
      <Field>
        <FieldLabel htmlFor="password-key-input">Password</FieldLabel>
        <PasswordInput
          value={password}
          onValueChange={setPassword}
          visible={passwordVisible}
          onVisibleChange={setPasswordVisible}
          autoComplete="new-password"
          required
          className={cn(
            'relative flex h-9 w-full min-w-0 items-center rounded-md border border-input shadow-xs transition-[color,box-shadow] outline-none dark:bg-input/30',
            'focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50',
          )}
        >
          <PasswordInputControl
            id="password-key-input"
            placeholder={`At least ${MIN_PASSWORD_LENGTH} characters`}
            minLength={MIN_PASSWORD_LENGTH}
            spellCheck={false}
            className="h-full min-w-0 flex-1 bg-transparent px-2.5 py-1 text-base outline-none placeholder:text-muted-foreground md:text-sm"
          />
          <div className="flex items-center gap-1 pr-1.5">
            <Tooltip>
              <TooltipTrigger
                render={
                  <PasswordInputToggle
                    aria-label="Show password"
                    className="inline-flex size-6 items-center justify-center rounded-[calc(var(--radius)-5px)] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring outline-none [&_svg]:size-3.5"
                  />
                }
              >
                {passwordVisible ? (
                  <EyeOffIcon aria-hidden="true" />
                ) : (
                  <EyeIcon aria-hidden="true" />
                )}
              </TooltipTrigger>
              <TooltipContent side="top">
                {passwordVisible ? 'Hide password' : 'Show password'}
              </TooltipContent>
            </Tooltip>
            <InputGroupTooltipButton
              icon={<WandSparklesIcon className="size-3.5 text-muted-foreground" />}
              label="Generate strong password"
              size="icon-xs"
              variant="ghost"
              onClick={() => {
                const generated = generatePassword();
                setPassword(generated);
                setPasswordVisible(true);
              }}
            />
          </div>
        </PasswordInput>
        {password ? (
          <div className="flex flex-col gap-1.5 h-7">
            <Meter
              value={zxcvbnResult ? score : 0}
              min={0}
              max={4}
              getValueLabel={(val) =>
                `${STRENGTH_LABELS[val] ?? 'Very weak'}, ${entropy} bits of entropy`
              }
              className="flex flex-col gap-1.5"
            >
              <div className="flex items-center justify-between text-xs">
                <MeterLabel className="text-muted-foreground">Password strength</MeterLabel>
                <MeterValue className="font-medium tabular-nums">
                  {zxcvbnResult ? (
                    <>
                      {`${entropy} bits · `}
                      <span
                        className={cn(
                          ' text-mist-500 transition-colors',
                          score === 1 && 'text-red-500',
                          score === 2 && 'text-amber-600',
                          score === 3 && 'text-emerald-500',
                          score === 4 && 'text-emerald-600',
                        )}
                      >
                        {STRENGTH_LABELS[score]}
                      </span>
                    </>
                  ) : (
                    'Checking…'
                  )}
                </MeterValue>
              </div>
              <MeterTrack className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <MeterIndicator
                  className={cn(
                    'h-full rounded-full transition-[width,background-color] duration-200 bg-mist-500',
                    score === 1 && 'bg-red-500',
                    score === 2 && 'bg-amber-600',
                    score === 3 && 'bg-emerald-500',
                    score === 4 && 'bg-emerald-600',
                  )}
                />
              </MeterTrack>
            </Meter>
            {/*<p className="text-xs text-muted-foreground">
              Estimated offline crack time:{' '}
              <strong className="text-foreground">
                {crackTime === 'centuries' ? <InfinityIcon className="inline size-4" /> : crackTime}
              </strong>
            </p>*/}
          </div>
        ) : (
          <FieldDescription className="h-7">
            Choose a strong password of at least {MIN_PASSWORD_LENGTH} characters, or generate one.
          </FieldDescription>
        )}
      </Field>
      <div className="flex gap-xs">
        <Button type="button" onClick={handleBack} variant="ghost">
          Back
        </Button>
        <Button
          type="submit"
          className="grow"
          disabled={password.length < 12}
          variant="secondary"
          onClick={() => setStep(2)}
        >
          Next
        </Button>
      </div>
    </>
  );
}
