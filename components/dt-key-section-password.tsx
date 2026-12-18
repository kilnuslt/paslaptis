'use client';

import { useState } from 'react';
import {
  PasswordInput,
  PasswordInputControl,
  PasswordInputToggle,
} from '@ui-sdk/react/password-input';
import { cn } from 'cn';
import { AlertCircleIcon, EyeIcon, EyeOffIcon, LoaderCircleIcon } from 'lucide-react';
import { MIN_PASSWORD_LENGTH } from '@/lib/constants';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import SharedNavigationButtons from './shared-navigation-buttons';
import { Alert, AlertDescription, AlertTitle } from './ui/alert';
import { Field, FieldDescription, FieldError, FieldLabel } from './ui/field';
import { InputGroupAddon } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

export default function DtKeySectionPassword({
  status,
  handleBack,
  onClearError,
}: {
  status: TestDecryptionStatus;
  handleBack: () => void;
  onClearError: () => void;
}) {
  const fileCount = useDecryptionFileStore((s) => s.files.length);
  const password = useDecryptionStore((s) => s.password);
  const setPassword = useDecryptionStore((s) => s.setPassword);
  const [passwordVisible, setPasswordVisible] = useState(false);

  const isTesting = status.phase === 'testing';
  const hasCredentialError = status.phase === 'error' && status.kind === 'credential';
  const hasFileError = status.phase === 'error' && status.kind === 'file';

  return (
    <>
      <Field data-invalid={hasCredentialError || undefined}>
        <FieldLabel htmlFor="dec-password-key-input">Password</FieldLabel>
        <PasswordInput
          value={password}
          onValueChange={(value) => {
            onClearError();
            setPassword(value);
          }}
          visible={passwordVisible}
          onVisibleChange={setPasswordVisible}
          autoComplete="current-password"
          disabled={isTesting}
          required
          className={cn(
            'relative flex h-9 w-full min-w-0 items-center rounded-md border border-input shadow-xs transition-[color,box-shadow] outline-none dark:bg-input/30',
            'focus-within:border-ring',
            hasCredentialError && 'border-destructive focus-within:border-destructive',
          )}
        >
          <PasswordInputControl
            id="dec-password-key-input"
            placeholder="Enter decryption password"
            aria-invalid={hasCredentialError}
            spellCheck={false}
            className="h-full min-w-0 flex-1 bg-transparent px-2.5 py-1 text-base outline-none placeholder:text-muted-foreground md:text-sm"
          />
          <InputGroupAddon align="inline-end" className="gap-0">
            <Tooltip>
              <TooltipTrigger
                render={
                  <PasswordInputToggle
                    aria-label={passwordVisible ? 'Hide password' : 'Show password'}
                    className="inline-flex size-6 items-center justify-center rounded-[calc(var(--radius)-5px)] text-muted-foreground transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-3.5"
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
          </InputGroupAddon>
        </PasswordInput>
        <div className="min-h-7">
          {hasCredentialError ? (
            <FieldError>
              {status.message}
              {status.fileName ? ` (${status.fileName})` : ''}
            </FieldError>
          ) : (
            <FieldDescription className="text-sm">
              Enter the password used to encrypt {fileCount === 1 ? 'this file' : 'these files'}.
            </FieldDescription>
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
        disabled={password.length < MIN_PASSWORD_LENGTH || isTesting}
        backDisabled={isTesting}
        busy={isTesting}
        nextLabel={
          <>
            {isTesting ? <LoaderCircleIcon className="animate-spin" aria-hidden="true" /> : null}
            {isTesting
              ? status.totalFiles > 1
                ? `Testing password ${status.fileIndex + 1}/${status.totalFiles}…`
                : 'Testing password…'
              : 'Next'}
          </>
        }
      />
    </>
  );
}
