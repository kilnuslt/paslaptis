import { Button } from './ui/button';

import type { ReactNode } from 'react';

interface Props {
  back: () => void;
  next?: () => void;
  disabled: boolean;
  backDisabled?: boolean;
  busy?: boolean;
  nextLabel?: ReactNode;
}

export default function SharedNavigationButtons({
  back,
  next,
  disabled,
  backDisabled,
  busy,
  nextLabel = 'Next',
}: Props) {
  return (
    <div className="flex gap-sm">
      <Button type="button" onClick={back} variant="ghost" disabled={backDisabled}>
        Back
      </Button>
      <Button
        type="submit"
        className="grow"
        disabled={disabled}
        aria-busy={busy}
        variant="secondary"
        onClick={next ? () => next() : undefined}
      >
        {nextLabel}
      </Button>
    </div>
  );
}
