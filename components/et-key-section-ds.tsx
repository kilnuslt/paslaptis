'use client';

import { ShieldCheckIcon } from 'lucide-react';
import { useEncryptionStore } from '@/lib/store';
import { cn } from '@/lib/utils';
import EtKeySectionDsKeyPanel from './et-key-section-ds-key-panel';
import EtKeySectionDsKeyPanel from './et-key-section-ds-key-panel';
import { Checkbox } from './ui/checkbox';

export default function EtKeySectionDs() {
  const signingEnabled = useEncryptionStore((s) => s.signingEnabled);
  const setSigningEnabled = useEncryptionStore((s) => s.setSigningEnabled);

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
          onCheckedChange={(checked) => setSigningEnabled(checked === true)}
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

      {signingEnabled ? <EtKeySectionDsKeyPanel /> : null}
    </div>
  );
}
