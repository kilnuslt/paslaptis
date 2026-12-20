import { ShieldOffIcon } from 'lucide-react';
import { Button } from './ui/button';

export default function DtKeySectionDsIgnoredNotice({
  isBusy,
  onVerify,
}: {
  isBusy: boolean;
  onVerify: () => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-lg border border-dashed border-input bg-muted/30 p-3">
      <div className="flex items-start gap-2.5">
        <ShieldOffIcon
          className="mt-0.5 size-4 shrink-0 text-muted-foreground"
          aria-hidden="true"
        />
        <div className="flex flex-col gap-0.5">
          <p className="text-sm font-medium">Digital signature ignored</p>
          <p className="text-xs text-muted-foreground">Decrypting without verifying the author.</p>
        </div>
      </div>
      <Button type="button" variant="outline" size="xs" disabled={isBusy} onClick={onVerify}>
        Verify
      </Button>
    </div>
  );
}
