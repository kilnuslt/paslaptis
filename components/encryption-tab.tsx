'use client';

import { useState } from 'react';
import { CircleDashed } from 'lucide-react';
import { useFileStore } from '@/lib/store';
import EtDownloadSection from '@/components/et-download-section';
import EtFileSection from '@/components/et-file-section';
import EtKeySection from '@/components/et-key-section';
import { Button } from '@/components/ui/button';

export default function EncryptionTab() {
  const files = useFileStore((e) => e.files);
  const [step, setStep] = useState(0);

  const handleBack = () => {
    setStep((cur) => Math.max(0, cur - 1));
  };

  return (
    <div className="mt-md flex flex-col gap-md">
      <div className="flex items-end">
        <div className="flex min-w-0 flex-1 flex-col gap-xs">
          <p>Choose files</p>
          <div className="flex items-center">
            <div className="flex size-6 shrink-0 items-center justify-center rounded-xs ring ring-border">
              <CircleDashed className="size-3.5 text-muted-foreground" />
            </div>
            <div className="mx-px h-0.5 flex-1 bg-border transition-colors duration-200" />
          </div>
        </div>
        <div className="flex min-w-0 flex-1 flex-col gap-xs">
          <p>Choose encryption</p>
          <div className="flex items-center">
            <div className="flex size-6 shrink-0 items-center justify-center rounded-xs ring ring-border">
              <CircleDashed className="size-3.5 text-muted-foreground" />
            </div>
            <div className="mx-px h-0.5 flex-1 bg-border transition-colors duration-200" />
          </div>
        </div>
        <div className="flex shrink-0 flex-col gap-xs">
          <div className="flex min-w-0 flex-1 flex-col gap-xs">
            <p>Overview</p>
            <div className="flex items-center">
              <div className="flex size-6 shrink-0 items-center justify-center rounded-xs ring ring-border">
                <CircleDashed className="size-3.5 text-muted-foreground" />
              </div>
              <div className="mx-px h-0.5 flex-1 bg-border transition-colors duration-200" />
            </div>
          </div>
        </div>
        <div className="flex shrink-0 flex-col gap-xs">
          <div className="flex min-w-0 flex-1 flex-col gap-xs">
            <p>Download</p>
            <div className="flex items-center">
              <div className="flex size-6 shrink-0 items-center justify-center rounded-xs ring ring-border">
                <CircleDashed className="size-3.5 text-muted-foreground" />
              </div>
              <div className="mx-px h-0.5 flex-1 bg-border transition-colors duration-200" />
            </div>
          </div>
        </div>
      </div>
      {step === 0 ? (
        <div>
          <EtFileSection />
          <Button
            type="button"
            className="mt-md w-full"
            variant="secondary"
            onClick={() => setStep(1)}
            disabled={!files.length}
          >
            Next
          </Button>
        </div>
      ) : null}
      {step === 1 ? <EtKeySection handleBack={handleBack} setStep={setStep} /> : null}
      {step === 2 ? <EtDownloadSection onBack={handleBack} setStep={setStep} /> : null}
    </div>
  );
}
