'use client';

import { useState } from 'react';
import EtDownloadSection from '@/components/et-download-section';
import EtFileSection from '@/components/et-file-section';
import EtKeySection from '@/components/et-key-section';
import { Button } from '@/components/ui/button';
import { useFileStore } from '@/lib/store';

export default function EncryptionTab() {
  const files = useFileStore((e) => e.files);
  const [step, setStep] = useState(0);

  const handleBack = () => {
    setStep((cur) => Math.max(0, cur - 1));
  };

  return (
    <div className="mt-md flex flex-col gap-md">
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
