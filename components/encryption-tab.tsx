import { useState } from 'react';
import { Button } from './ui/button';
import EtFileSection from './et-file-section';
import EtKeySection from './et-key-section';
import EtDownloadSection from './et-download-section';
import { useFileStore } from '@/lib/store';

export default function EncryptionTab() {
  const files = useFileStore((state) => state.files);

  const [step, setStep] = useState(0);

  return (
    <div className="mt-md">
      {step === 0 && (
        <>
          <EtFileSection />
          <Button
            className="w-full mt-md"
            disabled={!files.length}
            onClick={() => setStep(step + 1)}
            variant="secondary"
          >
            Next
          </Button>
        </>
      )}
      {step === 1 && <EtKeySection step={step} setStep={setStep} />}
      {step === 2 && (
        <>
          <EtDownloadSection />
        </>
      )}
    </div>
  );
}
