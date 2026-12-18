'use client';

import { useState } from 'react';
import { useDecryptionStore } from '@/lib/store';
import DtDownloadSection from '@/components/dt-download-section';
import DtFileSection from '@/components/dt-file-section';
import DtKeySection from '@/components/dt-key-section';

export default function DecryptionTab() {
  const fileKind = useDecryptionStore((s) => s.fileKind);
  const [step, setStep] = useState(0);

  const handleBack = () => {
    setStep((cur) => Math.max(0, cur - 1));
  };

  return (
    <div className="flex flex-col gap-md">
      <h2 className="text-2xl leading-none font-medium">
        {step === 0
          ? 'Choose files'
          : step === 1
            ? fileKind === 'asymmetric'
              ? 'Enter private key'
              : 'Enter password'
            : 'Review'}
      </h2>
      {step === 0 ? <DtFileSection onNext={() => setStep(1)} /> : null}
      {step === 1 ? <DtKeySection handleBack={handleBack} setStep={setStep} /> : null}
      {step === 2 ? <DtDownloadSection onBack={handleBack} setStep={setStep} /> : null}
    </div>
  );
}
