'use client';

import { useState } from 'react';
import { useFileStore } from '@/lib/store';
import EtDownloadSection from '@/components/et-download-section';
import EtFileSection from '@/components/et-file-section';
import EtKeySection from '@/components/et-key-section';

export default function EncryptionTab() {
  const files = useFileStore((e) => e.files);
  const [step, setStep] = useState(0);

  const handleBack = () => {
    setStep((cur) => Math.max(0, cur - 1));
  };

  const handleNext = () => {
    setStep((cur) => cur + 1);
  };

  return (
    <div className="flex flex-col gap-md">
      <h2 className="text-2xl leading-none font-medium">
        {step === 0 ? 'Choose files' : step === 1 ? 'Choose encryption' : 'Review'}
      </h2>
      {step === 0 && <EtFileSection handleNext={handleNext} />}
      {step === 1 && <EtKeySection handleBack={handleBack} handleNext={handleNext} />}
      {step >= 2 && <EtDownloadSection handleBack={handleBack} setStep={setStep} />}
    </div>
  );
}
