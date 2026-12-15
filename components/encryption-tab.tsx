import { useState } from 'react';
import EtDropzone from './et-dropzone';
import { Button } from './ui/button';
import {
  Stepper,
  StepperContent,
  StepperIndicator,
  StepperItem,
  StepperNav,
  StepperPanel,
  StepperSeparator,
  StepperTrigger,
} from './ui/stepper';
import EtFileSection from './et-file-section';
import EtKeySection from './et-key-section';
import EtDownloadSection from './et-download-section';
import { useFileStore } from '@/lib/store';

async function isWorkerReady() {
  const registration = await navigator.serviceWorker.ready;

  return !!registration.active;
}

const steps = [0, 1, 2];

export default function EncryptionTab() {
  const files = useFileStore((state) => state.files);

  const [step, setStep] = useState(0);

  return (
    <div className="mt-md">
      <Stepper defaultValue={0} value={step} onValueChange={setStep} className="w-full space-y-md">
        <StepperNav>
          {steps.map((step) => (
            <StepperItem key={step} step={step}>
              <StepperIndicator className="data-[state=active]:bg-primary data-[state=active]:text-primary-foreground data-[state=completed]:bg-green-500 data-[state=completed]:text-white data-[state=inactive]:text-gray-500">
                {step}
              </StepperIndicator>
              {steps.length > step && (
                <StepperSeparator className="group-data-[state=completed]/step:bg-green-500" />
              )}
            </StepperItem>
          ))}
        </StepperNav>
        <StepperPanel>
          <StepperContent value={0} key={0}>
            <EtFileSection />
            <StepperTrigger
              step={1}
              render={
                <Button className="w-full mt-md" disabled={!files.length}>
                  Next
                </Button>
              }
            />
          </StepperContent>
          <StepperContent value={1}>
            <EtKeySection />
            <Button className="w-full mt-md" onClick={() => setStep(2)} disabled={!files.length}>
              Next
            </Button>
          </StepperContent>
          <StepperContent value={2}>
            <EtDownloadSection />
          </StepperContent>
        </StepperPanel>
      </Stepper>
    </div>
  );
}
