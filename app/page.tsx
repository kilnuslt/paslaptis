'use client';

import { useEffect, useRef, useState } from 'react';
import { AlertCircleIcon, MoveDownIcon, MoveUpIcon } from 'lucide-react';
import { useMultiTabCheck } from '@/lib/hooks/use-multi-tab-check';
import DecryptionTab from '@/components/decryption-tab';
import EncryptionTab from '@/components/encryption-tab';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

export default function Home() {
  const [swRegistered, setSwRegistered] = useState(true);
  const [isBrowserSupported] = useState(true);

  const multiTabSession = useMultiTabCheck();

  useEffect(() => {
    const safariBrowser =
      /Safari/.test(navigator.userAgent) && /Apple Computer/.test(navigator.vendor);
    const isServiceWorkersSupported = 'serviceWorker' in navigator;
    const isBroadcastChannelSupported = typeof BroadcastChannel !== 'undefined';

    if (!isBroadcastChannelSupported || safariBrowser)
      if (isServiceWorkersSupported) {
        navigator.serviceWorker
          .register('/sw.js', { scope: '/', type: 'module' })
          .then((registration) => {
            console.log('SW registered:', registration);
            setSwRegistered(true);
          })
          .catch((err) => {
            console.error('SW registration failed:', err);
            setSwRegistered(false);
          });
      }
  }, []);

  if (!swRegistered)
    return (
      <div className="text-center text-muted-foreground">
        Service worker registration failed, try again
      </div>
    );

  if (!isBrowserSupported)
    return (
      <div className="text-center text-muted-foreground">
        Your browser is outdated, use last version of Chrome of Firefox
      </div>
    );

  if (multiTabSession)
    return (
      <Alert variant="destructive" className="mt-lg">
        <AlertCircleIcon />
        <AlertTitle>Multi tab sessions detected</AlertTitle>
        <AlertDescription>
          The app is already running in another tab. Please avoid encrypting or decrypting files in
          parallel tabs due to risks associated with security and file corruption.
        </AlertDescription>
      </Alert>
    );

  return (
    <div>
      <div className="mb-10 flex flex-col items-center gap-3 text-center text-balance text-muted-foreground">
        <h1>Fast and secure post-quantum file encryption</h1>
      </div>
      <Tabs defaultValue="encrypt" className="gap-lg">
        <TabsList className="w-full">
          <TabsTrigger value="encrypt" className="b h-full gap-0 border-0 leading-none">
            <MoveUpIcon className="size-3.5" />
            Encryption
          </TabsTrigger>
          <TabsTrigger value="decrypt" className="h-full gap-0 border-0 leading-none">
            <MoveDownIcon className="size-3.5" />
            Decryption
          </TabsTrigger>
        </TabsList>
        <TabsContent value="encrypt">
          <EncryptionTab />
        </TabsContent>
        <TabsContent value="decrypt">
          <DecryptionTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}
