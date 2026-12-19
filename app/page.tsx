'use client';

import { useEffect, useState } from 'react';
import { MoveDownIcon, MoveUpIcon } from 'lucide-react';
import { div } from 'motion/react-m';
import DecryptionTab from '@/components/decryption-tab';
import EncryptionTab from '@/components/encryption-tab';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

export default function Home() {
  const [isSwSupported, setIsSwSupported] = useState(true);

  useEffect(() => {
    if (!('serviceWorker' in navigator)) {
      setIsSwSupported(false);
      return;
    }

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker
        .register('/sw.js', { scope: '/', type: 'module' })
        .then((registration) => {
          console.log('SW registered:', registration);
          setIsSwSupported(true);
        })
        .catch((err) => console.error('SW registration failed:', err));
    }
  }, []);

  if (!isSwSupported)
    return (
      <div className="text-center text-muted-foreground">
        Your browser is not supported, use last version of Chrome of Firefox
      </div>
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
      <div className="mt-8"></div>
    </div>
  );
}
