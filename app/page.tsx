'use client';

import DecryptionTab from '@/components/decryption-tab';
import EncryptionTab from '@/components/encryption-tab';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useEffect, useState } from 'react';

export default function Home() {
  const [isSwSupported, setIsSwSupported] = useState(false);

  useEffect(() => {
    if (!('serviceWorker' in navigator)) return;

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

  return (
    <div>
      <div className="flex flex-col items-center gap-3 mb-10">
        <h1 className="font-semibold text-3xl">paslaptis</h1>
        <h2>File encryption</h2>
      </div>
      <Tabs defaultValue="encrypt">
        <TabsList className="w-full p-1.25 h-15! border-border border">
          <TabsTrigger value="encrypt" className="h-full text-lg font-normal border-0">
            Encryption
          </TabsTrigger>
          <TabsTrigger value="decrypt" className="h-full text-lg font-normal border-0">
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
