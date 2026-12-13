'use client';

import DecryptionTab from '@/components/decryption-tab';
import EncryptionTab from '@/components/encryption-tab';
import { Dropzone } from '@/components/ui/dropzone';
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
    <div className="w-3xl">
      <div className="flex flex-col items-center gap-3 mb-10">
        <h1 className="font-semibold text-3xl">paslaptis</h1>
        <h2>File encryption</h2>
      </div>
      <Tabs defaultValue="account" className="">
        <TabsList className="">
          <TabsTrigger value="account">Encryption</TabsTrigger>
          <TabsTrigger value="password">Decryption</TabsTrigger>
        </TabsList>
        <TabsContent value="account">
          <EncryptionTab />
        </TabsContent>
        <TabsContent value="password">
          <DecryptionTab />
        </TabsContent>
      </Tabs>
      <div className="mt-8"></div>
    </div>
  );
}
