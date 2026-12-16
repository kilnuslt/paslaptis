import { SwReply } from '@/types/sw.types';
import { useEffect, useEffectEvent } from 'react';
import { Button } from './ui/button';

export default function EtDownloadSection() {
  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    switch (event.data.reply as SwReply) {
      case 'INVALID_REMOTE_PUBLIC_KEY':
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    navigator.serviceWorker.addEventListener('message', onWorkerMessage);
  }, []);

  return (
    <div>
      <Button>Encrypt and download</Button>
    </div>
  );
}
