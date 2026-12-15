import { useState } from 'react';
import { Input } from './ui/input';

export default function EtKeySection() {
  const [encryptionMethod, setEncryptionMethod] = useState('secretKey');

  return (
    <div>
      <Input placeholder="Choose a password" />
    </div>
  );
}
