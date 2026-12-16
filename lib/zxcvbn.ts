import type { ZxcvbnFactory, ZxcvbnResult } from '@zxcvbn-ts/core';

export const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;

const PASSWORD_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&&*()';

let evaluatorPromise: Promise<ZxcvbnFactory> | null = null;

export function loadPasswordEvaluator(): Promise<ZxcvbnFactory> {
  if (!evaluatorPromise) {
    evaluatorPromise = Promise.all([
      import('@zxcvbn-ts/core'),
      import('@zxcvbn-ts/language-common'),
      import('@zxcvbn-ts/language-en'),
    ])
      .then(([{ ZxcvbnFactory }, common, en]) => {
        return new ZxcvbnFactory({
          translations: en.translations,
          graphs: common.adjacencyGraphs,
          dictionary: {
            ...common.dictionary,
            ...en.dictionary,
          },
          timeEstimationValues: {
            scoring: {
              0: 1e3,
              1: 1e6,
              2: 1e9,
              3: 1e14,
            },
            attackTime: {
              onlineThrottlingXPerHour: 100,
              onlineNoThrottlingXPerSecond: 10,
              offlineSlowHashingXPerSecond: 1e4,
              offlineFastHashingXPerSecond: 1e10,
            },
          },
        });
      })
      .catch((error: unknown) => {
        evaluatorPromise = null;
        throw error;
      });
  }

  return evaluatorPromise;
}

export function getEntropyBits(result: ZxcvbnResult): number {
  return Math.round(result.guessesLog10 * Math.log2(10));
}

export function generatePassword(length = 30): string {
  const alphabetLength = PASSWORD_ALPHABET.length;
  const maxValidByte = Math.floor(256 / alphabetLength) * alphabetLength;
  const chars: string[] = [];
  const buf = new Uint8Array(length * 2);

  while (chars.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < length; i += 1) {
      const byte = buf[i];
      if (byte < maxValidByte) {
        chars.push(PASSWORD_ALPHABET[byte % alphabetLength]);
      }
    }
  }

  buf.fill(0);
  return chars.join('');
}
