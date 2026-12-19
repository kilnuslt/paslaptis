import './dom-setup';
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { act, cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import { mockBlobDownloads, mockClipboard, resetAllStores, screen } from './helpers/tab-test-utils';
import SharedKeyPairGeneration from '@/components/shared-key-pair-generation';

let clipboardMock: ReturnType<typeof mockClipboard>;

beforeEach(() => {
  resetAllStores();
  clipboardMock = mockClipboard();
});

afterEach(() => {
  cleanup();
  resetAllStores();
  clipboardMock.restore();
});

describe('SharedKeyPairGeneration copy feedback UI', () => {
  test('does not copy or show Copied! when clicking empty key inputs', () => {
    const { container } = render(<SharedKeyPairGeneration open setOpen={() => {}} />);

    const pubInput = container.querySelector('#generatedPublicKey') as HTMLInputElement;
    const privInput = container.querySelector('#generatedPrivateKey') as HTMLInputElement;

    fireEvent.click(pubInput);
    fireEvent.click(privInput);

    expect(clipboardMock.written).toEqual([]);
    expect(pubInput.hasAttribute('data-copied')).toBe(false);
    expect(privInput.hasAttribute('data-copied')).toBe(false);
    expect(Boolean(screen.queryByText('Copied!'))).toBe(false);
  });

  test('blurs input value (keeping InputGroup border sharp), shows Copied! on top, and reverts', async () => {
    const { container } = render(<SharedKeyPairGeneration open setOpen={() => {}} />);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Generate key pair' }));
    });

    const pubInput = container.querySelector('#generatedPublicKey') as HTMLInputElement;
    const privInput = container.querySelector('#generatedPrivateKey') as HTMLInputElement;
    const pubGroup = pubInput.closest('[data-slot="input-group"]') as HTMLElement;
    const privGroup = privInput.closest('[data-slot="input-group"]') as HTMLElement;

    fireEvent.click(pubInput);

    await waitFor(() => {
      expect(within(pubGroup).getByText('Copied!')).toBeTruthy();
    });

    expect(clipboardMock.written).toEqual([pubInput.value]);
    expect(pubInput.hasAttribute('data-copied')).toBe(true);
    expect(pubInput.className).toContain('blur-xs');
    expect(pubGroup.className).not.toContain('blur-');
    expect(pubGroup.className).toContain('overflow-hidden');

    expect(privInput.hasAttribute('data-copied')).toBe(false);
    expect(privInput.className).not.toContain('blur-');
    expect(Boolean(within(privGroup).queryByText('Copied!'))).toBe(false);

    const downloadsMock = mockBlobDownloads();
    try {
      const downloadBtn = within(pubGroup).getByRole('button', { name: 'Download public key' });
      expect(downloadBtn.className).not.toContain('blur-');
      fireEvent.click(downloadBtn);
      expect(downloadsMock.downloads).toHaveLength(1);
    } finally {
      downloadsMock.restore();
    }

    await waitFor(
      () => {
        expect(pubInput.hasAttribute('data-copied')).toBe(false);
        expect(Boolean(within(pubGroup).queryByText('Copied!'))).toBe(false);
      },
      { timeout: 2000 },
    );
  });

  test('tracks copied state independently per field and clears on regenerating keys', async () => {
    const { container } = render(
      <SharedKeyPairGeneration open setOpen={() => {}} mode="signing" />,
    );

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Generate signing key pair' }));
    });

    const pubInput = container.querySelector('#generatedSigningPublicKey') as HTMLInputElement;
    const privInput = container.querySelector('#generatedSigningPrivateKey') as HTMLInputElement;
    const pubGroup = pubInput.closest('[data-slot="input-group"]') as HTMLElement;
    const privGroup = privInput.closest('[data-slot="input-group"]') as HTMLElement;

    fireEvent.click(pubInput);
    fireEvent.click(privInput);

    await waitFor(() => {
      expect(within(pubGroup).getByText('Copied!')).toBeTruthy();
      expect(within(privGroup).getByText('Copied!')).toBeTruthy();
    });

    expect(clipboardMock.written).toEqual([pubInput.value, privInput.value]);
    expect(pubInput.className).toContain('blur-xs');
    expect(privInput.className).toContain('blur-xs');
    expect(pubGroup.className).not.toContain('blur-');
    expect(privGroup.className).not.toContain('blur-');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Generate another signing pair' }));
    });

    expect(pubInput.hasAttribute('data-copied')).toBe(false);
    expect(privInput.hasAttribute('data-copied')).toBe(false);
    expect(Boolean(screen.queryByText('Copied!'))).toBe(false);
  });

  test('does not show Copied! if clipboard write fails', async () => {
    clipboardMock.restore();
    clipboardMock = mockClipboard(() => Promise.reject(new Error('Clipboard denied')));

    const { container } = render(<SharedKeyPairGeneration open setOpen={() => {}} />);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Generate key pair' }));
    });

    const pubInput = container.querySelector('#generatedPublicKey') as HTMLInputElement;
    await act(async () => {
      fireEvent.click(pubInput);
      await Promise.resolve();
    });

    expect(pubInput.hasAttribute('data-copied')).toBe(false);
    expect(pubInput.className).not.toContain('blur-');
    expect(Boolean(screen.queryByText('Copied!'))).toBe(false);
  });
});
