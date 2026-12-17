import './dom-setup';
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/react';
import { MotionGlobalConfig } from 'motion/react';
import { useFileStore } from '@/lib/store';
import EtFileSection from '@/components/et-file-section';

describe('EtFileSection', () => {
  beforeEach(() => {
    MotionGlobalConfig.skipAnimations = true;
    useFileStore.getState().resetFiles();
  });

  afterEach(() => {
    cleanup();
    useFileStore.getState().resetFiles();
    MotionGlobalConfig.skipAnimations = false;
  });

  test('renders dropzone at full width when empty and animates to half width when a file is added', async () => {
    const view = render(<EtFileSection />);

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    expect(dropzone).not.toBeNull();
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;
    expect(dropzoneWrapper.style.width).toBe('100%');
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('0rem');
    expect(view.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();

    const file = new File(['secret'], 'secret.txt', { type: 'text/plain' });
    await act(async () => {
      useFileStore.getState().controller.addFiles([file]);
    });

    await waitFor(() => {
      expect(dropzoneWrapper.style.width).toBe('50%');
    });
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('0.75rem');
    expect(view.getByText('secret.txt')).toBeTruthy();
    expect(view.getByRole('button', { name: 'Reset' })).toBeTruthy();
    expect(view.container.querySelector('[data-slot="file-input-list"]')).not.toBeNull();

    fireEvent.click(view.getByRole('button', { name: 'Reset' }));

    await waitFor(() => {
      expect(dropzoneWrapper.style.width).toBe('100%');
    });
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('0rem');
    await waitFor(() => {
      expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();
    });
    expect(view.queryByRole('button', { name: 'Reset' })).toBeNull();
  });

  test('keeps half width for additional files and restores full width when the last file is removed', async () => {
    const view = render(<EtFileSection />);

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;

    const first = new File(['a'], 'first.txt', { type: 'text/plain' });
    const second = new File(['b'], 'second.txt', { type: 'text/plain' });
    await act(async () => {
      useFileStore.getState().controller.addFiles([first]);
    });

    await waitFor(() => {
      expect(dropzoneWrapper.style.width).toBe('50%');
    });

    await act(async () => {
      useFileStore.getState().controller.addFiles([second]);
    });

    expect(dropzoneWrapper.style.width).toBe('50%');
    expect(view.getByText('first.txt')).toBeTruthy();
    expect(view.getByText('second.txt')).toBeTruthy();

    fireEvent.click(view.getByRole('button', { name: 'Remove first.txt' }));
    expect(dropzoneWrapper.style.width).toBe('50%');

    fireEvent.click(view.getByRole('button', { name: 'Remove second.txt' }));

    await waitFor(() => {
      expect(dropzoneWrapper.style.width).toBe('100%');
    });
    await waitFor(() => {
      expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();
    });
  });

  test('renders dropzone at half width immediately when mounted with existing files', () => {
    const file = new File(['hello'], 'notes.txt', { type: 'text/plain' });
    useFileStore.getState().setFiles([file]);

    const view = render(<EtFileSection />);

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;
    expect(dropzoneWrapper.style.width).toBe('50%');
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('0.75rem');
    expect(view.getByText('notes.txt')).toBeTruthy();
  });
});
