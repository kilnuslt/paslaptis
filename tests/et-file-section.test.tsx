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

  test('renders dropzone at full width when empty and updates responsive animation variables when files are added and reset', async () => {
    const view = render(<EtFileSection />);

    const fileInput = view.container.querySelector('[data-slot="file-input"]') as HTMLElement;
    expect(fileInput.className).toContain('flex-col');
    expect(fileInput.className).toContain('sm:flex-row');
    expect(fileInput.className).not.toContain('gap-md');

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    expect(dropzone).not.toBeNull();
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;
    expect(dropzoneWrapper.className).toContain('w-full');
    expect(dropzoneWrapper.className).toContain('sm:w-(--dropzone-width)');
    expect(dropzoneWrapper.className).toContain('sm:pe-(--dropzone-pe)');
    expect(dropzoneWrapper.style.width).toBe('');
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('');
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('100%');
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-pe')).toBe('0rem');
    expect(view.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();

    const file = new File(['secret'], 'secret.txt', { type: 'text/plain' });
    await act(async () => {
      useFileStore.getState().controller.addFiles([file]);
    });

    await waitFor(() => {
      expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('50%');
    });
    expect(dropzoneWrapper.style.width).toBe('');
    expect(dropzoneWrapper.style.paddingInlineEnd).toBe('');
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-pe')).toBe('0.75rem');
    expect(view.getByText('secret.txt')).toBeTruthy();
    expect(view.getByRole('button', { name: 'Reset' })).toBeTruthy();

    const fileList = view.container.querySelector('[data-slot="file-input-list"]');
    expect(fileList).not.toBeNull();
    const fileListWrapper = fileList?.parentElement as HTMLElement;
    expect(fileListWrapper.className).toContain('w-full');
    expect(fileListWrapper.className).toContain('mt-(--list-mt)');
    expect(fileListWrapper.className).toContain('h-(--list-height)');
    expect(fileListWrapper.className).toContain('sm:mt-0');
    expect(fileListWrapper.className).toContain('sm:h-auto');
    expect(fileListWrapper.className).toContain('sm:flex-1');
    expect(fileListWrapper.className).toContain('sm:ps-(--list-ps)');
    expect(fileListWrapper.style.paddingInlineStart).toBe('');
    expect(fileListWrapper.style.getPropertyValue('--list-ps')).toBe('0.75rem');
    expect(fileListWrapper.style.getPropertyValue('--list-mt')).toBe('1.5rem');
    expect(fileListWrapper.style.getPropertyValue('--list-height')).toBe('16rem');

    fireEvent.click(view.getByRole('button', { name: 'Reset' }));

    await waitFor(() => {
      expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('100%');
    });
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-pe')).toBe('0rem');
    await waitFor(() => {
      expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();
    });
    expect(view.queryByRole('button', { name: 'Reset' })).toBeNull();
  });

  test('keeps split layout variables for additional files and restores full width when the last file is removed', async () => {
    const view = render(<EtFileSection />);

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;

    const first = new File(['a'], 'first.txt', { type: 'text/plain' });
    const second = new File(['b'], 'second.txt', { type: 'text/plain' });
    await act(async () => {
      useFileStore.getState().controller.addFiles([first]);
    });

    await waitFor(() => {
      expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('50%');
    });

    await act(async () => {
      useFileStore.getState().controller.addFiles([second]);
    });

    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('50%');
    expect(view.getByText('first.txt')).toBeTruthy();
    expect(view.getByText('second.txt')).toBeTruthy();

    fireEvent.click(view.getByRole('button', { name: 'Remove first.txt' }));
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('50%');

    fireEvent.click(view.getByRole('button', { name: 'Remove second.txt' }));

    await waitFor(() => {
      expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('100%');
    });
    await waitFor(() => {
      expect(view.container.querySelector('[data-slot="file-input-list"]')).toBeNull();
    });
  });

  test('renders settled layout variables immediately when mounted with existing files', () => {
    const file = new File(['hello'], 'notes.txt', { type: 'text/plain' });
    useFileStore.getState().setFiles([file]);

    const view = render(<EtFileSection />);

    const dropzone = view.container.querySelector('[data-slot="file-input-dropzone"]');
    const dropzoneWrapper = dropzone?.parentElement as HTMLElement;
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-width')).toBe('50%');
    expect(dropzoneWrapper.style.getPropertyValue('--dropzone-pe')).toBe('0.75rem');

    const fileList = view.container.querySelector('[data-slot="file-input-list"]');
    const fileListWrapper = fileList?.parentElement as HTMLElement;
    expect(fileListWrapper.style.getPropertyValue('--list-ps')).toBe('0.75rem');
    expect(fileListWrapper.style.getPropertyValue('--list-mt')).toBe('1.5rem');
    expect(fileListWrapper.style.getPropertyValue('--list-height')).toBe('16rem');
    expect(view.getByText('notes.txt')).toBeTruthy();
  });
});
