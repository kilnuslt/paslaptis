'use client';

import { formatFileSize } from '@ui-sdk/core/file-input';
import { FileInputItemRemove } from '@ui-sdk/react/file-input';
import { cn } from 'cn';
import {
  FileArchiveIcon,
  FileAxis3dIcon,
  FileBracesIcon,
  FileCodeIcon,
  FileDatabaseIcon,
  FileHeadphoneIcon,
  FileIcon,
  FileImageIcon,
  FileSpreadsheetIcon,
  FileTerminalIcon,
  FileTextIcon,
  FileTypeIcon,
  FileVideoCameraIcon,
  TrashIcon,
} from 'lucide-react';
import { buttonVariants } from './ui/button';

import type { LucideIcon } from 'lucide-react';

const SPREADSHEET_TYPES = new Set([
  'text/csv',
  'text/tab-separated-values',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.oasis.opendocument.spreadsheet',
  'application/vnd.apple.numbers',
]);

const ARCHIVE_TYPES = new Set([
  'application/zip',
  'application/x-zip-compressed',
  'application/vnd.rar',
  'application/x-rar-compressed',
  'application/x-7z-compressed',
  'application/x-tar',
  'application/gzip',
  'application/x-gzip',
  'application/x-bzip',
  'application/x-bzip2',
  'application/x-xz',
  'application/zstd',
  'application/java-archive',
]);

const CODE_TYPES = new Set([
  'text/html',
  'text/css',
  'text/javascript',
  'text/xml',
  'text/jsx',
  'text/tsx',
  'text/yaml',
  'text/x-yaml',
  'text/x-python',
  'text/x-java-source',
  'text/x-c',
  'text/x-c++',
  'text/x-typescript',
  'application/javascript',
  'application/x-javascript',
  'application/typescript',
  'application/xml',
  'application/xhtml+xml',
  'application/yaml',
  'application/x-yaml',
  'application/toml',
  'application/x-httpd-php',
  'application/wasm',
]);

const TERMINAL_TYPES = new Set([
  'application/x-sh',
  'application/x-shellscript',
  'text/x-shellscript',
  'application/x-csh',
  'application/x-bat',
]);

const DATABASE_TYPES = new Set([
  'application/sql',
  'text/x-sql',
  'application/vnd.sqlite3',
  'application/x-sqlite3',
]);

const DOCUMENT_TYPES = new Set([
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.oasis.opendocument.text',
  'application/rtf',
  'application/vnd.apple.pages',
  'application/epub+zip',
  'application/vnd.ms-powerpoint',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'application/vnd.oasis.opendocument.presentation',
  'application/vnd.apple.keynote',
]);

export function getFileIcon(type: string): LucideIcon {
  const mime = type.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!mime) return FileIcon;

  if (mime.startsWith('image/')) return FileImageIcon;
  if (mime.startsWith('video/')) return FileVideoCameraIcon;
  if (mime.startsWith('audio/')) return FileHeadphoneIcon;
  if (mime.startsWith('model/')) return FileAxis3dIcon;

  if (SPREADSHEET_TYPES.has(mime)) return FileSpreadsheetIcon;
  if (ARCHIVE_TYPES.has(mime)) return FileArchiveIcon;
  if (mime === 'application/json' || mime === 'text/json' || mime.endsWith('+json')) {
    return FileBracesIcon;
  }
  if (TERMINAL_TYPES.has(mime)) return FileTerminalIcon;
  if (DATABASE_TYPES.has(mime)) return FileDatabaseIcon;
  if (CODE_TYPES.has(mime) || mime.endsWith('+xml')) return FileCodeIcon;
  if (DOCUMENT_TYPES.has(mime) || mime.startsWith('text/')) return FileTextIcon;

  return FileIcon;
}

export default function EtFileSectionItem({ file }: { file: File }) {
  const Icon = getFileIcon(file.type);

  return (
    <>
      <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span className="min-w-0 flex-1 truncate font-medium">{file.name}</span>
      <span className="shrink-0 text-xs text-muted-foreground tabular-nums" data-slot="hint">
        {formatFileSize(file.size)}
      </span>
      <FileInputItemRemove
        className={cn(
          buttonVariants({ variant: 'ghost', size: 'icon-sm' }),
          'text-muted-foreground hover:text-destructive',
        )}
      >
        <TrashIcon aria-hidden="true" />
      </FileInputItemRemove>
    </>
  );
}
