'use client';

import { useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import {
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  InfoIcon,
  QrCodeIcon,
  RefreshCwIcon,
  XIcon,
} from 'lucide-react';
import { Alert, AlertAction, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Collapsible, CollapsibleContent } from '@/components/ui/collapsible';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { generateAsymmetricKeys } from '@/lib/utils';
import { cn } from '@/lib/utils';

const copy = {
  generateNow: 'Generate now',
  question: "Don't have public/private keys?",
  why: 'Why need my private key?',
  title: 'Public/Private key pair generation:',
  publicKey: 'Public key',
  privateKey: 'Private key',
  publicPlaceholder: 'Generate public key',
  privatePlaceholder: 'Generate private key',
  privateNotice: 'Never share your private key to anyone! Only public keys should be exchanged.',
  downloadPublic: 'Download public key',
  downloadPrivate: 'Download private key',
  showPrivate: 'Show private key',
  hidePrivate: 'Hide private key',
  generate: 'Generate Key Pair',
  generateAnother: 'Generate Another Pair',
  generating: 'Generating…',
  generateFailed: 'Could not generate a key pair. Try again.',
  unsupported: 'This browser cannot generate an X25519 key pair.',
  qr: 'Generate QR code',
  qrTitle: 'Public key QR code',
  qrDescription:
    'This code contains your public key. Scanning it opens encryption with that key filled in. Share the code or the link instead of typing the key. It was generated offline.',
  shareLink: 'Shareable link',
  shareNote: 'This link was generated offline.',
  copyLink: 'Copy link',
  copied: 'Copied',
  qrFailed: 'Could not generate a QR code.',
  qrPreparing: 'Preparing QR code…',
  close: 'Close',
} as const;

type KeyPairGenerationProps = {
  opened?: boolean;
};

function downloadTextFile(data: string, filename: string) {
  const url = URL.createObjectURL(new Blob([data], { type: 'text/plain' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 0);
}

function keyErrorMessage(error: unknown) {
  if (error instanceof DOMException && error.name === 'NotSupportedError') {
    return copy.unsupported;
  }

  return copy.generateFailed;
}

function IconTooltipButton({
  label,
  pressed,
  onClick,
  children,
}: {
  label: string;
  pressed?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger
        aria-label={label}
        aria-pressed={pressed}
        render={<InputGroupButton size="icon-xs" />}
        onClick={onClick}
      >
        {children}
      </TooltipTrigger>
      <TooltipContent side="bottom">{label}</TooltipContent>
    </Tooltip>
  );
}

function PublicKeyQr({ publicKey }: { publicKey: string }) {
  const requestId = useRef(0);
  const [open, setOpen] = useState(false);
  const [shareUrl, setShareUrl] = useState('');
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  const [qrError, setQrError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  function onOpenChange(next: boolean) {
    setOpen(next);
    if (!next) return;

    const url = `${window.location.origin}/?tab=encryption&publicKey=${encodeURIComponent(publicKey)}`;
    const id = requestId.current + 1;
    requestId.current = id;
    setShareUrl(url);
    setDataUrl(null);
    setQrError(null);
    setCopied(false);
    void loadQr(url, id);
  }

  async function loadQr(url: string, id: number) {
    try {
      const qrcode = await import('qrcode');
      const nextUrl = await qrcode.toDataURL(url, {
        width: 208,
        margin: 2,
        errorCorrectionLevel: 'M',
        color: { dark: '#000000ff', light: '#ffffffff' },
      });
      if (requestId.current !== id) return;
      setDataUrl(nextUrl);
    } catch {
      if (requestId.current !== id) return;
      setQrError(copy.qrFailed);
    }
  }

  function copyLink() {
    void navigator.clipboard.writeText(shareUrl).then(() => {
      setCopied(true);
    });
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <Tooltip>
        <TooltipTrigger
          aria-label={copy.qr}
          render={<InputGroupButton size="icon-xs" />}
          onClick={() => onOpenChange(true)}
        >
          <QrCodeIcon aria-hidden="true" />
        </TooltipTrigger>
        <TooltipContent side="bottom">{copy.qr}</TooltipContent>
      </Tooltip>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{copy.qrTitle}</DialogTitle>
          <DialogDescription>{copy.qrDescription}</DialogDescription>
        </DialogHeader>
        <div className="mx-auto flex min-h-52 w-fit items-center justify-center rounded-lg bg-white p-3">
          {dataUrl ? (
            <img src={dataUrl} width={208} height={208} alt="QR code containing your public key" />
          ) : (
            <p className="text-sm text-neutral-500">{qrError ?? copy.qrPreparing}</p>
          )}
        </div>
        <Field>
          <FieldLabel htmlFor="public-key-share-link">{copy.shareLink}</FieldLabel>
          <InputGroup>
            <InputGroupInput id="public-key-share-link" readOnly value={shareUrl} />
            <InputGroupAddon align="inline-end">
              <IconTooltipButton label={copied ? copy.copied : copy.copyLink} onClick={copyLink}>
                <CopyIcon aria-hidden="true" />
              </IconTooltipButton>
            </InputGroupAddon>
          </InputGroup>
          <FieldDescription>{copy.shareNote}</FieldDescription>
        </Field>
      </DialogContent>
    </Dialog>
  );
}

export function KeyPairGeneration({ opened = false }: KeyPairGenerationProps) {
  const [open, setOpen] = useState(false);
  const [publicKey, setPublicKey] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const expanded = opened || open;

  async function generateKeys() {
    setIsGenerating(true);
    setError(null);

    try {
      const generated = await generateAsymmetricKeys();
      setPublicKey(generated.publicKey);
      setPrivateKey(generated.privateKey);
      setShowPrivateKey(false);
    } catch (generationError) {
      setError(keyErrorMessage(generationError));
    } finally {
      setIsGenerating(false);
    }
  }

  return (
    <div className="w-full">
      {opened ? null : (
        <div className="flex items-start justify-between gap-3 text-xs text-muted-foreground">
          <Link
            href="/about#why-need-private-key"
            target="_blank"
            rel="noopener noreferrer"
            className="hidden underline-offset-4 hover:underline sm:inline"
          >
            {copy.why}
          </Link>
          <p className="ml-auto text-right">
            {copy.question}{' '}
            <Button
              type="button"
              variant="link"
              className="h-auto px-0.5 py-0 text-xs text-muted-foreground underline"
              onClick={() => setOpen(true)}
            >
              {copy.generateNow}
            </Button>
          </p>
        </div>
      )}

      <Collapsible
        open={expanded}
        onOpenChange={(next) => {
          if (!opened) setOpen(next);
        }}
        className={cn(expanded && !opened && 'mt-6')}
      >
        <CollapsibleContent>
          <Card>
            <CardContent className="gap-4">
              <Alert className="border-0 bg-transparent px-0 shadow-none">
                <InfoIcon />
                <AlertTitle>{copy.title}</AlertTitle>
                {opened ? null : (
                  <AlertAction>
                    <Button
                      id="closeGenBtn"
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      aria-label={copy.close}
                      onClick={() => setOpen(false)}
                    >
                      <XIcon />
                    </Button>
                  </AlertAction>
                )}
              </Alert>

              <FieldGroup className="gap-4">
                <Field>
                  <FieldLabel htmlFor="generatedPublicKey">{copy.publicKey}</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="generatedPublicKey"
                      readOnly
                      value={publicKey}
                      placeholder={copy.publicPlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono"
                    />
                    {publicKey ? (
                      <InputGroupAddon align="inline-end">
                        <PublicKeyQr publicKey={publicKey} />
                        <IconTooltipButton
                          label={copy.downloadPublic}
                          onClick={() => downloadTextFile(publicKey, 'key.public')}
                        >
                          <DownloadIcon aria-hidden="true" />
                        </IconTooltipButton>
                      </InputGroupAddon>
                    ) : null}
                  </InputGroup>
                </Field>

                <Field>
                  <FieldLabel htmlFor="generatedPrivateKey">{copy.privateKey}</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="generatedPrivateKey"
                      type={showPrivateKey ? 'text' : 'password'}
                      readOnly
                      value={privateKey}
                      placeholder={copy.privatePlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                      aria-describedby="generatedPrivateKey-notice"
                      className="font-mono"
                    />
                    {privateKey ? (
                      <InputGroupAddon align="inline-end">
                        <IconTooltipButton
                          label={showPrivateKey ? copy.hidePrivate : copy.showPrivate}
                          pressed={showPrivateKey}
                          onClick={() => setShowPrivateKey((current) => !current)}
                        >
                          {showPrivateKey ? (
                            <EyeOffIcon aria-hidden="true" />
                          ) : (
                            <EyeIcon aria-hidden="true" />
                          )}
                        </IconTooltipButton>
                        <IconTooltipButton
                          label={copy.downloadPrivate}
                          onClick={() => downloadTextFile(privateKey, 'key.private')}
                        >
                          <DownloadIcon aria-hidden="true" />
                        </IconTooltipButton>
                      </InputGroupAddon>
                    ) : null}
                  </InputGroup>
                  <FieldDescription id="generatedPrivateKey-notice">
                    {copy.privateNotice}
                  </FieldDescription>
                </Field>
              </FieldGroup>

              {error ? (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              ) : null}

              <div className="flex justify-center">
                <Button
                  type="button"
                  variant="outline"
                  className="keyPairGenerateBtn w-full sm:w-1/2"
                  pendingAnnouncement="Generating key pair"
                  onClick={() => generateKeys()}
                >
                  {privateKey || isGenerating ? (
                    <RefreshCwIcon
                      aria-hidden="true"
                      className={isGenerating ? 'animate-spin' : undefined}
                    />
                  ) : null}
                  {isGenerating
                    ? copy.generating
                    : privateKey
                      ? copy.generateAnother
                      : copy.generate}
                </Button>
              </div>

              <p className="sr-only" role="status">
                {isGenerating ? 'Generating key pair.' : publicKey ? 'Key pair ready.' : ''}
              </p>
            </CardContent>
          </Card>
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
}

export default KeyPairGeneration;
