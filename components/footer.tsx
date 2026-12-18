import Link from 'next/link';

export default function Footer() {
  return (
    <footer className="mt-auto flex w-full justify-center border-t">
      <div className="flex w-full max-w-3xl items-center justify-between px-5 py-4 text-sm text-muted-foreground">
        <p>
          Built by{' '}
          <Link href="https://x.com/kilnuslt" className="font-medium">
            kilnuslt
          </Link>
        </p>
        <p>
          GNU GPL-2.0
          {' / '}
          <Link href="https://github.com/kilnuslt/paslaptis" className="font-medium">
            GitHub
          </Link>
        </p>
      </div>
    </footer>
  );
}
